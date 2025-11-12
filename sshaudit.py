#!/usr/bin/env python3
"""
SSH Audit Tool - Test SSH server connectivity with multiple client versions

This tool tests whether different versions of SSH clients can successfully
establish connections to a target SSH server, reporting on cipher and KEX
algorithm compatibility.
"""

import argparse
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Tuple


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('sshaudit')


class ConnectionStatus(Enum):
    """SSH connection test result status"""
    SUCCESS = "success"
    FAILED = "failed"
    ERROR = "error"
    TIMEOUT = "timeout"


@dataclass
class SSHClientVersion:
    """Represents an SSH client version"""
    name: str
    version: str
    path: Path

    def __str__(self):
        return f"{self.name} ({self.version})"


@dataclass
class SSHTestResult:
    """Result of an SSH connectivity test"""
    client_version: SSHClientVersion
    status: ConnectionStatus
    ssh_protocol_version: Optional[str] = None  # e.g., "2.0", "1.99"
    ciphers_offered_client: List[str] = field(default_factory=list)
    ciphers_offered_server: List[str] = field(default_factory=list)
    kex_algorithms_client: List[str] = field(default_factory=list)
    kex_algorithms_server: List[str] = field(default_factory=list)
    host_key_algorithms_client: List[str] = field(default_factory=list)
    host_key_algorithms_server: List[str] = field(default_factory=list)
    selected_cipher: Optional[str] = None
    selected_kex: Optional[str] = None
    selected_host_key: Optional[str] = None
    error_message: Optional[str] = None
    failure_reason: Optional[str] = None  # Specific reason for failure
    handshake_time: Optional[float] = None
    raw_output: str = ""

    def to_dict(self) -> Dict:
        """Convert result to dictionary for reporting"""
        return {
            'client': str(self.client_version),
            'client_path': str(self.client_version.path),
            'status': self.status.value,
            'ssh_protocol_version': self.ssh_protocol_version,
            'ciphers_offered_client': self.ciphers_offered_client,
            'ciphers_offered_server': self.ciphers_offered_server,
            'kex_algorithms_client': self.kex_algorithms_client,
            'kex_algorithms_server': self.kex_algorithms_server,
            'host_key_algorithms_client': self.host_key_algorithms_client,
            'host_key_algorithms_server': self.host_key_algorithms_server,
            'selected_cipher': self.selected_cipher,
            'selected_kex': self.selected_kex,
            'selected_host_key': self.selected_host_key,
            'error_message': self.error_message,
            'failure_reason': self.failure_reason,
            'handshake_time': self.handshake_time
        }


class SSHClientDiscovery:
    """Discovers SSH client versions in specified directories"""

    def __init__(self, base_dir: Path):
        self.base_dir = base_dir

    def discover_clients(self) -> List[SSHClientVersion]:
        """
        Discover all SSH client versions in the base directory

        Expected structure:
        ~/ssh-clients/
            openssh-5.8p2/bin/sftp
            openssh-6.7p1/bin/sftp
            openssh-7.6p1/bin/sftp
            ...

        Returns:
            List of discovered SSH client versions
        """
        clients = []

        if not self.base_dir.exists():
            logger.warning(f"SSH clients directory not found: {self.base_dir}")
            return clients

        # Look for openssh-* directories
        for client_dir in sorted(self.base_dir.glob("openssh-*")):
            # Use sftp binary instead of ssh (better for SFTP servers)
            sftp_binary = client_dir / "bin" / "sftp"

            if sftp_binary.exists() and os.access(sftp_binary, os.X_OK):
                version = self._get_client_version(sftp_binary)
                if version:
                    clients.append(SSHClientVersion(
                        name=client_dir.name,
                        version=version,
                        path=sftp_binary
                    ))
                    logger.info(f"Discovered SSH client: {client_dir.name} - {version}")

        return clients

    def _get_client_version(self, ssh_binary: Path) -> Optional[str]:
        """Extract version string from SSH client"""
        try:
            result = subprocess.run(
                [str(ssh_binary), "-V"],
                capture_output=True,
                text=True,
                timeout=5
            )
            # SSH outputs version to stderr
            version_output = result.stderr + result.stdout

            # Extract version (e.g., "OpenSSH_7.6p1, LibreSSL 2.6.2")
            match = re.search(r'OpenSSH[_\s]([\d.p]+)', version_output)
            if match:
                return match.group(1)
            return version_output.strip()[:50]  # Fallback to first 50 chars

        except Exception as e:
            logger.error(f"Failed to get version for {ssh_binary}: {e}")
            return None


class SSHTester:
    """Tests SSH connectivity with different client versions"""

    def __init__(self, target_host: str, target_port: int = 22, timeout: int = 10):
        self.target_host = target_host
        self.target_port = target_port
        self.timeout = timeout
        self.server_algorithms = None  # Store server algorithm info from successful connection

    def test_client(self, client: SSHClientVersion) -> SSHTestResult:
        """
        Test SSH connectivity with a specific client version

        Args:
            client: SSH client version to test

        Returns:
            Test result with connection details
        """
        result = SSHTestResult(
            client_version=client,
            status=ConnectionStatus.ERROR
        )

        try:
            start_time = datetime.now()

            # Build SFTP command with verbose output to capture negotiation details
            cmd = [
                str(client.path),
                "-vvv",  # Very verbose for detailed logs
                "-F", "/dev/null",  # Don't use SSH config file (avoid identity agent issues)
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", f"ConnectTimeout={self.timeout}",
                "-o", "BatchMode=yes",  # Non-interactive
                "-o", "PreferredAuthentications=none",  # Don't try to authenticate
                "-P", str(self.target_port),  # Capital P for sftp (not -p)
                "-b", "/dev/null",  # Batch mode: read commands from /dev/null (no commands)
                f"invalid_user@{self.target_host}"
            ]

            logger.debug(f"Running command: {' '.join(cmd)}")

            # Run SFTP command using Popen for better timeout handling
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )

            try:
                stdout, stderr = proc.communicate(timeout=self.timeout + 5)
                result.raw_output = stderr + stdout
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout, stderr = proc.communicate()  # Get partial output
                result.raw_output = stderr + stdout
                raise  # Re-raise to be caught by outer except

            end_time = datetime.now()
            result.handshake_time = (end_time - start_time).total_seconds()

            # Parse the output to extract negotiation details
            self._parse_ssh_output(result)

            # Determine if handshake succeeded
            # Even if authentication fails, handshake might have succeeded
            if self._handshake_succeeded(result.raw_output):
                result.status = ConnectionStatus.SUCCESS
                # Store server algorithm info from first successful connection
                if not self.server_algorithms and result.kex_algorithms_server:
                    self.server_algorithms = {
                        'kex': result.kex_algorithms_server,
                        'ciphers': result.ciphers_offered_server,
                        'host_keys': result.host_key_algorithms_server
                    }
            else:
                result.status = ConnectionStatus.FAILED
                error_msg, failure_reason = self._extract_error(result.raw_output)
                result.error_message = error_msg
                result.failure_reason = failure_reason

        except subprocess.TimeoutExpired:
            result.status = ConnectionStatus.TIMEOUT
            result.error_message = f"Connection timed out after {self.timeout} seconds"
            # Try to parse partial output for error details
            if result.raw_output:
                self._parse_ssh_output(result)
                error_msg, failure_reason = self._extract_error(result.raw_output)
                if failure_reason:
                    result.failure_reason = failure_reason
                    result.error_message += f" - {failure_reason}"
            else:
                # No output at all - likely algorithm incompatibility
                result.failure_reason = "No handshake output (likely algorithm incompatibility)"
                if self.server_algorithms:
                    # Include server requirements in error message
                    kex_list = ', '.join(self.server_algorithms['kex'][:3]) if self.server_algorithms['kex'] else 'unknown'
                    cipher_list = ', '.join(self.server_algorithms['ciphers'][:3]) if self.server_algorithms['ciphers'] else 'unknown'
                    result.error_message += f". Server requires modern algorithms - KEX: {kex_list}...; Ciphers: {cipher_list}..."
                else:
                    result.error_message += ". Client may not support server's cryptographic algorithms"

        except Exception as e:
            result.status = ConnectionStatus.ERROR
            result.error_message = str(e)
            logger.error(f"Error testing {client}: {e}")

        return result

    def _parse_ssh_output(self, result: SSHTestResult):
        """Parse SSH verbose output to extract cipher and KEX details"""
        output = result.raw_output

        # Extract SSH protocol version
        # Look for patterns like "Remote protocol version 2.0" or "SSH2_MSG_"
        proto_match = re.search(r'Remote protocol version ([\d.]+)', output)
        if proto_match:
            result.ssh_protocol_version = proto_match.group(1)
        elif 'SSH2_MSG_' in output:
            result.ssh_protocol_version = "2.0"
        elif 'SSH-1.' in output:
            result.ssh_protocol_version = "1.x"

        # Extract KEX algorithms (client's offer)
        kex_client_match = re.search(r'kex: client->server (.+?)(?:\r?\n|$)', output, re.MULTILINE)
        if kex_client_match:
            result.kex_algorithms_client = [k.strip() for k in kex_client_match.group(1).split(',')]

        # Extract KEX algorithms (server's list)
        kex_server_match = re.search(r'kex: server->client (.+?)(?:\r?\n|$)', output, re.MULTILINE)
        if not kex_server_match:
            kex_server_match = re.search(r'kex: .* their list: (.+)', output)
        if kex_server_match:
            result.kex_algorithms_server = [k.strip() for k in kex_server_match.group(1).split(',')]

        # Extract selected KEX
        kex_selected = re.search(r'kex: algorithm: (.+)', output)
        if kex_selected:
            result.selected_kex = kex_selected.group(1).strip()

        # Extract ciphers client to server
        cipher_ctos_match = re.search(r'ciphers ctos: (.+)', output)
        if cipher_ctos_match:
            result.ciphers_offered_client = [c.strip() for c in cipher_ctos_match.group(1).split(',')]

        # Extract ciphers server to client
        cipher_stoc_match = re.search(r'ciphers stoc: (.+)', output)
        if cipher_stoc_match:
            result.ciphers_offered_server = [c.strip() for c in cipher_stoc_match.group(1).split(',')]

        # Extract selected cipher (client to server)
        cipher_selected = re.search(r'cipher: (.+)', output)
        if cipher_selected:
            result.selected_cipher = cipher_selected.group(1).strip()

        # Extract host key algorithms (client)
        hostkey_client_match = re.search(r'host key algorithms: (.+)', output)
        if hostkey_client_match:
            result.host_key_algorithms_client = [h.strip() for h in hostkey_client_match.group(1).split(',')]

        # Extract host key algorithms (server)
        hostkey_server_match = re.search(r'host key algorithms: server->client (.+)', output)
        if hostkey_server_match:
            result.host_key_algorithms_server = [h.strip() for h in hostkey_server_match.group(1).split(',')]

        # Extract selected host key algorithm
        hostkey_selected = re.search(r'host key algorithm: (.+)', output)
        if not hostkey_selected:
            hostkey_selected = re.search(r'Server host key: (\S+)', output)
        if hostkey_selected:
            result.selected_host_key = hostkey_selected.group(1).strip()

    def _handshake_succeeded(self, output: str) -> bool:
        """
        Determine if SSH handshake succeeded based on output

        A successful handshake means:
        - Key exchange completed
        - Cipher negotiated
        - Host key verified

        Even if authentication fails, handshake can succeed.
        """
        # Look for indicators of successful handshake
        success_indicators = [
            r'SSH2_MSG_NEWKEYS sent',
            r'SSH2_MSG_NEWKEYS received',
            r'expecting SSH2_MSG_KEX_DH_GEX_GROUP',
            r'kex: algorithm:',
            r'cipher:'
        ]

        # Look for fatal errors that indicate handshake failure
        failure_indicators = [
            r'Connection timed out',
            r'Connection refused',
            r'Connection closed by',
            r'no matching cipher found',
            r'no matching key exchange method found',
            r'no matching host key type found',
            r'Unable to negotiate'
        ]

        # Check for failures first
        for pattern in failure_indicators:
            if re.search(pattern, output, re.IGNORECASE):
                return False

        # Check for success indicators
        success_count = sum(1 for pattern in success_indicators
                          if re.search(pattern, output, re.IGNORECASE))

        return success_count >= 2  # At least 2 success indicators

    def _extract_error(self, output: str) -> Tuple[str, Optional[str]]:
        """
        Extract error message and specific failure reason from SSH output

        Returns:
            Tuple of (error_message, failure_reason)
        """
        failure_reason = None
        error_message = "Unknown error"

        # Check for specific incompatibility errors
        if re.search(r'no matching cipher found', output, re.IGNORECASE):
            failure_reason = "No compatible cipher algorithms"
            # Try to extract which ciphers were attempted
            cipher_match = re.search(r'Their offer: (.+)', output)
            if cipher_match:
                failure_reason += f" (Server offers: {cipher_match.group(1).strip()})"

        elif re.search(r'no matching key exchange method found', output, re.IGNORECASE):
            failure_reason = "No compatible KEX algorithms"
            kex_match = re.search(r'Their offer: (.+)', output)
            if kex_match:
                failure_reason += f" (Server offers: {kex_match.group(1).strip()})"

        elif re.search(r'no matching host key type found', output, re.IGNORECASE):
            failure_reason = "No compatible host key algorithms"
            hostkey_match = re.search(r'Their offer: (.+)', output)
            if hostkey_match:
                failure_reason += f" (Server offers: {hostkey_match.group(1).strip()})"

        elif re.search(r'no matching MAC found', output, re.IGNORECASE):
            failure_reason = "No compatible MAC (message authentication code) algorithms"

        elif re.search(r'Protocol major versions differ', output, re.IGNORECASE):
            failure_reason = "SSH protocol version mismatch"
            proto_match = re.search(r'Remote: (\S+)', output)
            if proto_match:
                failure_reason += f" (Server uses: {proto_match.group(1)})"

        elif re.search(r'Unable to negotiate', output, re.IGNORECASE):
            failure_reason = "Unable to negotiate connection parameters"
            # Extract what failed to negotiate
            nego_match = re.search(r'Unable to negotiate.*?: (.+)', output)
            if nego_match:
                failure_reason += f" ({nego_match.group(1).strip()})"

        elif re.search(r'Connection refused', output, re.IGNORECASE):
            failure_reason = "Connection refused (server not accessible or not accepting connections)"

        elif re.search(r'Connection timed out', output, re.IGNORECASE):
            failure_reason = "Connection timeout (network issue or firewall blocking)"

        elif re.search(r'Connection closed by', output, re.IGNORECASE):
            failure_reason = "Connection closed by remote host (possibly banned or rate-limited)"

        # Extract general error message
        error_patterns = [
            (r'fatal: (.+)', 'fatal'),
            (r'ssh: (.+)', 'ssh'),
            (r'error: (.+)', 'error'),
            (r'Unable to negotiate: (.+)', 'negotiate')
        ]

        for pattern, _ in error_patterns:
            match = re.search(pattern, output, re.IGNORECASE | re.MULTILINE)
            if match:
                error_message = match.group(1).strip()
                # Clean up error message (remove extra whitespace, newlines)
                error_message = ' '.join(error_message.split())
                break

        return error_message, failure_reason


class ReportGenerator:
    """Generates audit reports in various formats"""

    def __init__(self, target: str, results: List[SSHTestResult]):
        self.target = target
        self.results = results
        self.timestamp = datetime.now()

    def generate_console_report(self) -> str:
        """Generate human-readable console report"""
        lines = []
        lines.append("=" * 80)
        lines.append(f"SSH Audit Report for {self.target}")
        lines.append(f"Generated: {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("=" * 80)
        lines.append("")

        # Summary
        total = len(self.results)
        successful = sum(1 for r in self.results if r.status == ConnectionStatus.SUCCESS)
        failed = sum(1 for r in self.results if r.status == ConnectionStatus.FAILED)
        errors = sum(1 for r in self.results if r.status == ConnectionStatus.ERROR)
        timeouts = sum(1 for r in self.results if r.status == ConnectionStatus.TIMEOUT)

        lines.append(f"Summary:")
        lines.append(f"  Total clients tested: {total}")
        lines.append(f"  Successful:           {successful}")
        lines.append(f"  Failed:               {failed}")
        lines.append(f"  Errors:               {errors}")
        lines.append(f"  Timeouts:             {timeouts}")
        lines.append("")

        # Detailed results
        lines.append("Detailed Results:")
        lines.append("-" * 80)

        for result in self.results:
            lines.append(f"\n{result.client_version.name}")
            lines.append(f"  Client Version:    {result.client_version.version}")
            lines.append(f"  Status:            {result.status.value.upper()}")

            if result.ssh_protocol_version:
                lines.append(f"  SSH Protocol:      {result.ssh_protocol_version}")

            if result.status == ConnectionStatus.SUCCESS:
                lines.append(f"  Handshake Time:    {result.handshake_time:.2f}s")
                if result.selected_kex:
                    lines.append(f"  KEX Algorithm:     {result.selected_kex}")
                if result.selected_cipher:
                    lines.append(f"  Cipher:            {result.selected_cipher}")
                if result.selected_host_key:
                    lines.append(f"  Host Key Type:     {result.selected_host_key}")

                # Show offered algorithms if available
                if result.kex_algorithms_server:
                    lines.append(f"  Server KEX Offer:  {', '.join(result.kex_algorithms_server[:3])}{'...' if len(result.kex_algorithms_server) > 3 else ''}")
                if result.ciphers_offered_server:
                    lines.append(f"  Server Ciphers:    {', '.join(result.ciphers_offered_server[:3])}{'...' if len(result.ciphers_offered_server) > 3 else ''}")

            else:
                # Show failure details
                if result.failure_reason:
                    lines.append(f"  Failure Reason:    {result.failure_reason}")
                if result.error_message:
                    lines.append(f"  Error Details:     {result.error_message}")

                # Show what the client offered if connection failed
                if result.kex_algorithms_client:
                    lines.append(f"  Client KEX:        {', '.join(result.kex_algorithms_client[:3])}{'...' if len(result.kex_algorithms_client) > 3 else ''}")
                if result.ciphers_offered_client:
                    lines.append(f"  Client Ciphers:    {', '.join(result.ciphers_offered_client[:3])}{'...' if len(result.ciphers_offered_client) > 3 else ''}")

        lines.append("")
        lines.append("=" * 80)

        return "\n".join(lines)

    def generate_json_report(self) -> str:
        """Generate JSON report"""
        report = {
            'target': self.target,
            'timestamp': self.timestamp.isoformat(),
            'summary': {
                'total': len(self.results),
                'successful': sum(1 for r in self.results if r.status == ConnectionStatus.SUCCESS),
                'failed': sum(1 for r in self.results if r.status == ConnectionStatus.FAILED),
                'errors': sum(1 for r in self.results if r.status == ConnectionStatus.ERROR),
                'timeouts': sum(1 for r in self.results if r.status == ConnectionStatus.TIMEOUT)
            },
            'results': [r.to_dict() for r in self.results]
        }

        return json.dumps(report, indent=2)

    def generate_markdown_report(self) -> str:
        """Generate Markdown report"""
        lines = []
        lines.append(f"# SSH Audit Report for {self.target}")
        lines.append(f"\n**Generated:** {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')}\n")

        # Summary table
        lines.append("## Summary\n")
        lines.append("| Metric | Count |")
        lines.append("|--------|-------|")
        lines.append(f"| Total Clients Tested | {len(self.results)} |")
        lines.append(f"| Successful | {sum(1 for r in self.results if r.status == ConnectionStatus.SUCCESS)} |")
        lines.append(f"| Failed | {sum(1 for r in self.results if r.status == ConnectionStatus.FAILED)} |")
        lines.append(f"| Errors | {sum(1 for r in self.results if r.status == ConnectionStatus.ERROR)} |")
        lines.append(f"| Timeouts | {sum(1 for r in self.results if r.status == ConnectionStatus.TIMEOUT)} |")
        lines.append("")

        # Detailed results table
        lines.append("## Detailed Results\n")
        lines.append("| Client | Version | Status | Protocol | KEX | Cipher | Host Key | Time |")
        lines.append("|--------|---------|--------|----------|-----|--------|----------|------|")

        for result in self.results:
            status_emoji = {
                ConnectionStatus.SUCCESS: "✅",
                ConnectionStatus.FAILED: "❌",
                ConnectionStatus.ERROR: "⚠️",
                ConnectionStatus.TIMEOUT: "⏱️"
            }

            emoji = status_emoji.get(result.status, "❓")
            time_str = f"{result.handshake_time:.2f}s" if result.handshake_time else "N/A"
            protocol = result.ssh_protocol_version or "N/A"

            lines.append(
                f"| {result.client_version.name} | "
                f"{result.client_version.version} | "
                f"{emoji} {result.status.value} | "
                f"{protocol} | "
                f"{result.selected_kex or 'N/A'} | "
                f"{result.selected_cipher or 'N/A'} | "
                f"{result.selected_host_key or 'N/A'} | "
                f"{time_str} |"
            )

        lines.append("")

        # Failures section with detailed reasons
        failures = [r for r in self.results if r.status != ConnectionStatus.SUCCESS]
        if failures:
            lines.append("## Connection Failures\n")
            for result in failures:
                lines.append(f"### {result.client_version.name} ({result.client_version.version})\n")
                lines.append(f"**Status:** {result.status.value}\n")

                if result.failure_reason:
                    lines.append(f"**Failure Reason:** {result.failure_reason}\n")

                if result.error_message:
                    lines.append(f"**Error Details:**")
                    lines.append(f"```\n{result.error_message}\n```\n")

                # Show client capabilities for troubleshooting
                if result.kex_algorithms_client:
                    lines.append(f"**Client KEX Algorithms:** {', '.join(result.kex_algorithms_client)}\n")
                if result.ciphers_offered_client:
                    lines.append(f"**Client Ciphers:** {', '.join(result.ciphers_offered_client)}\n")
                if result.host_key_algorithms_client:
                    lines.append(f"**Client Host Key Types:** {', '.join(result.host_key_algorithms_client)}\n")

                lines.append("")

        # Success details section
        successes = [r for r in self.results if r.status == ConnectionStatus.SUCCESS]
        if successes:
            lines.append("## Successful Connections\n")
            for result in successes:
                lines.append(f"### {result.client_version.name} ({result.client_version.version})\n")
                lines.append(f"- **SSH Protocol:** {result.ssh_protocol_version or 'N/A'}")
                lines.append(f"- **KEX Algorithm:** {result.selected_kex or 'N/A'}")
                lines.append(f"- **Cipher:** {result.selected_cipher or 'N/A'}")
                lines.append(f"- **Host Key:** {result.selected_host_key or 'N/A'}")
                lines.append(f"- **Handshake Time:** {result.handshake_time:.2f}s" if result.handshake_time else "- **Handshake Time:** N/A")
                lines.append("")

        return "\n".join(lines)

    def save_report(self, filename: str, format: str = "txt"):
        """Save report to file"""
        if format == "json":
            content = self.generate_json_report()
        elif format == "md" or format == "markdown":
            content = self.generate_markdown_report()
        else:
            content = self.generate_console_report()

        with open(filename, 'w') as f:
            f.write(content)

        logger.info(f"Report saved to: {filename}")


def parse_target(target: str) -> Tuple[str, int]:
    """
    Parse target string to extract host and port

    Supports formats:
    - hostname
    - hostname:port
    - ip.address
    - ip.address:port

    Returns:
        Tuple of (host, port)
    """
    if ':' in target:
        host, port_str = target.rsplit(':', 1)
        try:
            port = int(port_str)
            if not (1 <= port <= 65535):
                raise ValueError(f"Port must be between 1 and 65535, got {port}")
            return host, port
        except ValueError as e:
            logger.error(f"Invalid port in target '{target}': {e}")
            sys.exit(1)

    return target, 22  # Default SSH port


def main():
    """Main entry point for sshaudit tool"""
    parser = argparse.ArgumentParser(
        description='SSH Server Audit Tool - Test connectivity with multiple SSH client versions',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sshaudit example.com
  sshaudit example.com:2222
  sshaudit 192.168.1.100
  sshaudit example.com --clients-dir ~/custom/ssh-clients
  sshaudit example.com --output report.json --format json
  sshaudit example.com --timeout 30 --verbose
        """
    )

    parser.add_argument(
        'target',
        help='Target SSH server (hostname or IP, optionally with :port)'
    )

    parser.add_argument(
        '--clients-dir',
        type=str,
        default='~/ssh-clients',
        help='Directory containing SSH client versions (default: ~/ssh-clients)'
    )

    parser.add_argument(
        '--timeout',
        type=int,
        default=10,
        help='Connection timeout in seconds (default: 10)'
    )

    parser.add_argument(
        '--output', '-o',
        type=str,
        help='Output file for report (default: print to console)'
    )

    parser.add_argument(
        '--format', '-f',
        choices=['txt', 'json', 'md', 'markdown'],
        default='txt',
        help='Report format (default: txt)'
    )

    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose logging'
    )

    parser.add_argument(
        '--clients',
        type=str,
        nargs='+',
        help='Test only specific client versions (e.g., openssh-7.6p1 openssh-8.2p1)'
    )

    args = parser.parse_args()

    # Configure logging level
    if args.verbose:
        logger.setLevel(logging.DEBUG)

    # Parse target
    host, port = parse_target(args.target)
    logger.info(f"Target: {host}:{port}")

    # Expand home directory in clients path
    clients_dir = Path(args.clients_dir).expanduser()
    logger.info(f"SSH clients directory: {clients_dir}")

    # Discover SSH clients
    discovery = SSHClientDiscovery(clients_dir)
    all_clients = discovery.discover_clients()

    if not all_clients:
        logger.error(f"No SSH clients found in {clients_dir}")
        logger.error(f"Expected structure: {clients_dir}/openssh-X.Xp1/bin/ssh")
        sys.exit(1)

    # Filter clients if specific ones requested
    if args.clients:
        requested = set(args.clients)
        clients = [c for c in all_clients if c.name in requested]

        if not clients:
            logger.error(f"None of the requested clients found: {args.clients}")
            logger.error(f"Available clients: {[c.name for c in all_clients]}")
            sys.exit(1)
    else:
        clients = all_clients

    logger.info(f"Testing {len(clients)} SSH client(s)")

    # Test each client
    tester = SSHTester(host, port, args.timeout)
    results = []

    for client in clients:
        logger.info(f"Testing {client.name}...")
        result = tester.test_client(client)
        results.append(result)

        # Log immediate result
        status_symbol = {
            ConnectionStatus.SUCCESS: "✓",
            ConnectionStatus.FAILED: "✗",
            ConnectionStatus.ERROR: "!",
            ConnectionStatus.TIMEOUT: "⏱"
        }
        symbol = status_symbol.get(result.status, "?")
        logger.info(f"  {symbol} {result.status.value}")

    # Generate report
    reporter = ReportGenerator(f"{host}:{port}", results)

    if args.output:
        reporter.save_report(args.output, args.format)
        # Also print summary to console
        print(reporter.generate_console_report())
    else:
        # Print to console
        if args.format == 'json':
            print(reporter.generate_json_report())
        elif args.format in ('md', 'markdown'):
            print(reporter.generate_markdown_report())
        else:
            print(reporter.generate_console_report())

    # Exit with appropriate code
    successful = sum(1 for r in results if r.status == ConnectionStatus.SUCCESS)
    if successful == 0:
        sys.exit(1)  # All tests failed
    elif successful < len(results):
        sys.exit(2)  # Some tests failed
    else:
        sys.exit(0)  # All tests passed


if __name__ == '__main__':
    main()
