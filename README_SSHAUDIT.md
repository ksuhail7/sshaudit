# SSH Audit Tool

A Python tool to audit SSH servers by testing connectivity with multiple versions of SSH clients.

## Overview

`sshaudit` tests whether different versions of SSH clients can successfully establish connections to a target SSH server. It reports on cipher and key exchange (KEX) algorithm compatibility without requiring authentication credentials.

## Features

- **Multiple Client Testing**: Automatically discovers and tests all SSH client versions in `~/ssh-clients/`
- **Detailed Analysis**: Reports on:
  - KEX algorithms negotiated
  - Ciphers selected
  - Host key algorithms used
  - Handshake timing
- **Multiple Report Formats**: Text, JSON, and Markdown
- **Configurable**: Customizable timeout, client selection, and output location
- **No Authentication Required**: Tests only the SSH handshake phase

## Installation

The tool requires Python 3.7+ and uses only standard library modules.

```bash
# Make the script executable
chmod +x sshaudit.py

# Optionally create a symlink for easier access
ln -s $(pwd)/sshaudit.py ~/bin/sshaudit
```

## Prerequisites

SSH client binaries must be installed in the expected directory structure:

```
~/ssh-clients/
├── openssh-5.8p2/
│   └── bin/
│       └── ssh
├── openssh-6.7p1/
│   └── bin/
│       └── ssh
├── openssh-7.6p1/
│   └── bin/
│       └── ssh
└── ...
```

Use the `build_all.bash` script to build these clients.

## Usage

### Basic Usage

```bash
# Test SSH server on default port (22)
./sshaudit.py example.com

# Test SSH server on custom port
./sshaudit.py example.com:2222

# Test with IP address
./sshaudit.py 192.168.1.100
```

### Advanced Options

```bash
# Use custom SSH clients directory
./sshaudit.py example.com --clients-dir ~/custom/ssh-clients

# Set connection timeout (default: 10 seconds)
./sshaudit.py example.com --timeout 30

# Test only specific client versions
./sshaudit.py example.com --clients openssh-7.6p1 openssh-8.2p1

# Save report to file
./sshaudit.py example.com --output report.txt

# Generate JSON report
./sshaudit.py example.com --output report.json --format json

# Generate Markdown report
./sshaudit.py example.com --output report.md --format markdown

# Verbose output for debugging
./sshaudit.py example.com --verbose
```

## Output Formats

### Text Format (Default)

```
================================================================================
SSH Audit Report for example.com:22
Generated: 2025-11-12 13:15:30
================================================================================

Summary:
  Total clients tested: 5
  Successful:           5
  Failed:               0
  Errors:               0
  Timeouts:             0

Detailed Results:
--------------------------------------------------------------------------------

openssh-5.8p2
  Version:     5.8p2
  Status:      SUCCESS
  Handshake:   0.45s
  KEX:         diffie-hellman-group-exchange-sha256
  Cipher:      aes128-ctr
  Host Key:    ssh-rsa
...
```

### JSON Format

```json
{
  "target": "example.com:22",
  "timestamp": "2025-11-12T13:15:30.123456",
  "summary": {
    "total": 5,
    "successful": 5,
    "failed": 0,
    "errors": 0,
    "timeouts": 0
  },
  "results": [
    {
      "client": "openssh-5.8p2 (5.8p2)",
      "status": "success",
      "selected_kex": "diffie-hellman-group-exchange-sha256",
      "selected_cipher": "aes128-ctr",
      "handshake_time": 0.45
    }
  ]
}
```

### Markdown Format

```markdown
# SSH Audit Report for example.com:22

**Generated:** 2025-11-12 13:15:30

## Summary

| Metric | Count |
|--------|-------|
| Total Clients Tested | 5 |
| Successful | 5 |
| Failed | 0 |

## Detailed Results

| Client | Version | Status | KEX | Cipher | Host Key | Time |
|--------|---------|--------|-----|--------|----------|------|
| openssh-5.8p2 | 5.8p2 | ✅ success | diffie-hellman-group-exchange-sha256 | aes128-ctr | ssh-rsa | 0.45s |
...
```

## Exit Codes

- `0`: All tests passed
- `1`: All tests failed
- `2`: Some tests passed, some failed

## How It Works

1. **Discovery**: Scans `~/ssh-clients/` for SSH client binaries
2. **Version Detection**: Extracts version information from each client
3. **Connection Testing**: For each client:
   - Attempts SSH connection with verbose logging (`-vvv`)
   - Uses non-interactive mode with no authentication attempts
   - Captures handshake negotiation details
   - Parses output to extract KEX, cipher, and host key algorithms
4. **Report Generation**: Compiles results into requested format

## Testing Strategy

The tool tests SSH **handshake** success, not authentication. A successful test means:

- ✅ TCP connection established
- ✅ SSH protocol version exchanged
- ✅ Key exchange (KEX) completed
- ✅ Cipher negotiated
- ✅ Host key verified

Authentication is intentionally skipped to allow testing without credentials.

## Use Cases

- **Compatibility Testing**: Verify which SSH client versions can connect to your server
- **Security Auditing**: Identify weak ciphers or KEX algorithms still accepted
- **Migration Planning**: Test before upgrading SSH clients or servers
- **Troubleshooting**: Diagnose connectivity issues between different SSH versions
- **Compliance Checking**: Verify server meets security policy requirements

## Limitations

- Only tests handshake phase (not full authentication)
- Requires SSH clients to be pre-installed
- Does not test all possible cipher/KEX combinations
- Server must be reachable over the network

## Examples

### Test a server and save JSON report

```bash
./sshaudit.py ssh.example.com --output audit.json --format json
```

### Test only newer clients

```bash
./sshaudit.py ssh.example.com --clients openssh-8.2p1 openssh-9.9p2
```

### Test with increased timeout for slow networks

```bash
./sshaudit.py remote-server.com --timeout 30 --verbose
```

### Generate Markdown report for documentation

```bash
./sshaudit.py production-ssh.com --output SSH_AUDIT.md --format markdown
```

## Troubleshooting

### No clients found

```
ERROR - No SSH clients found in /Users/username/ssh-clients
```

**Solution**: Build SSH clients using `build_all.bash` script:

```bash
# Edit build_all.bash and uncomment desired versions
bash build_all.bash
```

### Connection timeouts

```
Status: TIMEOUT
Error: Connection timed out after 10 seconds
```

**Solution**: Increase timeout or check network connectivity:

```bash
./sshaudit.py example.com --timeout 30
```

### Permission denied

```
ERROR - Permission denied when executing SSH binary
```

**Solution**: Ensure SSH binaries are executable:

```bash
chmod +x ~/ssh-clients/*/bin/ssh
```

## Architecture

The tool is organized into modular classes:

- **`SSHClientDiscovery`**: Discovers SSH client versions
- **`SSHTester`**: Executes SSH connection tests
- **`SSHTestResult`**: Data class for test results
- **`ReportGenerator`**: Generates reports in various formats
- **`ConnectionStatus`**: Enum for test outcomes

## Contributing

The tool is designed to be extensible. To add new features:

1. **New Report Format**: Extend `ReportGenerator` class
2. **Additional Tests**: Extend `SSHTester` with new test methods
3. **Custom Parsers**: Add parsing logic to `_parse_ssh_output()`

## License

This tool is provided as-is for SSH server auditing purposes.

## See Also

- `build_all.bash` - Script to build multiple SSH client versions
- OpenSSH documentation: https://www.openssh.com/
- SSH Protocol RFC: https://www.rfc-editor.org/rfc/rfc4253
