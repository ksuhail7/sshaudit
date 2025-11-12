#!/bin/bash
#
# Example usage of sshaudit tool
# Demonstrates various ways to use the SSH audit tool
#

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SSHAUDIT="$SCRIPT_DIR/sshaudit.py"

echo "=========================================="
echo "SSH Audit Tool - Usage Examples"
echo "=========================================="
echo ""

# Check if sshaudit exists
if [ ! -f "$SSHAUDIT" ]; then
    echo "Error: sshaudit.py not found at $SSHAUDIT"
    exit 1
fi

# Example 1: Basic usage - test localhost
echo "Example 1: Test SSH server (localhost)"
echo "Command: $SSHAUDIT localhost"
echo ""
# Uncomment to run:
# python3 "$SSHAUDIT" localhost

# Example 2: Test with custom port
echo "Example 2: Test SSH server on custom port"
echo "Command: $SSHAUDIT example.com:2222"
echo ""
# Uncomment to run:
# python3 "$SSHAUDIT" example.com:2222

# Example 3: Test specific clients only
echo "Example 3: Test with specific SSH client versions"
echo "Command: $SSHAUDIT localhost --clients openssh-7.6p1 openssh-8.2p1"
echo ""
# Uncomment to run:
# python3 "$SSHAUDIT" localhost --clients openssh-7.6p1 openssh-8.2p1

# Example 4: Generate JSON report
echo "Example 4: Generate JSON report"
echo "Command: $SSHAUDIT localhost --output ssh_audit.json --format json"
echo ""
# Uncomment to run:
# python3 "$SSHAUDIT" localhost --output ssh_audit.json --format json

# Example 5: Generate Markdown report
echo "Example 5: Generate Markdown report"
echo "Command: $SSHAUDIT localhost --output SSH_AUDIT.md --format markdown"
echo ""
# Uncomment to run:
# python3 "$SSHAUDIT" localhost --output SSH_AUDIT.md --format markdown

# Example 6: Verbose mode for debugging
echo "Example 6: Run with verbose output"
echo "Command: $SSHAUDIT localhost --verbose"
echo ""
# Uncomment to run:
# python3 "$SSHAUDIT" localhost --verbose

# Example 7: Custom timeout for slow networks
echo "Example 7: Use custom timeout"
echo "Command: $SSHAUDIT remote-server.com --timeout 30"
echo ""
# Uncomment to run:
# python3 "$SSHAUDIT" remote-server.com --timeout 30

# Example 8: List available SSH clients
echo "Example 8: Check available SSH clients"
echo "Command: ls -la ~/ssh-clients/*/bin/ssh"
echo ""
ls -la ~/ssh-clients/*/bin/ssh 2>/dev/null || echo "No SSH clients found in ~/ssh-clients"

echo ""
echo "=========================================="
echo "To run any example, uncomment the corresponding line in this script"
echo "or copy the command and run it directly."
echo "=========================================="
echo ""
echo "Quick Start:"
echo "  1. Ensure SSH clients are built (use build_all.bash)"
echo "  2. Run: python3 $SSHAUDIT localhost"
echo "  3. Or: python3 $SSHAUDIT your-ssh-server.com"
echo ""
