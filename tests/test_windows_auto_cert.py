"""Real Windows ACL, pinned tool and scoped firewall/watchdog smoke tests.

Uses an ephemeral test port and no CA account or production issuance.
"""
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
import uuid
from tapik_bridge import auto_cert as ac


@unittest.skipUnless(sys.platform == 'win32' and os.environ.get('TAPIK_WINDOWS_CERT_SMOKE') == '1',
                     'Windows admin smoke tests are explicitly enabled in CI')
class WindowsCertificateSmoke(unittest.TestCase):
    def test_secure_acl_pinned_tool_and_real_firewall_watchdog(self):
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d) / 'private'
            ac.secure_directory(directory)
            self.assertEqual(ac.powershell(f'(Get-Acl -LiteralPath {ac.ps(directory)}).AreAccessRulesProtected'), 'True')
            binary = ac.ensure_lego(directory)
            version = ac.run_process([binary, '--version'])
            self.assertEqual(version.returncode, 0, version.stderr)
            self.assertIn(ac.LEGO_VERSION, version.stdout + version.stderr)
            help_output = ac.run_process([binary, 'run', '--help'])
            self.assertEqual(help_output.returncode, 0)
            for option in ['--profile', '--http', '--domains']:
                self.assertIn(option, help_output.stdout)
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
                lease = ac.FirewallLease('smoke' + uuid.uuid4().hex[:12], port, binary)
                try:
                    lease.acquire()
                    result = ac.powershell(f"(Get-NetFirewallRule -Name {ac.ps(lease.name)}).Action.ToString()")
                    self.assertEqual(result, 'Allow')
                    # Run the installed crash watchdog itself, without waiting 15 minutes.
                    ac.powershell(f'Start-ScheduledTask -TaskName {ac.ps(lease.task)}')
                    import time
                    for _ in range(20):
                        remaining = ac.powershell(f'@(Get-NetFirewallRule -Name {ac.ps(lease.name)} -ErrorAction SilentlyContinue).Count')
                        if remaining == '0': break
                        time.sleep(.5)
                    self.assertEqual(remaining, '0', 'The SYSTEM crash watchdog must remove the rule')
                finally:
                    lease.release()
                self.assertEqual(ac.powershell(f'@(Get-ScheduledTask -TaskName {ac.ps(lease.task)} -ErrorAction SilentlyContinue).Count'), '0')
