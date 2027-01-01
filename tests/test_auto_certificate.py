"""Local certificate lifecycle tests: no production CA requests or public listeners."""
import asyncio
import datetime as dt
import json
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch, AsyncMock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import ipaddress

from tapik_bridge import auto_cert as ac
from tapik_bridge.server import BridgeServer

IP = '8.8.8.8'


def make_certificate(folder, ip=IP, days=6, san=True):
    folder = Path(folder); folder.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ip)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=2))
            .not_valid_after(now + dt.timedelta(days=days)))
    if san:
        cert = cert.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]), critical=False)
    cert = cert.sign(key, hashes.SHA256())
    (folder / f'{ip}.crt').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / f'{ip}.key').write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return folder / f'{ip}.crt', folder / f'{ip}.key'


class CertificateValidation(unittest.TestCase):
    def test_san_expiry_and_private_key_are_checked_before_activation(self):
        with tempfile.TemporaryDirectory() as d:
            cert, key = make_certificate(d)
            context, expiry = ac.certificate_info(cert, key, IP)
            self.assertIsInstance(context, ssl.SSLContext)
            with self.assertRaises(ac.CertificateError): ac.certificate_info(cert, key, '1.1.1.1')
            _, wrong_key = make_certificate(Path(d) / 'other')
            with self.assertRaises(ac.CertificateError): ac.certificate_info(cert, wrong_key, IP)
            cert, key = make_certificate(d, san=False)
            with self.assertRaises(ac.CertificateError): ac.certificate_info(cert, key, IP)
            cert, key = make_certificate(d, days=-1)
            with self.assertRaises(ac.CertificateError): ac.certificate_info(cert, key, IP)

    def test_legacy_cryptography_utc_dates_keep_validation(self):
        # Simulate cryptography <=41's API with a real signed certificate.
        # Modern and legacy paths must produce the same expiry and reject
        # expired certs, wrong SAN or mismatched key before activation.
        class LegacyCertificate:
            def __init__(self, leaf):
                self.extensions = leaf.extensions
                self.public_key = leaf.public_key
                self.not_valid_before = leaf.not_valid_before_utc.replace(tzinfo=None)
                self.not_valid_after = leaf.not_valid_after_utc.replace(tzinfo=None)
        with tempfile.TemporaryDirectory() as d:
            cert, key = make_certificate(d)
            expected = ac.certificate_info(cert, key, IP)[1]
            legacy = LegacyCertificate(x509.load_pem_x509_certificate(cert.read_bytes()))
            with patch.object(x509,'load_pem_x509_certificate',return_value=legacy):
                context, expiry = ac.certificate_info(cert,key,IP)
                self.assertIsInstance(context,ssl.SSLContext)
                self.assertEqual(expiry,expected)
                with self.assertRaises(ac.CertificateError): ac.certificate_info(cert,key,'1.1.1.1')
                _, wrong = make_certificate(Path(d)/'other')
                with self.assertRaises(ac.CertificateError): ac.certificate_info(cert,wrong,IP)
                legacy.not_valid_after = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) - dt.timedelta(seconds=1)
                with self.assertRaises(ac.CertificateError): ac.certificate_info(cert,key,IP)
                legacy.not_valid_after = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) + dt.timedelta(days=1)
                legacy.not_valid_before = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) + dt.timedelta(hours=1)
                with self.assertRaises(ac.CertificateError): ac.certificate_info(cert,key,IP)

    def test_public_ip_consensus_never_accepts_local_or_disagreeing_addresses(self):
        with patch.object(ac, 'read_url', side_effect=[b'127.0.0.1', IP.encode(), IP.encode()]):
            self.assertEqual(ac.discover_ip(), IP)
        with patch.object(ac, 'read_url', side_effect=[b'1.1.1.1', IP.encode(), b'9.9.9.9']):
            with self.assertRaises(ac.CertificateError): ac.discover_ip()
        for ip in ['192.168.1.1', '127.0.0.1', '100.64.0.1', '::1', 'not-an-ip']:
            with self.assertRaises(ac.CertificateError): ac.public_ipv4(ip)

    def test_unverified_lego_is_never_installed(self):
        with tempfile.TemporaryDirectory() as d, patch.object(ac, 'read_url', return_value=b'untrusted'), patch.object(ac.platform, 'machine', return_value='AMD64'):
            with self.assertRaises(ac.CertificateError): ac.ensure_lego(d)
            self.assertFalse((Path(d) / 'lego.exe').exists())

    def test_exact_owned_firewall_rules_and_watchdog_before_open(self):
        with patch.object(ac, 'powershell', return_value='') as run:
            lease = ac.FirewallLease('abc123', 80, 'lego.exe')
            lease.acquire(); lease.release()
            script = run.call_args_list[0].args[0]
            self.assertLess(script.index('Register-ScheduledTask'), script.index('New-NetFirewallRule'))
            self.assertIn("-User 'SYSTEM'", script)
            self.assertIn('AddMinutes(15)', script)
            self.assertIn('-Program', script)
            self.assertIn("-Name 'TapikCert-abc123-80'", script)
            self.assertNotIn('Set-NetFirewallProfile', script)
            self.assertNotIn('Stop-Service', script)
            self.assertNotIn('-Name *', script)

    def test_parallel_managers_cannot_share_certificate_state(self):
        with tempfile.TemporaryDirectory() as d:
            first = ac.InstallationLock(Path(d) / 'lock'); second = ac.InstallationLock(Path(d) / 'lock')
            first.acquire()
            try:
                with self.assertRaises(ac.CertificateError): second.acquire()
            finally: first.release()
            second.acquire(); second.release()


class CertificateLifecycle(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.server = BridgeServer(str(Path(self.tmp.name) / 'config.json'))
        self.server.apply_config({'port': 443, 'users': [{'name': 'u', 'password': 'p'}]})
        self.server.data_dir = self.tmp.name
        self.manager = ac.AutoCertificate(self.server)
        self.manager.directory.mkdir()
        self.native_context = self.server.ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.leases = patch.object(ac, 'FirewallLease'); self.lease = self.leases.start().return_value

    async def asyncTearDown(self):
        await self.manager.close_listener()
        self.manager.worker.shutdown(wait=True, cancel_futures=True)
        self.leases.stop(); self.tmp.cleanup()

    def issue_fixture(self, returncode=0):
        def execute(args, timeout):
            self.assertEqual(args[1], 'run')
            self.assertIn(ac.CA, args)
            self.assertIn('shortlived', args)
            self.assertIn('--http', args)
            make_certificate(self.manager.directory / 'acme' / 'certificates')
            return subprocess.CompletedProcess(args, returncode, '', '')
        return execute

    def issue(self):
        with patch.object(ac, 'ensure_lego', return_value='lego.exe'), patch.object(ac, 'run_process', side_effect=self.issue_fixture()), patch.object(ac.socket, 'socket'):
            return self.manager.issue(IP, {})

    async def test_issue_activates_validated_generation_and_releases_port80(self):
        stored = self.issue()
        self.assertEqual(self.manager.stored()[0], IP)
        self.assertEqual(stored[1].name, 'fullchain.pem')
        self.lease.acquire.assert_called_once(); self.lease.release.assert_called_once()
        self.assertIs(self.server.ssl_context, self.native_context)

    async def test_failure_and_timeout_keep_active_generation_and_cleanup(self):
        self.issue()
        before = (self.manager.directory / 'active.json').read_bytes()
        for outcome in [subprocess.CompletedProcess([], 1, '', 'secret must not be logged'), subprocess.TimeoutExpired('lego', 300)]:
            self.lease.reset_mock()
            with patch.object(ac, 'ensure_lego', return_value='lego.exe'), patch.object(ac.socket, 'socket'), patch.object(ac, 'run_process', side_effect=outcome if isinstance(outcome, Exception) else None, return_value=outcome):
                with self.assertRaises((ac.CertificateError, subprocess.TimeoutExpired)):
                    self.manager.issue(IP, {})
            self.lease.release.assert_called_once()
            self.assertEqual((self.manager.directory / 'active.json').read_bytes(), before)

    async def test_bad_issued_san_cannot_replace_working_certificate(self):
        self.issue(); before = (self.manager.directory / 'active.json').read_bytes()
        make_certificate(self.manager.directory / 'acme' / 'certificates', ip='1.1.1.1')
        wrong = self.manager.directory / 'acme' / 'certificates'
        (wrong / f'{IP}.crt').write_bytes((wrong / '1.1.1.1.crt').read_bytes())
        with patch.object(ac, 'ensure_lego', return_value='lego.exe'), patch.object(ac.socket, 'socket'), patch.object(ac, 'run_process', return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaises(ac.CertificateError): self.manager.issue(IP, {})
        self.assertEqual((self.manager.directory / 'active.json').read_bytes(), before)

    async def test_real_tls_listener_hot_reload_and_no_native_context_change(self):
        stored = self.issue()
        self.server.listen_host = '127.0.0.1'
        await self.manager.install(stored, 0)  # real ephemeral local listener
        listener = self.manager.listener
        port = listener.sockets[0].getsockname()[1]
        client_ctx = ssl.create_default_context(cafile=str(stored[1]))
        reader, writer = await asyncio.open_connection('127.0.0.1', port, ssl=client_ctx, server_hostname=IP)
        writer.write(b'CONNECT example.com:443 HTTP/1.1\r\n\r\n'); await writer.drain()
        self.assertIn(b'407', await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 3))
        writer.close(); await writer.wait_closed()
        second = self.issue()
        await self.manager.install(second, 0)
        self.assertIs(self.manager.listener, listener)
        client_ctx = ssl.create_default_context(cafile=str(second[1]))
        reader, writer = await asyncio.open_connection('127.0.0.1', port, ssl=client_ctx, server_hostname=IP)
        writer.write(b'CONNECT example.com:443 HTTP/1.1\r\n\r\n'); await writer.drain()
        self.assertIn(b'407', await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 3))
        writer.close(); await writer.wait_closed()
        self.assertIs(self.server.ssl_context, self.native_context)

    async def test_listener_closes_when_disabled(self):
        await self.manager.install(self.issue(), 0)
        listener = self.manager.listener
        await self.manager.close_listener()
        self.assertFalse(listener.is_serving())
        self.lease.release.assert_called()

    async def test_stored_manifest_cannot_escape_managed_directory(self):
        ac.atomic_json(self.manager.directory / 'active.json', {'ip': IP, 'generation': '../outside'})
        self.assertIsNone(self.manager.stored())

    async def test_port_conflicts_and_disabled_http_are_not_silently_overridden(self):
        with self.assertRaises(ac.CertificateError): await self.manager.tick({'port': 443})
        self.server.apply_config({'port': 443, 'protocols': {'http': False}})
        with self.assertRaises(ac.CertificateError): await self.manager.tick({'port': 8444})

    async def test_custom_certificate_opt_out_and_explicit_disable(self):
        self.server.config.update(tls=True, cert='operator.pem')
        self.assertFalse(self.manager.options()['enabled'])
        self.server.config['auto_certificate'] = False
        self.assertFalse(self.manager.options()['enabled'])
        for port in [-1, 0, 65536, '8444', True]:
            self.server.config['auto_certificate'] = {'port': port}
            with self.assertRaises(ac.CertificateError): self.manager.options()

    async def test_cancel_waits_for_worker_to_stop_before_releasing_resources(self):
        import threading
        started, finish = threading.Event(), threading.Event()
        def work(): started.set(); finish.wait(3); return 'done'
        task = asyncio.create_task(self.manager.thread(work))
        await asyncio.to_thread(started.wait, 1)
        task.cancel(); await asyncio.sleep(.01)
        self.assertFalse(task.done())
        finish.set()
        with self.assertRaises(asyncio.CancelledError): await task

    async def test_saved_backoff_restores_waiting_message_after_restart(self):
        import time
        ac.atomic_json(self.manager.directory / 'schedule.json', {'next_attempt': time.time() + 1800})
        restored = ac.AutoCertificate(self.server)
        try:
            self.assertEqual(restored.status()['phase'], 'waiting')
            with patch.object(ac, 'discover_ip', side_effect=AssertionError('must preserve backoff')):
                await restored.tick({'port': 8444})
            status = restored.status()
            self.assertEqual(status['phase'], 'waiting')
            self.assertGreater(status['next_retry_at'], time.time() + 1700)
            self.assertNotIn('Preparing', status['message'])
        finally:
            restored.worker.shutdown(wait=True)

    async def test_error_reason_survives_restart_and_manual_retry_wakes_worker(self):
        import time
        self.manager.ready = True
        self.manager.state.update(last_error='TCP 80 is occupied.')
        self.manager.defer(3600)
        restored = ac.AutoCertificate(self.server)
        try:
            self.assertEqual(restored.status()['last_error'], 'TCP 80 is occupied.')
            restored.retry_now()
            self.assertTrue(restored.wake.is_set())
            self.assertLessEqual(restored.next_attempt, time.monotonic() + .1)
        finally:
            restored.worker.shutdown(wait=True)

    async def test_retry_respects_recent_ca_request_and_does_not_interrupt_work(self):
        import time
        self.manager.last_ca_attempt = time.time()
        self.manager.retry_now()
        self.assertGreater(self.manager.next_attempt, time.monotonic() + 58)
        self.manager.busy = True
        self.manager.wake.clear()
        self.manager.retry_now()
        self.assertFalse(self.manager.wake.is_set())

    async def test_busy_port_retries_in_one_minute_without_ca_or_download(self):
        with patch.object(ac, 'ensure_lego') as download, patch.object(ac.socket, 'socket') as sock:
            sock.return_value.__enter__.return_value.bind.side_effect = OSError('busy')
            with self.assertRaises(ac.PortBusyError) as error:
                self.manager.issue(IP, {})
            self.assertEqual(error.exception.retry_after, 60)
            self.assertEqual(self.manager.last_ca_attempt, 0)
            download.assert_not_called()
            self.lease.acquire.assert_not_called()

    async def test_certificate_worker_does_not_wait_behind_destination_dns(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
        occupied, release = threading.Event(), threading.Event()
        def dns(): occupied.set(); release.wait(5)
        pending_dns = loop.run_in_executor(None, dns)
        try:
            for _ in range(100):
                if occupied.is_set(): break
                await asyncio.sleep(.01)
            self.assertTrue(occupied.is_set())
            result = await asyncio.wait_for(self.manager.thread(lambda: 'certificate-ready'), 1)
            self.assertEqual(result, 'certificate-ready')
            self.assertFalse(release.is_set())
        finally:
            release.set(); await pending_dns

    async def test_unexpected_error_is_reported_without_killing_background_manager(self):
        self.server.config['auto_certificate'] = False
        with patch.object(self.manager, 'close_listener', AsyncMock(side_effect=[RuntimeError('unexpected setup failure'), None])):
            task = asyncio.create_task(self.manager.run())
            try:
                for _ in range(100):
                    if self.manager.state['phase'] == 'error': break
                    await asyncio.sleep(.01)
                self.assertEqual(self.manager.state['phase'], 'error')
                self.assertIn('unexpected setup failure', self.manager.state['message'])
                self.assertFalse(task.done())
            finally:
                task.cancel()
                with self.assertRaises(asyncio.CancelledError): await task

    async def test_cached_certificate_is_ready_during_backoff_and_renewal_error_stays_visible(self):
        self.issue()
        self.server.listen_host = '127.0.0.1'
        self.manager.defer(3600)
        await self.manager.tick({'port': 0})
        self.assertEqual(self.manager.state['phase'], 'ready')
        self.manager.state['last_error'] = 'Renewal validation failed.'
        await self.manager.tick({'port': 0})
        self.assertEqual(self.manager.state['phase'], 'warning')
        self.assertIsNotNone(self.manager.listener)
        self.assertEqual(self.manager.state['last_error'], 'Renewal validation failed.')
