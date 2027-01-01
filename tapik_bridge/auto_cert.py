"""Automatic Windows IP certificates for an isolated Chrome HTTPS listener.

No firewall/CA changes happen on import. Native clients retain their original TLS
certificate. ACME uses a pinned lego release, HTTP-01 and the production CA.
"""
import asyncio
import datetime as dt
from concurrent.futures import ThreadPoolExecutor
import math
import hashlib
import io
import ipaddress
import json
import logging
import os
from pathlib import Path
import platform
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
import zipfile

log = logging.getLogger(__name__)
LEGO_VERSION = '5.10.3'
LEGO_HASHES = {
    'amd64': '05a5433f6d64b1d8998e9cea2a18c78cbae1741a08ff3e2be4c34d33d88883d3',
    'arm64': '63a5eb47f8bbfe17ac8fb7c7f4ffb799898b736c89476f5e881eab7880abec62',
    '386': '5007a89b448ee72183be5f6aede8e30fd5027f0e50727220e7ba0a497ac78f88',
}
CA = 'https://acme-v02.api.letsencrypt.org/directory'
DEFAULT_PORT = 8444
CHECK_SECONDS = 12 * 3600
RETRY_SECONDS = 3600


class CertificateError(RuntimeError):
    retry_after = RETRY_SECONDS


class PortBusyError(CertificateError):
    # No CA request was sent: automatically recover when the local port is freed.
    retry_after = 60


def atomic_json(path, data):
    path = Path(path)
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(data, indent=2), encoding='utf-8')
    os.replace(tmp, path)


def public_ipv4(value):
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError:
        raise CertificateError('Public IPv4 address could not be determined.') from None
    if ip.version != 4 or not ip.is_global:
        raise CertificateError('Automatic certificates require a public IPv4 address.')
    return str(ip)


def read_url(url, limit, timeout=20):
    # Never inherit an HTTP proxy when determining the IP or contacting the CA's
    # download service: it could report the proxy's egress IP instead of this host.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=timeout) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise CertificateError('Download exceeded the expected size.')
    return data


def discover_ip():
    values = []
    for url in ('https://api.ipify.org', 'https://checkip.amazonaws.com', 'https://ipv4.icanhazip.com'):
        try:
            value = public_ipv4(read_url(url, 100).decode('ascii'))
            values.append(value)
            if values.count(value) >= 2:
                return value
        except (OSError, ValueError, UnicodeError, CertificateError):
            continue
    raise CertificateError('Two public IP services could not agree. Check outbound HTTPS or set auto_certificate.ip.')


class WindowsChildJob:
    """Kill helper children if the owning server is terminated by the Windows GUI."""
    def __init__(self):
        import ctypes as c
        from ctypes import wintypes as w
        class Basic(c.Structure):
            _fields_ = [('process_time', c.c_int64), ('job_time', c.c_int64), ('flags', w.DWORD),
                        ('min_working_set', c.c_size_t), ('max_working_set', c.c_size_t),
                        ('active_processes', w.DWORD), ('affinity', c.c_size_t),
                        ('priority', w.DWORD), ('scheduling', w.DWORD)]
        class Counters(c.Structure):
            _fields_ = [(name, c.c_uint64) for name in ('read_ops', 'write_ops', 'other_ops', 'read_bytes', 'write_bytes', 'other_bytes')]
        class Limits(c.Structure):
            _fields_ = [('basic', Basic), ('io', Counters), ('process_memory', c.c_size_t),
                        ('job_memory', c.c_size_t), ('peak_process_memory', c.c_size_t), ('peak_job_memory', c.c_size_t)]
        self.kernel = c.WinDLL('kernel32', use_last_error=True)
        self.kernel.CreateJobObjectW.argtypes = [c.c_void_p, w.LPCWSTR]
        self.kernel.CreateJobObjectW.restype = w.HANDLE
        self.kernel.SetInformationJobObject.argtypes = [w.HANDLE, c.c_int, c.c_void_p, w.DWORD]
        self.kernel.SetInformationJobObject.restype = w.BOOL
        self.kernel.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
        self.kernel.AssignProcessToJobObject.restype = w.BOOL
        self.kernel.CloseHandle.argtypes = [w.HANDLE]
        self.handle = self.kernel.CreateJobObjectW(None, None)
        if not self.handle:
            raise c.WinError(c.get_last_error())
        limits = Limits(); limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self.kernel.SetInformationJobObject(self.handle, 9, c.byref(limits), c.sizeof(limits)):
            error = c.WinError(c.get_last_error()); self.close(); raise error

    def assign(self, process):
        if not self.kernel.AssignProcessToJobObject(self.handle, int(process._handle)):
            import ctypes
            raise ctypes.WinError(ctypes.get_last_error())

    def close(self):
        if self.handle:
            self.kernel.CloseHandle(self.handle); self.handle = None


def run_process(args, timeout=60):
    job = WindowsChildJob() if sys.platform == 'win32' else None
    env = os.environ.copy()
    if sys.platform == 'win32' and Path(args[0]).name.lower() == 'powershell.exe':
        # A PowerShell 7 parent can export incompatible module paths to Windows
        # PowerShell 5.1 (including CI). Let the native shell build its own paths.
        env = {k: v for k, v in env.items() if k.upper() != 'PSMODULEPATH'}
        env['PSModulePath'] = os.pathsep.join([
            str(Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32' / 'WindowsPowerShell' / 'v1.0' / 'Modules'),
            str(Path(os.environ.get('ProgramFiles', r'C:\Program Files')) / 'WindowsPowerShell' / 'Modules'),
        ])
    try:
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
                              creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)) as process:
            try:
                if job and process.poll() is None:
                    job.assign(process)
                stdout, stderr = process.communicate(timeout=timeout)
                return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
            except BaseException:
                process.kill(); process.communicate()
                raise
    finally:
        if job:
            job.close()


def powershell(script, timeout=60):
    result = run_process(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                          "$ErrorActionPreference='Stop'; " + script + "\n; exit 0"], timeout)
    if result.returncode:
        raise CertificateError('Windows certificate setup failed: ' + (result.stderr or result.stdout)[-1200:].strip())
    return result.stdout.strip()


def ps(value):
    return "'" + str(value).replace("'", "''") + "'"


def secure_directory(path):
    Path(path).mkdir(parents=True, exist_ok=True)
    if sys.platform != 'win32':
        os.chmod(path, 0o700)
        return
    powershell(f"""
      $acl = New-Object System.Security.AccessControl.DirectorySecurity;
      $acl.SetAccessRuleProtection($true, $false);
      $ids = @('S-1-5-18','S-1-5-32-544', [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value);
      foreach ($id in $ids) {{
        $sid = New-Object System.Security.Principal.SecurityIdentifier($id);
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow');
        $acl.AddAccessRule($rule);
      }};
      Set-Acl -LiteralPath {ps(path)} -AclObject $acl;
    """)


class FirewallLease:
    """Only our exact rule/task names are changed. A SYSTEM watchdog expires the
    allow rule after crashes; an existing broad administrator rule is never removed.
    """
    def __init__(self, identity, port, program, minutes=15):
        self.name = f'TapikCert-{identity}-{port}'
        self.task = self.name + '-expire'
        self.port = int(port)
        self.program = str(Path(program).resolve())
        self.minutes = int(minutes)

    def acquire(self):
        cleanup = "$ErrorActionPreference='Stop'; Get-NetFirewallRule -Name " + ps(self.name) + " -ErrorAction SilentlyContinue | Remove-NetFirewallRule;"
        # Task action is a fixed script with generated, non-user-controlled names.
        import base64
        encoded = base64.b64encode(cleanup.encode('utf-16le')).decode('ascii')
        script = f"""
          $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -NonInteractive -EncodedCommand {encoded}';
          $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes({self.minutes});
          $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 2);
          Register-ScheduledTask -TaskName {ps(self.task)} -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null;
          Get-NetFirewallRule -Name {ps(self.name)} -ErrorAction SilentlyContinue | Remove-NetFirewallRule;
          New-NetFirewallRule -Name {ps(self.name)} -DisplayName {ps(self.name)} -Direction Inbound -Action Allow -Protocol TCP -LocalPort {self.port} -Program {ps(self.program)} -Profile Any | Out-Null;
        """
        try:
            powershell(script)
        except BaseException:
            # If task creation fails, no allow rule is added. If a later stage
            # fails, attempt cleanup; the already-installed watchdog remains.
            self.release()
            raise

    def release(self):
        powershell(f"""
          Get-NetFirewallRule -Name {ps(self.name)} -ErrorAction SilentlyContinue | Remove-NetFirewallRule;
          Unregister-ScheduledTask -TaskName {ps(self.task)} -Confirm:$false -ErrorAction SilentlyContinue;
        """)


def cleanup_installation(data_dir):
    """Remove only this installation's leased rules/tasks after its server stops."""
    directory = Path(data_dir) / 'auto_certificate'
    identity = hashlib.sha256(str(directory.resolve()).lower().encode()).hexdigest()[:16]
    prefix = f'TapikCert-{identity}-*'
    powershell(f"""
      Get-NetFirewallRule -Name {ps(prefix)} -ErrorAction SilentlyContinue | Remove-NetFirewallRule;
      Get-ScheduledTask -TaskName {ps(prefix)} -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false;
    """)


class InstallationLock:
    def __init__(self, path):
        self.path = path
        self.file = None

    def acquire(self):
        self.file = open(self.path, 'a+b')
        self.file.seek(0)
        if os.fstat(self.file.fileno()).st_size == 0:
            self.file.write(b'0'); self.file.flush()
        self.file.seek(0)
        try:
            if sys.platform == 'win32':
                import msvcrt
                msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.file.close(); self.file = None
            raise CertificateError('Another process is already managing this certificate.') from None

    def release(self):
        if self.file:
            self.file.close(); self.file = None


def ensure_lego(directory):
    arch = {'x86_64': 'amd64', 'amd64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64',
            'x86': '386', 'i386': '386', 'i686': '386'}.get(platform.machine().lower())
    if arch not in LEGO_HASHES:
        raise CertificateError('No verified lego download is available for this Windows architecture.')
    name = f'lego_v{LEGO_VERSION}_windows_{arch}.zip'
    archive = Path(directory) / name
    data = archive.read_bytes() if archive.exists() else b''
    if hashlib.sha256(data).hexdigest() != LEGO_HASHES[arch]:
        data = read_url(f'https://github.com/go-acme/lego/releases/download/v{LEGO_VERSION}/{name}', 40 * 1024 * 1024, 90)
        if hashlib.sha256(data).hexdigest() != LEGO_HASHES[arch]:
            raise CertificateError('lego download SHA-256 mismatch; the program was not executed.')
        archive.write_bytes(data)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        executable = z.read('lego.exe')  # exact member, no extraction of arbitrary paths
    target = Path(directory) / 'lego.exe'
    tmp = target.with_suffix('.tmp')
    tmp.write_bytes(executable)
    os.replace(tmp, target)
    return str(target)


def certificate_info(cert, key, ip):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    leaf = x509.load_pem_x509_certificate(Path(cert).read_bytes())
    try:
        addresses = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress)
    except x509.ExtensionNotFound:
        raise CertificateError('Issued certificate has no IP Subject Alternative Name.') from None
    if ipaddress.ip_address(ip) not in addresses:
        raise CertificateError('Issued certificate does not cover this public IP.')
    now = dt.datetime.now(dt.timezone.utc)
    # Compatibility adaptation: Behno-VPN 8697f6d (MIT), cryptography 41
    # on Ubuntu returns naive UTC dates; retain the same validity checks.
    if hasattr(leaf, "not_valid_before_utc"):
        start, end = leaf.not_valid_before_utc, leaf.not_valid_after_utc
    else:
        start = leaf.not_valid_before.replace(tzinfo=dt.timezone.utc)
        end = leaf.not_valid_after.replace(tzinfo=dt.timezone.utc)
    if start > now or end <= now:
        raise CertificateError('Issued certificate is not currently valid; check the system clock.')
    private = serialization.load_pem_private_key(Path(key).read_bytes(), password=None)
    def public_bytes(obj):
        return obj.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if public_bytes(private) != public_bytes(leaf):
        raise CertificateError('Certificate and private key do not match.')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(['http/1.1'])
    context.load_cert_chain(str(cert), str(key))
    return context, end.timestamp()


class AutoCertificate:
    def __init__(self, server):
        self.server = server
        self.directory = Path(server.data_dir) / 'auto_certificate'
        self.identity = hashlib.sha256(str(self.directory.resolve()).lower().encode()).hexdigest()[:16]
        self.lock = InstallationLock(self.directory / 'manager.lock')
        self.listener = None
        self.context = None
        self.loaded = None
        self.listener_port = None
        self.https_lease = None
        self.state = {'phase': 'starting', 'message': 'Preparing automatic IP certificate.', 'endpoint': None}
        self.next_attempt = 0
        self.next_lease = 0
        self.wake = asyncio.Event()
        self.ready = False
        self.last_options = None
        self.busy = False
        self.last_ca_attempt = 0
        self.worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix='tapik-certificate')
        try:
            saved = json.loads((self.directory / 'schedule.json').read_text(encoding='utf-8'))
            next_attempt = float(saved['next_attempt'])
            if not math.isfinite(next_attempt):
                raise ValueError('invalid certificate schedule')
            delay = min(CHECK_SECONDS, max(0, next_attempt - time.time()))
            self.next_attempt = time.monotonic() + delay
            self.last_ca_attempt = min(time.time(), max(0, float(saved.get('last_ca_attempt', 0))))
            if not math.isfinite(self.last_ca_attempt):
                self.last_ca_attempt = 0
            if delay:
                self.state.update(phase='waiting', message='Waiting before the next automatic certificate attempt.',
                                  next_retry_at=time.time() + delay, last_error=str(saved.get('last_error') or '')[:1000])
        except (OSError, ValueError, KeyError, TypeError):
            pass

    def options(self):
        value = self.server.config.get('auto_certificate', {})
        if value is False:
            return {'enabled': False}
        if not isinstance(value, dict):
            raise CertificateError('auto_certificate must be an object or false.')
        enabled = value.get('enabled', sys.platform == 'win32' and not self.server.config.get('cert'))
        port = value.get('port', DEFAULT_PORT)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise CertificateError('Automatic HTTPS port must be between 1 and 65535.')
        return {**value, 'enabled': bool(enabled) and bool(self.server.config.get('tls', True)), 'port': port}

    def status(self):
        state = dict(self.state, busy=self.busy)
        expiry = state.get('expires_at')
        if expiry and expiry <= time.time():
            state.update(phase='error', message='The certificate has expired; Chrome will reject this endpoint.')
        return state

    def stage(self, phase, message):
        self.state.update(phase=phase, message=message, stage_started_at=time.time())
        log.info('Automatic certificate: %s', message)

    def retry_now(self):
        if self.busy:
            return
        delay = max(0, 60 - (time.time() - self.last_ca_attempt))
        self.state.update(phase='waiting', message='Certificate retry queued.', next_retry_at=time.time() + delay)
        self.defer(delay)
        self.wake.set()

    async def thread(self, function, *args):
        # Never release the firewall/installation lock while a cancelled worker
        # is still issuing. Shutdown waits for the bounded worker to finish.
        # Destination DNS uses the loop's default executor. Certificate setup
        # must not queue indefinitely behind slow client DNS lookups.
        task = asyncio.ensure_future(asyncio.get_running_loop().run_in_executor(self.worker, function, *args))
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            await task
            raise

    async def run(self):
        try:
            while True:
                try:
                    self.busy = True
                    options = self.options()
                    if self.last_options is not None and options != self.last_options:
                        self.next_attempt = 0
                    self.last_options = options
                    if not options['enabled']:
                        await self.close_listener()
                        self.state = {'phase': 'disabled', 'message': 'Automatic Chrome certificate is disabled.', 'endpoint': None}
                    elif sys.platform != 'win32':
                        raise CertificateError('Automatic Windows certificate management requires Windows.')
                    else:
                        if not self.ready:
                            self.stage('permissions', 'Securing the certificate directory (Windows permissions).')
                            await self.thread(secure_directory, self.directory)
                            self.lock.acquire()
                            self.ready = True
                            # Remove a stale challenge rule left by a previous crash.
                            self.stage('cleanup', 'Removing stale certificate firewall rules.')
                            await self.thread(FirewallLease(self.identity, 80, 'unused').release)
                        await self.tick(options)
                except Exception as error:
                    # A failed background task must never leave the panel on its
                    # initial Preparing message while the native bridge keeps running.
                    if isinstance(error, (OSError, ValueError, CertificateError, subprocess.SubprocessError)):
                        log.error('Automatic certificate: %s', error)
                    else:
                        log.exception('Automatic certificate worker failed')
                    delay = getattr(error, 'retry_after', RETRY_SECONDS)
                    message = str(error) or type(error).__name__
                    self.state.update(phase='error', message=message, last_error=message,
                                      next_retry_at=time.time() + delay)
                    self.defer(delay)
                finally:
                    self.busy = False
                try:
                    await asyncio.wait_for(self.wake.wait(), timeout=30)
                    self.wake.clear()
                except asyncio.TimeoutError:
                    pass
        finally:
            try:
                await self.close_listener()
            finally:
                self.lock.release()
                self.worker.shutdown(wait=False, cancel_futures=True)

    def defer(self, seconds):
        self.next_attempt = time.monotonic() + seconds
        if self.ready:
            try:
                atomic_json(self.directory / 'schedule.json', {'next_attempt': time.time() + seconds,
                            'last_error': self.state.get('last_error', ''), 'last_ca_attempt': self.last_ca_attempt})
            except OSError:
                log.exception('Cannot save certificate retry schedule; the worker will keep running')

    async def close_listener(self):
        if self.listener:
            self.listener.close()
            await self.listener.wait_closed()
            self.listener = None
        if self.https_lease:
            await self.thread(self.https_lease.release)
            self.https_lease = None
        self.listener_port = None
        self.next_lease = 0
        self.state['endpoint'] = None

    def stored(self):
        try:
            value = json.loads((self.directory / 'active.json').read_text(encoding='utf-8'))
            # Manifest contains an IP and immutable generation identifier, never arbitrary paths.
            ip = public_ipv4(value['ip'])
            generation = str(value['generation'])
            if len(generation) != 32 or any(c not in '0123456789abcdef' for c in generation):
                return None
            folder = self.directory / 'issued' / generation
            cert, key = folder / 'fullchain.pem', folder / 'key.pem'
            context, expiry = certificate_info(cert, key, ip)
            return ip, cert, key, context, expiry
        except (OSError, ValueError, KeyError, TypeError, CertificateError):
            return None

    async def tick(self, options):
        port = options['port']
        if port == 80 or port in self.server.wanted_ports() or port in self.server.proxy_ports():
            raise CertificateError('The automatic Chrome HTTPS port conflicts with a bridge or ACME port.')
        if not self.server.inbounds.enabled('http'):
            await self.close_listener()
            raise CertificateError('Enable the HTTP/HTTPS proxy protocol for the Chrome endpoint.')
        stored = self.stored()
        if stored and not self.listener:
            await self.install(stored, port)
        if self.listener and self.listener_port != port:
            await self.close_listener()
            if stored:
                await self.install(stored, port)
        if self.listener and time.monotonic() >= self.next_lease:
            await self.thread(self.https_lease.acquire)
            self.next_lease = time.monotonic() + 10 * 60
        if time.monotonic() < self.next_attempt:
            if self.listener:
                if self.state.get('last_error'):
                    self.state.update(phase='warning', message='Chrome HTTPS is active; a failed renewal will be retried.',
                                      next_retry_at=time.time() + self.next_attempt - time.monotonic())
                else:
                    self.state.update(phase='ready', message='Chrome HTTPS certificate is ready; renewal is automatic.',
                                      next_retry_at=None, next_check_at=time.time() + self.next_attempt - time.monotonic())
            else:
                self.state.update(phase='waiting', message='Waiting before the next automatic certificate attempt.',
                                  next_retry_at=time.time() + self.next_attempt - time.monotonic())
            return
        self.stage('checking', 'Checking public IP and certificate renewal.')
        ip = public_ipv4(options['ip']) if options.get('ip') else await self.thread(discover_ip)
        if not stored or stored[0] != ip or stored[4] - time.time() < 4 * 86400:
            if time.time() - self.last_ca_attempt < 60:
                self.state.update(phase='waiting', message='Waiting briefly before another CA request.', next_retry_at=self.last_ca_attempt + 60)
                self.defer(self.last_ca_attempt + 60 - time.time())
                return
            self.stage('issuing', 'Obtaining/renewing the IP certificate automatically.')
            self.defer(RETRY_SECONDS)  # persist before a bounded CA attempt, including crashes
            stored = await self.thread(self.issue, ip, options)
            await self.install(stored, port)
        elif not self.listener:
            await self.install(stored, port)
        self.state.update(phase='ready', message='Chrome HTTPS certificate is ready; renewal is automatic.',
                          ip=ip, endpoint=f'{stored[0]}:{port}', expires_at=stored[4], next_retry_at=None, last_error='')
        self.defer(CHECK_SECONDS)

    def issue(self, ip, options):
        self.stage('port_check', 'Checking that TCP 80 is available for certificate validation.')
        # Detect an occupied port before changing firewall state. Never stop IIS
        # or any other listener to free it, and never retry issuance in a tight loop.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            if sys.platform == 'win32':
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            try:
                probe.bind(('0.0.0.0', 80))
            except OSError:
                raise PortBusyError('TCP 80 is occupied. It will be checked again automatically in one minute; no CA request was sent.') from None
        self.stage('download', 'Preparing the verified certificate tool (GitHub download on first use).')
        binary = ensure_lego(self.directory)
        lease = FirewallLease(self.identity, 80, binary)
        try:
            self.stage('firewall', 'Opening the temporary Windows certificate validation rule.')
            lease.acquire()
            args = [binary, 'run', '--accept-tos', '--server', CA, '--path', str(self.directory / 'acme'),
                    '--domains', ip, '--http', '--profile', 'shortlived']
            if options.get('email'):
                args += ['--email', str(options['email'])]
            self.stage('issuing', 'Requesting the IP certificate from Let’s Encrypt (up to five minutes).')
            self.last_ca_attempt = time.time()
            self.defer(RETRY_SECONDS)
            result = run_process(args, 300)
            if result.returncode:
                # Avoid logging account/key information or an unbounded process transcript.
                raise CertificateError('ACME validation failed. TCP 80 must reach this Windows server through the provider firewall/NAT. The existing certificate was kept.')
            self.stage('validating', 'Validating the certificate IP, dates and private key.')
            folder = self.directory / 'acme' / 'certificates'
            cert, key = folder / f'{ip}.crt', folder / f'{ip}.key'
            _, expiry = certificate_info(cert, key, ip)
            if expiry - time.time() < 86400:
                raise CertificateError('The issued certificate expires too soon; it was not activated.')
            import uuid
            generation = uuid.uuid4().hex
            dest = self.directory / 'issued' / generation
            dest.mkdir(parents=True)
            (dest / 'fullchain.pem').write_bytes(cert.read_bytes())
            (dest / 'key.pem').write_bytes(key.read_bytes())
            context, expiry = certificate_info(dest / 'fullchain.pem', dest / 'key.pem', ip)
            atomic_json(self.directory / 'active.json', {'ip': ip, 'generation': generation})
            return ip, dest / 'fullchain.pem', dest / 'key.pem', context, expiry
        finally:
            self.stage('cleanup', 'Closing the temporary certificate validation rule.')
            lease.release()

    async def install(self, stored, port):
        ip, cert, key, context, expiry = stored
        self.stage('activating', 'Activating the Chrome HTTPS endpoint and its firewall rule.')
        if not self.listener:
            lease = FirewallLease(self.identity, port, sys.executable, minutes=30)
            try:
                await self.thread(lease.acquire)
                import functools
                listener = await asyncio.start_server(
                    functools.partial(self.server._handle_proxy, port), self.server._bind_host(), port, ssl=context)
            except BaseException:
                await self.thread(lease.release)
                raise
            self.listener, self.https_lease = listener, lease
            self.listener_port = port
            self.context = context
            self.next_lease = time.monotonic() + 10 * 60
        elif self.loaded != str(cert):
            # Validate on a fresh context first; mutate the existing context only
            # for new handshakes. Established tunnels and native listeners survive.
            self.context.load_cert_chain(str(cert), str(key))
        self.loaded = str(cert)
        self.state.update(ip=ip, endpoint=f'{ip}:{port}', expires_at=expiry)
