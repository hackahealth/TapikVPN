"""Local-only TLS origin and real Tapik Bridge for browser integration tests."""
import asyncio
import base64
import functools
import hashlib
import json
from pathlib import Path
import ssl
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tapik_bridge.server import BridgeServer, generate_cert, build_ssl_context
from tapik_bridge.client import BridgeClient


async def main():
    with tempfile.TemporaryDirectory() as d:
        cert, key = str(Path(d)/'cert.pem'), str(Path(d)/'key.pem')
        generate_cert(cert, key, 'bridge.test')
        tls, _ = build_ssl_context(cert, key)
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        certificate = x509.load_pem_x509_certificate(Path(cert).read_bytes())
        spki = base64.b64encode(hashlib.sha256(certificate.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
        records = {'targets': [], 'requests': []}
        checks_allowed = asyncio.Event(); checks_allowed.set()

        async def origin(reader, writer):
            try:
                raw = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 4)
                headers = raw.decode('latin1')
                records['requests'].append(headers)
                if '/cdn-cgi/trace' in headers:
                    await checks_allowed.wait()
                    body = b'ip=203.0.113.23\n'
                    content = 'text/plain'
                else:
                    body = b'''<!doctype html><title>Local test origin</title><h1>Test origin</h1>
                    <script>try { new RTCPeerConnection(); window.rtc = 'allowed'; }
                    catch (e) { window.rtc = e.name; }</script>'''
                    content = 'text/html'
                writer.write(f'HTTP/1.1 200 OK\r\nContent-Type: {content}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n'.encode() + body)
                await writer.drain()
            except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()

        origin_server = await asyncio.start_server(origin, '127.0.0.1', 0, ssl=tls)
        origin_port = origin_server.sockets[0].getsockname()[1]
        bridge = BridgeServer(str(Path(d)/'unused.json'))
        bridge.apply_config({'allow_private': True, 'users': [{'name': 'browser', 'password': 'browser-password'}]})

        async def target(host, port):
            records['targets'].append({'host': host, 'port': port})
            # A domain is received on the bridge; this fixture maps it to a local
            # origin. No public DNS or public websites are contacted by the test.
            if host not in {'www.cloudflare.com', 'gemini.google.com', 'accounts.google.com', 'www.instagram.com', 'direct.test'}:
                raise OSError('unexpected destination in isolated browser test')
            return await asyncio.open_connection('127.0.0.1', origin_port)

        bridge._open_target = target
        listener = await asyncio.start_server(functools.partial(bridge._handle, 443), '127.0.0.1', 0, ssl=tls)
        bridge_port = listener.sockets[0].getsockname()[1]
        helper = BridgeClient('127.0.0.1', bridge_port, 'browser', 'browser-password', listen_port=0,
                              known_hosts_path=str(Path(d)/'known.json'), log=lambda *_: None)
        await helper.start_async()
        print(json.dumps({'bridgePort': bridge_port, 'originPort': origin_port,
                          'helperPort': helper.listen_port, 'spki': spki}), flush=True)
        while True:
            line = await asyncio.to_thread(sys.stdin.readline)
            if not line:
                break
            command = json.loads(line).get('type')
            if command == 'pauseChecks': checks_allowed.clear()
            elif command == 'resumeChecks': checks_allowed.set()
            elif command == 'stopBridge':
                listener.close()
                for user in bridge.users.values(): user.close_all()
                await listener.wait_closed()
            print(json.dumps(records), flush=True)
        listener.close()
        origin_server.close()
        await helper.stop_async()


if __name__ == '__main__':
    asyncio.run(main())
