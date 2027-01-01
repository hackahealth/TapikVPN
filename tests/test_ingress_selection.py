import asyncio
import datetime
import hashlib
import ssl
import tempfile
from pathlib import Path
import unittest
from dataclasses import replace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from tapik_bridge.emergency_pool import Catalog, Entry
from tapik_bridge.ingress_selection import (
    Authorization, Endpoint, Evidence, IngressDenied, IngressSelector, Plan,
    ProbeUnavailable, bridge_fingerprint, proof_message,
)

NOW = 1700000000
CERT = b"synthetic DER evidence for offline adapter tests"
TEST_KINDS = frozenset({"direct-wss", "owned-cdn-wss", "worker-wss"})


class IngressSelectionTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.identity = bridge_fingerprint(self.key.public_key())
        self.direct = Endpoint("direct", "direct-wss", self.identity, "192.0.2.10", 443,
                               "bridge.example.test","bridge.example.test","/tapik",
                               hashlib.sha256(CERT).hexdigest(),"owned",NOW+300)
        self.worker = replace(self.direct, id="worker", kind="worker-wss", dial_host="worker.example.test",
                              tls_name="worker.example.test", http_host="worker.example.test", trust="managed")
        self.cdn = replace(self.direct, id="cdn", kind="owned-cdn-wss", dial_host="192.0.2.11",
                           tls_name="cdn.example.test", http_host="cdn.example.test")
        self.plan = Plan(True,self.identity,(self.direct,self.worker,self.cdn),("direct","worker","cdn"))
        self.auth = Authorization(self.plan.revision(),NOW)

    def selector(self, plan=None, consent=None):
        plan = plan or self.plan
        return IngressSelector(plan, plan.revision() if consent is None else consent,self.key.public_key())

    def snapshot(self):
        return self.auth

    def proof(self, endpoint, challenge, *, stage="probe", **overrides):
        result = Evidence(endpoint.id,endpoint.dial_host,endpoint.port,endpoint.tls_name,endpoint.http_host,
                          endpoint.path,CERT,True,self.key.sign(proof_message(endpoint,challenge,stage=stage)),
                          stage=="probe")
        return replace(result, **overrides)

    async def available(self, endpoint, challenge, timeout):
        return self.proof(endpoint,challenge)

    async def test_explicit_order_fallback_then_channel_bound(self):
        attempts=[]
        async def probe(endpoint, challenge, timeout):
            attempts.append(endpoint.id)
            if endpoint.id=="direct":
                raise ProbeUnavailable(closed=True)
            return self.proof(endpoint,challenge)
        selector=self.selector()
        self.assertEqual(await selector.select(probe,self.snapshot,supported_kinds=TEST_KINDS),self.worker)
        self.assertEqual(attempts,["direct","worker"])
        endpoint,challenge=selector.begin_channel(self.snapshot)
        self.assertEqual(endpoint,self.worker)
        self.assertEqual(selector.grant_channel(self.proof(endpoint,challenge,stage="channel"),self.snapshot),self.worker)
        self.assertEqual(selector.state,"credentials-allowed")
        with self.assertRaises(IngressDenied):
            await selector.select(probe,self.snapshot,supported_kinds=TEST_KINDS)
        with self.assertRaises(IngressDenied):
            selector.begin_channel(self.snapshot)
        with self.assertRaises(IngressDenied):
            selector.grant_channel(self.proof(endpoint,challenge,stage="channel"),self.snapshot)

    async def test_user_order_only_never_unselected(self):
        plan=replace(self.plan,order=("cdn","worker"))
        self.auth=Authorization(plan.revision(),NOW)
        tried=[]
        async def probe(endpoint,challenge,timeout):
            tried.append(endpoint.id)
            raise ProbeUnavailable(closed=True)
        with self.assertRaises(IngressDenied):
            await self.selector(plan).select(probe,self.snapshot,supported_kinds=TEST_KINDS)
        self.assertEqual(tried,["cdn","worker"])

    async def test_security_mismatch_never_silent_fallback(self):
        for wrong in ({"ca_verified":False},{"certificate_der":b"wrong"},
                      {"tls_name":"unknown.example.test"},{"bridge_signature":b"x"*64},
                      {"closed":False},{"http_host":"untrusted.example.test"}):
            tried=[]
            async def probe(endpoint,challenge,timeout):
                tried.append(endpoint.id)
                return self.proof(endpoint,challenge,**wrong)
            with self.subTest(wrong=wrong), self.assertRaises(IngressDenied):
                await self.selector().select(probe,self.snapshot,supported_kinds=TEST_KINDS)
            self.assertEqual(tried,["direct"])

    async def test_new_channel_requires_fresh_proof_not_preflight_replay(self):
        proof=[]
        async def probe(endpoint,challenge,timeout):
            evidence=self.proof(endpoint,challenge)
            proof.append(evidence)
            return evidence
        selector=self.selector()
        await selector.select(probe,self.snapshot,supported_kinds=TEST_KINDS)
        selector.begin_channel(self.snapshot)
        with self.assertRaises(IngressDenied):
            selector.grant_channel(replace(proof[0],closed=False),self.snapshot)
        self.assertEqual(selector.state,"blocked")

    async def test_expired_revoked_changed_plan_deny_before_probe(self):
        for authorization in (Authorization(self.plan.revision(),NOW+300),
                              Authorization(self.plan.revision(),NOW,frozenset({"direct"})),
                              Authorization("changed",NOW)):
            self.auth=authorization
            called=[]
            async def probe(*args):
                called.append(True)
            with self.assertRaises(IngressDenied):
                await self.selector().select(probe,self.snapshot,supported_kinds=TEST_KINDS)
            self.assertFalse(called)

    async def test_revocation_between_probe_and_actual_auth(self):
        selector=self.selector()
        await selector.select(self.available,self.snapshot,supported_kinds=TEST_KINDS)
        endpoint,challenge=selector.begin_channel(self.snapshot)
        self.auth=replace(self.auth,revoked_ids=frozenset({"direct"}))
        with self.assertRaises(IngressDenied):
            selector.grant_channel(self.proof(endpoint,challenge,stage="channel"),self.snapshot)
        self.assertEqual(selector.state,"blocked")

    async def test_catalog_missing_expired_wrong_trust_and_revoked(self):
        plan=replace(self.plan,catalog_required=True)
        def catalog(entries,expires=NOW+100,revoked=frozenset()):
            return Catalog(1,NOW-10,expires,"digest",tuple(entries),revoked)
        for c in (None,catalog((Entry("direct","owned",NOW+100),),NOW),
                  catalog((Entry("direct","public",NOW+100),)),
                  catalog((Entry("direct","owned",NOW+100),),revoked=frozenset({"direct"}))):
            self.auth=Authorization(plan.revision(),NOW,catalog=c)
            with self.subTest(catalog=c),self.assertRaises(IngressDenied):
                act=self.selector(plan)
                await act.select(self.available,self.snapshot,supported_kinds=TEST_KINDS)
        self.auth=Authorization(plan.revision(),NOW,catalog=catalog((Entry("direct","owned",NOW+100),)))
        self.assertEqual(await self.selector(plan).select(self.available,self.snapshot,supported_kinds=TEST_KINDS),self.direct)

    async def test_timeout_acknowledged_cleanup_allows_explicit_next(self):
        calls=[]
        async def probe(endpoint,challenge,timeout):
            calls.append(endpoint.id)
            if endpoint.id=="direct":
                try:
                    await asyncio.sleep(60)
                finally:
                    calls.append("closed")
            return self.proof(endpoint,challenge)
        self.assertEqual(await self.selector().select(probe,self.snapshot,timeout=.02,supported_kinds=TEST_KINDS),self.worker)
        self.assertEqual(calls,["direct","closed","worker"])

    async def test_unconfirmed_cleanup_and_unknown_adapter_fail_closed(self):
        with self.assertRaises(IngressDenied):
            await self.selector().select(self.available,self.snapshot)  # no adapter capabilities by default
        attempted=[]
        async def probe(endpoint,challenge,timeout):
            attempted.append(endpoint.id)
            raise ProbeUnavailable(closed=False)
        with self.assertRaises(IngressDenied):
            await self.selector().select(probe,self.snapshot,supported_kinds=TEST_KINDS)
        self.assertEqual(attempted,["direct"])
        pt=replace(self.direct,kind="pt-candidate")
        plan=replace(self.plan,endpoints=(pt,self.worker,self.cdn))
        self.auth=Authorization(plan.revision(),NOW)
        with self.assertRaises(IngressDenied):
            await self.selector(plan).select(self.available,self.snapshot,supported_kinds=TEST_KINDS)

    async def test_suppressed_cancellation_cannot_fall_through(self):
        attempted=[]
        async def probe(endpoint,challenge,timeout):
            attempted.append(endpoint.id)
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                return self.proof(endpoint,challenge)
        with self.assertRaises(IngressDenied):
            await self.selector().select(probe,self.snapshot,timeout=.02,supported_kinds=TEST_KINDS)
        self.assertEqual(attempted,["direct"])

    def test_rejects_invalid_endpoint_fields_and_wrong_consent(self):
        for bad in (replace(self.direct,dial_host="https://arbitrary.example.test"),
                    replace(self.direct,dial_host="127.1"),replace(self.direct,path="/a/../secret"),
                    replace(self.direct,path="/x?token=secret"),replace(self.direct,cert_sha256="bad"),
                    replace(self.direct,kind="plaintext"),replace(self.direct,trust="public"),
                    replace(self.direct,bridge_identity="0"*64),replace(self.direct,tls_name="bad.example.test:443")):
            plan=replace(self.plan,endpoints=(bad,self.worker,self.cdn))
            with self.subTest(bad=bad), self.assertRaises(IngressDenied):
                self.selector(plan)
        with self.assertRaises(IngressDenied):
            self.selector(consent="0"*64)
        with self.assertRaises(IngressDenied):
            self.selector(replace(self.plan,enabled=False))
        with self.assertRaises(IngressDenied):
            self.selector(replace(self.plan,order=("direct","direct")))
        with self.assertRaises(IngressDenied):
            self.selector(replace(self.plan,order=("nonexistent",)))

    async def test_actual_loopback_connection_refusal_falls_back_without_credentials(self):
        # Reserve then close an ephemeral loopback port, no provider traffic.
        listener=await asyncio.start_server(lambda r,w: w.close(),"127.0.0.1",0)
        port=listener.sockets[0].getsockname()[1]
        listener.close()
        await listener.wait_closed()
        local=replace(self.direct,dial_host="127.0.0.1",port=port)
        plan=replace(self.plan,endpoints=(local,self.worker,self.cdn))
        self.auth=Authorization(plan.revision(),NOW)
        calls=[]
        async def probe(endpoint,challenge,timeout):
            calls.append(endpoint.id)
            if endpoint.id=="direct":
                try:
                    _, writer=await asyncio.open_connection(endpoint.dial_host,endpoint.port)
                except OSError:
                    raise ProbeUnavailable(closed=True) from None
                else:
                    writer.close()
                    await writer.wait_closed()
                    raise AssertionError("unexpected local listener")
            return self.proof(endpoint,challenge)
        self.assertEqual(await self.selector(plan).select(probe,self.snapshot,supported_kinds=TEST_KINDS),self.worker)
        self.assertEqual(calls,["direct","worker"])

    async def test_real_local_tls_ca_pin_and_independent_identity_challenge(self):
        # Lab TLS transport only: a synthetic protocol signs the preflight
        # challenge, not the current Tapik WSS/authenticated data plane.
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            now=datetime.datetime.now(datetime.timezone.utc)
            ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
            ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Synthetic test CA")])
            ca=(x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
                .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
                .sign(ca_key,hashes.SHA256()))
            server_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
            cert=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"bridge.example.test")]))
                  .issuer_name(ca_name).public_key(server_key.public_key()).serial_number(x509.random_serial_number())
                  .not_valid_before(now-datetime.timedelta(days=1)).not_valid_after(now+datetime.timedelta(days=1))
                  .add_extension(x509.SubjectAlternativeName([x509.DNSName("bridge.example.test")]),critical=False)
                  .sign(ca_key,hashes.SHA256()))
            (root/"ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
            (root/"cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            (root/"key.pem").write_bytes(server_key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            server_tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_tls.load_cert_chain(root/"cert.pem",root/"key.pem")
            async def responder(reader,writer):
                try:
                    challenge=await reader.readexactly(32)
                    writer.write(self.key.sign(proof_message(local,challenge,stage="probe")))
                    await writer.drain()
                finally:
                    writer.close()
                    await writer.wait_closed()
            listener=await asyncio.start_server(responder,"127.0.0.1",0,ssl=server_tls)
            try:
                local=replace(self.direct,dial_host="127.0.0.1",port=listener.sockets[0].getsockname()[1],
                              cert_sha256=hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest())
                plan=replace(self.plan,endpoints=(local,self.worker,self.cdn))
                self.auth=Authorization(plan.revision(),NOW)
                client_tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
                async def probe(endpoint,challenge,timeout):
                    reader,writer=await asyncio.open_connection(endpoint.dial_host,endpoint.port,ssl=client_tls,server_hostname=endpoint.tls_name)
                    try:
                        peer=writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
                        writer.write(challenge)
                        await writer.drain()
                        signature=await reader.readexactly(64)
                    finally:
                        writer.close()
                        await writer.wait_closed()
                    return Evidence(endpoint.id,endpoint.dial_host,endpoint.port,endpoint.tls_name,
                                    endpoint.http_host,endpoint.path,peer,True,signature,True)
                self.assertEqual(await self.selector(plan).select(probe,self.snapshot,supported_kinds=TEST_KINDS),local)
                bad=replace(local,tls_name="wrong.example.test")
                badplan=replace(plan,endpoints=(bad,self.worker,self.cdn))
                self.auth=Authorization(badplan.revision(),NOW)
                with self.assertRaises(ssl.SSLCertVerificationError):
                    await self.selector(badplan).select(probe,self.snapshot,supported_kinds=TEST_KINDS)
            finally:
                listener.close()
                await listener.wait_closed()
