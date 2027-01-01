"""Deterministic policy and loopback TCP tests; no external network calls."""
import asyncio
import unittest
from tapik_bridge.egress_policy import EgressDenied, EgressPolicy


def make_policy():
    return EgressPolicy({"users": {
        "alice": {"allowed": ["office", "local-tor"], "default": "office"},
        "bob": {"allowed": ["direct"], "default": "direct"},
    }}, ["office", "local-tor"])


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = make_policy()

    def choose(self, user="alice", **kwargs):
        return self.policy.select(user, available_names={"office", "local-tor"}, **kwargs)

    def test_default_and_explicit(self):
        self.assertEqual(self.choose(), "office")
        self.assertEqual(self.choose(requested="local-tor"), "local-tor")
        self.assertEqual(self.choose("bob"), "direct")

    def test_unauthenticated_unknown_and_cross_user_denied(self):
        for user in (None, "", "unknown", "Alice", []):
            with self.subTest(user=user), self.assertRaises(EgressDenied):
                self.choose(user)
        with self.assertRaises(EgressDenied):
            self.choose("bob", requested="office")

    def test_unapproved_direct_and_unknown_denied(self):
        for requested in ("direct", "unknown", "", "block", "socks5://example.org:1080", 42):
            with self.subTest(requested=requested), self.assertRaises(EgressDenied):
                self.choose(requested=requested)

    def test_matching_rule_precedence_and_block(self):
        self.assertEqual(self.choose(forced_route="local-tor"), "local-tor")
        self.assertEqual(self.choose(requested="local-tor", forced_route="local-tor"), "local-tor")
        for rule in ("block", "direct", "missing"):
            with self.subTest(rule=rule), self.assertRaises(EgressDenied):
                self.choose(forced_route=rule)
        with self.assertRaises(EgressDenied):
            self.choose(requested="office", forced_route="local-tor")

    def test_unavailable_never_falls_back(self):
        with self.assertRaises(EgressDenied):
            self.policy.select("alice", available_names={"local-tor"})
        with self.assertRaises(EgressDenied):
            self.policy.select("alice", requested="local-tor", available_names={"office"})

    def test_configuration_validation(self):
        entries = [
            {"allowed": ["missing"], "default": "missing"},
            {"allowed": ["office"], "default": "direct"},
            {"allowed": ["office", "office"], "default": "office"},
            {"allowed": ["block"], "default": "block"},
            {"allowed": "office", "default": "office"},
            {"allowed": ["office"], "default": "office", "runtime": "client"},
            {"allowed": ["office"], "default": None},
        ]
        for entry in entries:
            with self.subTest(entry=entry), self.assertRaises(EgressDenied):
                EgressPolicy({"users": {"alice": entry}}, ["office"])
        with self.assertRaises(EgressDenied):
            EgressPolicy({"users": {}, "extra": True}, [])

    def test_grant_snapshot(self):
        grants = {"alice": {"allowed": ["office"], "default": "office"}}
        policy = EgressPolicy({"users": grants}, ["office"])
        grants["alice"]["allowed"].append("direct")
        with self.assertRaises(EgressDenied):
            policy.select("alice", requested="direct", available_names={"office"})


class ConnectorTests(unittest.IsolatedAsyncioTestCase):
    async def test_approved_registered_loopback_and_no_direct(self):
        seen = []
        finished = asyncio.Event()

        async def receiver(reader, writer):
            try:
                seen.append(await reader.readexactly(4))
                writer.write(b"pong")
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()
                finished.set()

        server = await asyncio.start_server(receiver, "127.0.0.1", 0)
        async def direct():
            self.fail("direct connector must not run")
        async def registered(name):
            self.assertEqual(name, "office")
            return await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1])
        async with server:
            reader, writer = await make_policy().open_tcp(
                "alice", requested="office", available_names={"office"},
                open_direct=direct, open_registered=registered)
            try:
                writer.write(b"ping")
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.readexactly(4), 2), b"pong")
                await asyncio.wait_for(finished.wait(), 2)
            finally:
                writer.close()
                await writer.wait_closed()
        self.assertEqual(seen, [b"ping"])

    async def test_connect_failure_no_direct(self):
        calls = []
        async def direct():
            calls.append("direct")
        async def registered(name):
            calls.append(name)
            raise OSError("fixture unavailable")
        with self.assertRaises(OSError):
            await make_policy().open_tcp(
                "alice", available_names={"office"}, open_direct=direct,
                open_registered=registered)
        self.assertEqual(calls, ["office"])

    async def test_access_denial_no_callback(self):
        async def forbidden(*args):
            self.fail("denied request must not connect")
        with self.assertRaises(EgressDenied):
            await make_policy().open_tcp(
                "bob", requested="office", available_names={"office"},
                open_direct=forbidden, open_registered=forbidden)
        with self.assertRaises(EgressDenied):
            await make_policy().open_tcp(
                "alice", forced_route="block", available_names={"office"},
                open_direct=forbidden, open_registered=forbidden)

    async def test_operator_approved_direct_only(self):
        async def direct():
            return "direct"
        async def registered(name):
            self.fail("registered connector must not run")
        self.assertEqual(await make_policy().open_tcp(
            "bob", open_direct=direct, open_registered=registered), "direct")


if __name__ == "__main__":
    unittest.main()
