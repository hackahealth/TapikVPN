# Android Smart DNS cross-language loopback verification

Tested Android source: `d84b4ace088033635c108a37364c992a09840dd6`.
New Python Bridge: `588ed6f933d581d5cafffb51262af45910eac17f`,
`tapik_bridge/server.py` Git blob `eb0d48ae2bf5221c5a2c8867c4b0d59f0c9324d7`.
Legacy comparison: original `542d9103ce6d318fb02782f481bae5bf3e3a1176`
server blob without client-selectable Smart DNS negotiation.

JVM compilation used Kotlin 2.0.21, Java 21, JVM target 17, JUnit 4.13.2,
and real org.json 20240303 (Maven Central artifact checksum checked).
Compiled actual Profile, BridgeSmartDnsChoice, BridgeClient, BridgeProtocol,
Mux, StandardTransport, ShareProxy and BridgeSmartDnsChoiceTest sources.
Synthetic JVM stubs provided in-memory Android Context/SharedPreferences for
certificate pin storage, constant screen-on state, and fail-if-invoked
OpenVPN, selected-services and fragmentation helpers. No Android VPN service,
hardware, native TUN, or Activity UI was exercised by the JVM fixture.

## Reproduction outline (loopback only)

1. Checkout the exact Android and Bridge references above in separate worktrees.
   Compile the listed Android Kotlin files with the stated dependencies and
   fixture stubs. Run `BridgeSmartDnsChoiceTest` (5 tests).
2. In each Bridge worktree, use a temporary config, temporary generated TLS
   certificate and `BridgeServer.apply_config`. Configure an example domain,
   a dummy public numeric resolver, and two synthetic accounts: approved
   (client choice true) and legacy (no permission). Replace SmartDNS.resolve
   with an assertion-raising mock: this test must never resolve through a
   provider. Bind `asyncio.start_server(functools.partial(server._handle, 443),
   "127.0.0.1", 0, ssl=context)`; read the assigned port.
3. For each case instantiate a Kotlin BridgeClient pointing only at the
   loopback server, use a distinct device id, fixture account password,
   `tls=true`, `transport="tapik"`, and requested `smartDnsMode`.
   Call `ping()` followed by `prepareSmartDnsSession()`. Count expected
   accept when both return and expected denial when BridgeException is thrown.
   Always call `stop()` and close server listeners/sessions after each run.
4. For legacy validation load the exact old server blob (not a working tree
   containing new changes). Do not use any real provider, account or keys.

| Server | Client mode | Account | Expected | Observed |
| --- | --- | --- | --- | --- |
| New | On | approved | accept TLS/MUX | PASS |
| New | Off | approved | accept TLS/MUX | PASS |
| New | Inherit | legacy | accept | PASS |
| New | On | legacy | deny | PASS |
| Legacy | Inherit | legacy | accept | PASS |
| Legacy | On | approved | deny missing acknowledgement | PASS |
| Legacy | Off | approved | deny missing acknowledgement | PASS |

All seven actual Kotlin-to-Python TLS handshake cases and all five JUnit
tests passed. Three edited Android XML resources were parsed successfully.
This is laboratory protocol/serialization evidence, not full Gradle APK
compilation, device TUN, visual acceptance, field/provider validation, or
deployment. The two TCP/UDP Smart DNS resolver and local destination routing
paths are covered separately in Bridge Python fixture tests.
