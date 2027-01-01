# Chrome native host lifecycle (laboratory adapter, not enabled)

Status: bounded host framing/session management tested on loopback with mock
BridgeClient and listener. **Not a registered Chrome native host, not a working
Chrome SmartDNS route**. No external network or provider tested.

- Operator policy is supplied independently of the browser, off until explicitly
  enabled, fixes extension origin, mode, listener port and opaque local profile
  reference. The browser cannot change profile, send credentials or select
  arbitrary endpoints. No native registration files or OS changes are generated.
- Start the trusted backend only after a matching inspect request. Backend must
  resolve the opaque reference using the operator's private profile store,
  construct BridgeClient with TLS/MUX and the exact requested SmartDNS mode,
  require configured server identity verification (CA/domain or already approved
  pin; no silent TOFU), then negotiate its actual live MUX session. Do not start
  its unauthenticated SOCKS listener.
- The backend must bind a loopback-only HTTP CONNECT listener using a unique
  per-session ephemeral authentication secret and independent authorization of
  destination scope. Its trusted evidence() reports bound port and authentication;
  neither a browser declaration nor JSON may supply this evidence. The listener
  must stop accepting synchronously and drain/close all open streams in
  wait_closed(). Cancellation during startup must clean up partially opened
  resources. None of these steps should load a real profile in automated tests.
- BridgeSession requires same live MUX object, TLS and MUX mode, exact server
  SmartDNS acknowledgement; a replaced/disconnected MUX or invalid ACK refuses
  subsequent inspection. The host closes the listener before stopping client,
  on EOF/malformed frame/expiry; 30-second absolute maximum lease, not extended
  by browser activity. The host startup and native output drain share the same
  deadline. Cleanup relies on the trusted backend's stop/drain implementation.
- Native framing is bounded at 4 KiB. Response never includes profile reference,
  bridge credentials or listener credentials; remains candidate_only. A verified
  installer, Chrome connectNative channel, authenticated browser-to-loopback
  proxy credential lifecycle and real revocation/liveness validation are still
  required. Do not change the extension controller's explicit-mode fail-closed
  behavior until those gates pass.

The host accepts an asyncio reader/writer adapter for the installed native
channel; tests use real local sockets only as framing fixtures, not as a proxy.
No default start_session factory or forwarding listener is included. Direct
SmartDNS is separate; this adapter is only the explicit via-Bridge on/off path.
