# TapikVPN managed pluggable transport capability (pilot, runtime off)

## Intended topology and non-goals

Issue #34: owner-operated alternative ingress paths can have independently
authorized client/server PT helpers. The PT layer is a forward/reverse byte
stream transformation only; it does not confer identity or authorization on
the inner Tapik connection, change routing policy, or replace TLS/mTLS/HMAC,
certificate checking, access control, replay protection or user consent.
Each profile/endpoint and helper executable must be explicitly installed,
verified and authorized by the operator who owns or has permission to use the
peer. No public discovery, free bridge enumeration, volunteer relay, broker
abuse or automatic download is included.

A **Tor PT** managed subprocess is not the **Tor network**. The management
contract is reusable by independent applications; the outer helper transports
bytes between an authorized client and its matching authorized server. The
server forwards only to the separately authorized loopback inner application.
Tapik's existing independent Tor/Snowflake mode is unchanged. This capability
does not send Tapik traffic through Tor, a Snowflake broker or volunteer
proxies, and excludes Snowflake from its allowlist. No claims are made about
any particular provider's compatibility, censorship resilience or anonymity.

Official specification references:

- [Tor PT architecture](https://spec.torproject.org/pt-spec/architecture-overview.html)
- [PT configuration environment](https://spec.torproject.org/pt-spec/configuration-environment.html)
- [PT v1 IPC](https://spec.torproject.org/pt-spec/ipc.html)
- [PT per-connection arguments](https://spec.torproject.org/pt-spec/per-connection-args.html)
- [PT shutdown](https://spec.torproject.org/pt-spec/shutdown.html)

## Implemented in `tapik_bridge/managed_pt.py`

- **Linux capability only**, not wired into any route, startup, bundled
  executable, installer, Bridge administration or client UI. Fixed transport
  labels are `obfs4` and `webtunnel`; these are names only, not functionality
  supplied by Tapik. Requires a trusted, separately operator-installed,
  executable regular file with an absolute path and operator-supplied expected
  SHA-256. Checks owner/mode, size <=128 MiB, final-component no-symlink,
  file consistency/hash; executes exact opened inode via Linux proc-fd,
  no shell, inherited environment or arbitrary launcher commands. This is
  not an OS sandbox or product signing chain: same-UID/root mutation of the
  trusted file, dependency/interpreter integrity, and hostile code are outside
  the trust boundary. Local executable/binary filesystem IO must be on
  trusted responsive storage.
- Every invocation has a fresh private temporary state directory with no
  inherited proxy variables or credentials. Required managed v1 environment
  including stdin-close shutdown. Client requests just one allowlisted name.
  Server requests one explicitly authorized numeric bind endpoint and distinct
  loopback inner service, no Extended ORPort, no upstream proxy. Per-session
  state does not persist server certificates across invocations; a future
  durable, protected operator-owned identity design is necessary before real
  rollout. No automatic sharing of generated server args.
- Startup IPC: one 8-second monotonic budget for managed protocol; max 16 KiB
  total, 2 KiB line, 128 lines, ASCII LF records. Require exact VERSION 1,
  one requested SOCKS5 CMETHOD on loopback (numeric IPv4/IPv6 only), or
  one SMETHOD matching authorized server bind, followed by exact DONE.
  Reject duplicate, role/name/address/protocol mismatch, reported errors,
  incomplete/oversized/malformed output and unexpected partial line.
  Unknown well-formed keywords/logs are discarded within limits; only a
  conservative unescaped ARGS subset is accepted. No raw helper stderr,
  diagnostic contents, endpoint credentials or argument values in error text.
  Later malformed/error/initialization records or stdout close invalidate the
  session and close an active stream. The owner must close the session.
- Authorized client has **one numeric peer only**. The manager permits one
  connect attempt to its helper's loopback SOCKS5 endpoint and negotiates
  exact SOCKS5 CONNECT for that preauthorized peer, optional bounded PT v1
  connection arguments (strict ASCII keys, escaping, <=510 serialized bytes).
  No SOCKS4, domain resolution, alternative peer, proxy chain, direct plaintext
  fallback or default authentication callback. A single monotonic 5-second
  budget covers local connect, SOCKS handshake and inner authenticator; socket
  reads/writes use remaining time. Actual caller-provided inner authenticator
  is trusted internal integration code and must verify existing Tapik
  TLS/mTLS/HMAC identity/authorization before returning the authenticated
  stream, preserve deadline and not substitute a different socket peer.
  The pilot has **no real Tapik inner authenticator wiring** and helper
  availability is not a certificate/authentication proof.
- Explicit close shuts the owned stream, closes child stdin, waits briefly,
  then signals the new process group while its leader is still alive and
  escalates if necessary, reaps leader and removes the private state.
  We avoid signaling a group once its leader is reaped, to avoid a reused PID.
  A helper that deliberately detaches/abandons descendants is not confined.
  Before deployment, run trusted helper in dedicated least-privilege OS
  account, cgroup/network namespace or equivalent job supervision, and restrict
  local SOCKS access and helper egress/ingress to authorized peer/inner socket.
  Loopback alone is not isolation from other local processes/users. Helper
  code can itself make network connections: pinned executable trust and
  independently enforced network policy are required.

## Evidence and remaining acceptance

`python -m unittest discover -s tests -p 'test_managed_pt.py' -v` runs
synthetic local helper executables, not actual obfs4/WebTunnel builds. The
helper test process binds a loopback ephemeral SOCKS5 socket, verifies the
requested TEST-NET numeric peer without connecting to it, and exchanges
fixture bytes with a mock inner-auth callback. It covers pinned file
permissions/integrity, environment isolation, argument framing, non-loopback
client listener denial, exact server bind and authenticated inner target,
strict startup/error/timeout/line limits, client permission/inner-auth refusal,
single connect, post-startup error invalidation, process and temporary-state
cleanup. The server fixture only reports the managed contract; no real reverse
transport or listener is exercised.

No actual PT binary, provider, external endpoint, server deployment, installer,
client route, Windows, Android or remote control was tested. Production remains
off until separately trusted/pinned real helper versions, dedicated process and
network containment, stable authenticated server PT identity/configuration,
real owned-peer stream and failure tests, native lifecycle/reconnect and inner
Tapik authentication/authorization are verified. Acceptance of this capability
must not be confused with availability of an operational obfs4/WebTunnel mode.
