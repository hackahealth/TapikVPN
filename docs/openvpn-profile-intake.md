# Operator-owned OpenVPN profile intake (preview)

The Bridge can now validate a local, self-contained OpenVPN client profile and
prepare it as an **inactive** pending file. It is not a one-click running
OpenVPN tunnel. No provider probes, host routing/DNS/firewall changes or engine
launches occur. The existing inbound OpenVPN server/exporter is separate.

1. Use a profile supplied by a provider/account you are authorized to use. Preview:
   `python -m tapik_bridge.openvpn_profile preview path/to/private.ovpn`.
   Works offline on Windows and POSIX. Output includes protocol, remote count,
   authentication type, and explicit not-connected state. It excludes endpoints,
   source contents and all credentials.
2. Only on POSIX with an owner-private (0700) directory, stage:
   `python -m tapik_bridge.openvpn_profile stage path/to/private.ovpn --directory private-pending --id office --approved`.
   This creates only `office.ovpn.pending` with permissions 0600; existing files
   are never overwritten. Staging is deliberately unavailable on Windows until
   owner-only ACL validation is implemented. Don't commit or upload the pending
   profile, directory or provider material. The Manager can additionally bind
   review to staging with an in-memory fingerprint of canonical content; the
   fingerprint is sensitive metadata and is not part of the displayed summary.
   Retain/delete it according to your
   credential retention policy, not in a shared/download folder.
3. Activation is a distinct operator gate: configure an approved OpenVPN engine
   in an isolated network environment, with explicit fail-closed routing and DNS.
   Do **not** run pending profiles in the Bridge host network namespace. The
   `client` option permits server-pushed settings; even a syntactically validated
   profile cannot itself guarantee isolation. Verify the actual provider's VPN
   configuration, CA and name policy, operating system network isolation, local
   SOCKS5 listener, DNS and tunnel-down behavior first. Then use the documented
   existing TCP-only OpenVPN sidecar registration and per-account route grants.
   On POSIX, once these checks are actually completed for this pending profile,
   generate the non-secret handoff:
   `python -m tapik_bridge.openvpn_profile bind-preview --directory private-pending --id office --port 15432 --activated-and-verified`.
   This revalidates the 0700 directory, staged 0600 file and canonical profile before
   emitting the existing loopback TCP SOCKS5 route entry (no credentials).
   It performs no DNS or network probes, and does not attest the external runtime
   is using this file: the explicit flag is the operator's own confirmation.
   Register the resulting route through the Bridge manager, with default fallback
   blocked, and grant it only to authorized accounts. UDP is absent from that Bridge
   adapter, even if the provider tunnel uses UDP.

The parser is intentionally limited: one client/TUN profile, explicit remotes,
server TLS verification, inline CA, certificate/private-key pair or login,
selected client transport, authenticated TLS keys and approved cipher options.
Unsupported profiles are rejected rather than silently edited. Files containing
external paths, scripts/plugins, management, host routes, DNS, compression,
logging or unsupported directives are refused. Certificate/key envelopes are
validated syntactically only; provider identity, certificate validity, runtime
compatibility (including interactive or encrypted-key authentication), and
connectivity are not established. No raw untrusted profile is executed by the
Bridge. Inline credentials remain in the private source and pending files and
should never appear in logs, reports, shared catalogs, or issue attachments.

See `docs/openvpn-egress-sidecar.md` for the separate existing sidecar path.
