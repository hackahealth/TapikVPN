# TapikVPN development Rev.02 — three parallel Python increments
2027-01-01. Base dev/vnext-rev01-jan01 775a04c6c45a4c4b14ccf38b1df5421c5020159b (Rev.01 integrated cb0ee6e, 4 green CI workflows and real Windows Tk diagnostics 12/12 passed). No source version or published package changes yet.

- Authenticated opt-in named egress through native TLS/MUX, exact acknowledgement/no fallback, operator account grants, and numeric TCP only through a configured approved loopback SOCKS/Tor runtime; DNS/domain routing, UDP, GRE, unknown/blocked/private destinations, legacy fallback and conflicts with explicit Smart DNS fail closed. Real general browsing and remote Tor/provider acceptance remain open. CLI proof, not a universal route UI.
- Manual Windows issue dialog with restricted categories, redacted preview and explicit consent, local JSON export only (not sent/queued); POSIX private queue optional. Real external GitHub posting remains disabled without trusted admin/user integration, Windows ACL queue remains open.
- Isolated direct Smart DNS adapter, independently authorized provider and client IP, default-off, original TLS host contract, strict HTTPS scope and no fallback; fails closed when VPN/kill-switch/leak protection active or state unknown. No client activation, destination connection, operating-system DNS changes or live resolver calls. It is not a VPN and exposes the direct source IP.

Source tips:
c3715abd9d6170096133484b0e1f748b1cbfce1b (Bridge egress session)
a0446644cd1ea4f304d09031b028f5dfb49455c4 (manual user report)
3be7be3506221c54c1987d8d4e55619bf987c61e (direct SmartDNS policy)
Independent combined local regression: 474 tests, 455 passed, 19 skipped (two graphical tests included), zero failures, 43.907 seconds. Supplied Windows CI now also tests actual report-dialog widgets in the same single diagnostics shard. Android 1.0.2 release candidate and future Android SmartDNS/diagnostics/verifier branches are separate from this Python integration. No full field acceptance, public update activation, or production deployment.
