# TapikVPN development Rev.01 — five parallel Python increments

2027-01-01. Source base: public 1.0.2 commit 542d9103ce6d318fb02782f481bae5bf3e3a1176. This is an integration-development checkpoint, not a new public update: published artifact bytes and versions are unchanged. Android route-choice releases are developed and validated separately.

- #31 Smart DNS authenticated per-session TCP/MUX choice: inherit/on/off, distinct account grant and server approval, missing capability or old-server downgrade refuses explicit choice. Windows profile UI and Bridge user permission, CLI controls. No real licensed provider/WAN acceptance; Android work is separate. Direct named TCP scope still applies; no arbitrary resolver from a client.
- #29 Windows Site/Config diagnostics panel with offline preview, explicit network-probe authorization, bounded cancellation, one worker and connection/diagnostic exclusivity. Optional history/import/compare. No real GUI/device acceptance claimed before Windows CI.
- #32 Opt-in signed update durable sequence and payload digest floor across competing processes/restarts; explicit bootstrap and failure on missing/corrupt or changed trust. HTTP/1.0 close-response bounded-reader regression fixed. Production signing/key rotation and end-to-end adapters remain open.
- #32 Restricted report delivery adaptor and HTTPS GitHub transport with fixed repo, explicit opt-in and authorization callbacks, redacted bounded payload, durable receipts and ambiguous no-retry. No live GitHub issue posting or actual credentials. Real admin/user approval wiring is pending.
- #30 Named operator-owned egress policy and registry, explicit account grants and default-off, loopback SOCKS5 test adapter, no silent direct fallback, unsupported transports refused. Live Bridge routing/wire/ingress integration remains pending; no real Tor/provider access.

Source tips:
- SmartDNS 588ed6f933d581d5cafffb51262af45910eac17f
- diagnostics 3313e5ba284059fefd1f8a31db833033bfd39c65
- durable trust 0737cb2578d969a15d01d03d6b57ebf715d92b1f
- report transport cc84a3f8ccd614f2f9486d401774f34bc1ea55d9
- egress registry b6c704864a1258579362abdb3180e54ec89d7c3c

All new provider endpoints/credentials are absent; no field test, production deployment, public OTA version change, or full roadmap completion is asserted.

Independent integrated local regression: 449 total, 431 passed, 18 skipped (including one graphical smoke), zero failures, 43.297 seconds. Five source branches combined without changing Android source, version declarations, download manifest, or packages. Standard cross-platform CI requested on this integration branch.
