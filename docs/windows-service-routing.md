# Service routing in the Windows client (development candidate)

Use the existing **مسیرها و اعتبار بریج** button on an authenticated, native TLS Bridge profile, then **تنظیم مسیر جداگانه هر خدمت**. Only groups assigned by the administrator appear. Choose an authorized exit for each group, and explicitly choose the default; Block is an intentional refusal. Use the block-all action as a safe starting point, or edit each group individually. Unknown accounts/old servers without the catalog cannot select the new mode.

The choice is saved for a later explicit connection. The request must be acknowledged exactly in both PING and live MUX replies before a local SOCKS listener can become ready. It is one session with server-side destination routing, not a full-device VPN. Apps must supply original TCP hostnames: numeric-only destinations, DNS/UDP, ambiguous domains and unsupported transports are denied. No automatic fallback, provider discovery, privilege escalation, user-defined admin ACL override or silent system/network changes. Existing single route profiles remain usable.

The route catalog is not proof of upstream health. A saved selection may be refused if authorization changed or the server is older. Reopen the account dialog to refresh the available groups/configuration. The manager controls custom group domains; the client selects exits from the authoritative catalog.

Local unit tests run through the editor's actual controls with simulated widgets, policy parser, BridgeClient wire handling and older profile regressions. A native Windows desktop, live provider and full-device integration are separate acceptance gates.
