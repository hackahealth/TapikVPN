# TapikVPN development Rev.03 — authorized catalog input and route development
2027-01-01. Base Rev02 7f9774e25d2a1d72cbe6cf794f0adc155b5d6731. This source checkpoint does not change public version or download bytes. Public main Android 1.0.2 publication is independent.

- Signed catalog offline ingress: explicit trusted enrollment, preview without durable mutation, exact-envelope SHA consent, revalidation/rollback/expiry and revocation checks before atomic import. Count-only summary, no Telegram API/transport, credentials, remote execution, or automatically activated profiles.
- Operator-approved signed catalog source: one opt-in HTTPS origin, fixed path, public numeric DNS results, verified TLS hostname, bounded strict response and cache pin. No provider discovery, redirect, unsigned fallback or routing.
- Direct Smart DNS HTTPS connector: isolated, explicitly authorized named HTTPS only; no system DNS/route or general proxy, verified public address and original TLS hostname, protection state and transition checks, no silent fallback. No application activation yet, no VPN claim.
- Approved local Tor egress domain proof: separate operator grant for already-running approved loopback Tor, explicit capability acknowledgement, strict public multipart domain TCP 80/443 and Tor SOCKS5 0xF0 RESOLVE followed by numeric connection through same runtime. Public-IP and domain/IP routing controls, reject private/special/ambiguous/unsupported destinations, no system resolver, no DNS/UDP/GRE or hidden direct fallback. Synthetic loopback only; not proof of anonymity, real Tor connectivity, or general whole-system browsing.

Source tips:
c016c98f76383ac2eb4551e1886f0623fc50ef59 (HTTPS catalog)
a315696c22aff847fe1e8cf9998b93e0b49ac161 (offline catalog)
fe19649f99cda87e9da50738cb0d91fd3940e5b3 (direct HTTPS)
bfd58f66f633951609263b619ca301fe80f936cc (Tor domain)

Independent merged Python regression 514 total, 495 passed, 19 skips, zero failures (44.978 s). Egress combined focused 76 pass; catalog combined 46 emergency + 5 import pass; 9 direct resolver + 10 direct HTTPS pass. Actual provider access and all route activation/GUI/field gates remain separate.
