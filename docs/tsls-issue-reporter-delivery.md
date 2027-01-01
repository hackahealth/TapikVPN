# TSLS #32 — admin-side delivery adapter (lab only)

`tapik_bridge.issue_report_delivery.AdminDelivery` consumes the reviewed local
report queue, not raw logs or arbitrary JSON. Default construction requires
trusted server callbacks; without a valid admin session, explicit opt-in, and
a selected report's exact preview approval, no delivery is attempted.

Manual reports require an additional callback that verifies the initiating
user's external publication consent for the exact approval digest. Consent
to local queue submission is not consent to a public GitHub issue.

The fixed destination is `hackahealth/TapikVPN`. No destination parameter,
credential retrieval, token persistence, request creation, or GitHub posting
exists here. Future integration must supply a restricted, operator-configured
server-side GitHub App or equivalent credential with Issues write access only
to that repository. Keep it outside clients, repo, logs and ledger. Use a
bounded transport timeout; report only `DeliveryResult` (numeric issue ID
or explicitly not sent/unknown). Never return exception strings or response
bodies. Auth, opt-in, and manual-consent callbacks must verify trusted host
state, not request-supplied claims. Before enabling, review the public issue
preview and obtain the applicable consent.

The POSIX private directory requires 0700 and ownership by the effective user;
the ledger is 0600. Corrupt or insecure files are rejected, not overwritten.
A reservation is atomically persisted before handing a redacted report to
the injectable transport. This allows restart deduplication: sent reports
return their existing receipt; uncertain attempts never auto-retry because
GitHub issue creation does not supply reliable idempotent POST semantics.
Only known non-delivery can be retried, at most three total attempts. Changed
snapshot or exhausted/uncertain state needs operator review, not a new POST.
The ledger bounds entries at 64; queue remains bounded at 32. No automatic
receipt deletion or issue reopen occurs.

The adapter is not yet wired into a live admin UI/API, sender, or consent
database. Windows private storage/ACL/locking support is still pending. No
production approval or actual external issue post is implied by unit tests.
