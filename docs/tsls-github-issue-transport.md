# TSLS GitHub transport — opt-in admin integration

The `tapik_bridge.github_issue_transport.GitHubIssueTransport` adapter is
implemented and tested using mock connections only. No real token was read or
issue posted. It uses a direct certificate-validated HTTPS connection to
`api.github.com:443` and a fixed Issues API path for `hackahealth/TapikVPN`.
Redirects are never followed; no URLs supplied by a client are accepted.
Only the enum-only report preview is serialized into a public issue.
Response bodies are not logged or persisted. A bounded numeric issue number
from a valid 201 response is the only successful receipt. Explicit HTTP
rejection statuses return known non-delivery; timeouts, uncertain statuses,
malformed responses and redirects return unknown and cannot be auto-retried
by AdminDelivery. Socket timeout is 10 seconds; body size is capped at 64 KiB
with an elapsed-time deadline checked while reading. The socket timeout is
not claimed to be a hard wall-clock deadline for TLS/headers.

## Deferred host wiring (not a public CLI or live endpoint)

Only a trusted server-side owner/admin integration may set the environment
flag `TAPIK_ISSUE_REPORTING_ENABLED=1` and provide its repository-restricted
Issues-write credential in `TAPIK_GITHUB_ISSUES_TOKEN`. Use a protected
service secret or secret manager, with minimal scope and rotation. Do not
put the token in a client, source, command line, log, error output, or
report database. The environment is read only when the trusted host
deliberately calls `from_environment()`, and the transport remains disabled
without the explicit flag. The environment flag alone is NOT user or admin
authorization.

Once the host has verified admin sessions and durable, per-preview external
consent, wire the existing adapter as follows (illustrative trusted server
callbacks, not implemented auth endpoints):

```python
transport = GitHubIssueTransport.from_environment()
delivery = AdminDelivery(
    private_report_directory,
    authorize=verified_admin_delivery_permission,
    opt_in=current_admin_delivery_opt_in,
    manual_consent=verified_initiator_external_snapshot_consent,
    transport=transport,
)
preview = delivery.preview(verified_admin_session, selected_fingerprint)
# Show the exact preview payload and obtain external approval first.
# For manual reports, verify the initiating user's specific approval too.
receipt = delivery.deliver(verified_admin_session, selected_fingerprint,
                           preview["approval"])
```

The existing local reporter CLI remains local-only. It cannot prove a server
admin session or initiating user's external consent, so no live send command
has been added. Integrate verified auth, consent storage/UI, server secret
provisioning and review before enabling runtime delivery. Windows ACL/ledger
support, real API acceptance and operator reconciliation of unknown receipts
remain open. Unit tests use synthetic credentials and fake HTTPS, including
the actual AdminDelivery persistence path; they never contact GitHub.
