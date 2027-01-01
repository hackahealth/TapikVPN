# Bridge local Issue Reporter review

The Bridge panel is presently a local configuration editor: `tapik_bridge.gui`
reads/writes the local Bridge configuration and starts the server; `admin.py`
operates on local config. Neither exposes a verified administrator session for
external issue delivery, and a manual JSON export does not prove who initiated
it or that they consented to public publication.

The new **Reports** tab deliberately does not have a Send button. Open an
explicitly selected client-exported report file on Windows or POSIX. Only
a single strict manual client preview is accepted; files are unverified
origin and do not enter the queue. On POSIX, open an existing private report
queue to inspect its bounded reports and existing delivery receipts.
The review displays the exact proposed public publication payload and
approval digest computed by the same functions as AdminDelivery, together with the exact title/body rendered by the HTTPS adapter’s pure formatter. It does
not change the queue, receipts or routing state (the existing queue lock
may be acquired). No issue publisher is constructed and no credential is read.

The **Export review locally** button requires explicit confirmation to
write a new JSON file, refuses overwriting, and writes only the review
payload/digest and a false external-authorization flag. This is for operator
review, not a report submission, and cannot be ingested as a fresh client
report. Use a private local location; Windows ACL protection is not asserted.
No free-form fields, IDs, credentials, URLs supplied by users, or log dumps
are included. Report and receipt state must not be confused: a receipt marked
sent reflects a historical attempt, not the act of reviewing.

The same functions are available to a local operator:

```sh
python -m tapik_bridge.admin_issue_review file --file /private/client-report.json
python -m tapik_bridge.admin_issue_review list --directory /private/report-queue
python -m tapik_bridge.admin_issue_review preview --directory /private/report-queue --fingerprint <report-fingerprint>
python -m tapik_bridge.admin_issue_review receipt --directory /private/report-queue --fingerprint <report-fingerprint>
python -m tapik_bridge.admin_issue_review export --file /private/client-report.json --output /private/new-review.json --confirm-preview <approval-digest>
```

Use `export --directory ... --fingerprint ...` instead of `--file` for a queue
entry. Do not pass credentials. The digest confirms the exact local review
export only; it is deliberately not proof of public publication consent.

**Remaining trusted integration:** a separate authenticated administrator
permission/opt-in check, originating-user identity and durable per-snapshot
external publication consent for manual reports, a bounded authenticated
report ingress, and verified server-side operator credential configuration.
Only then wire the existing AdminDelivery and restricted GitHub transport.
Do not wire a local UI checkbox or supplied JSON flag to the consent callback.
Automatic high/critical submission must use trusted control-flow signals and
deduplicated existing queue; ordinary disconnect is never a crash. Windows
secure queue/ACL remains unsupported. Actual live publishing has not been
tested or enabled.
