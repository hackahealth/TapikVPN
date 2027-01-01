# Windows client manual Issue Reporter

The desktop sidebar has **Report an issue (local)**. Select one of four finite
categories; the generated preview is always a manual/unclassified incident,
never a user-assigned high/critical crash. The preview includes only the client
component, category, manual classification, count and deterministic fingerprint.
No typing of arbitrary text, profile details, IP, account identifiers, stack or
log attachments is provided. Changing categories clears approval; review a new
preview before taking a local action.

Windows private queue ACL/locking support is not implemented. The dialog
offers **Export local JSON** only, and asks the user to choose a new destination
and confirm saving the preview. It refuses overwriting; the user must choose a
private local location, direct UNC destinations are refused, and no ACL protection is claimed on Windows. The OS's mapped/synchronized drives are not verified. Status accurately
says exported locally, not queued and not submitted. A failed write may leave
an incomplete file. POSIX private queue additionally offers an explicitly
confirmed local queue action into an existing private 0700 directory. That
approval is local only, not consent to publish.

No token, network transport, GitHub publishing, report collection or admin
approval is wired into this dialog. A future delivery path must verify the
initiator's external publication consent and authenticated admin authorization.
Mocked dialog action tests cover actual button callbacks, finite preview,
cancellation, no overwrite, unsupported Windows queue, and a real POSIX queue.
Real Windows display and ACL acceptance still require platform testing.
