# Windows: Bridge routes and remaining account balance

Use a saved **Tapik Bridge / native / TLS** profile. On the connection page, **مسیرها و اعتبار بریج** authenticates to that Bridge and obtains this account's allowed routes, remaining transfer quota and days. It neither contacts an exit provider nor starts a relay. An active native session also shows a short account summary. The values are the last authenticated snapshot, not a live billing counter; reopen the dialog for a fresh reading.

Save one route while disconnected, then connect explicitly. Named routes require the existing per-connection local SOCKS consent. They are not a whole-device tunnel. The ordinary Bridge and Smart DNS choices only appear when granted. An operator-managed OpenVPN via SOCKS endpoint is labelled as such only if the server declares that adapter. An installed or available adapter is not proof the upstream works. No provider URLs, profiles or secrets are imported by the account dialog.

Old Bridges do not export the versioned directory. Their existing saved profiles remain unchanged; the dialog shows unverified, does not invent routes and never silently switches to a fallback. Missing or invalid quota data is unknown, a server-declared null means no limit/no expiry, numeric zero remains zero. Actual route authorization is rechecked by the Bridge at connection time.

Automated acceptance: `python -m unittest discover -s tests -p test_windows_account_catalog.py` exercises authenticated discovery via a mock, the actual dialog commands with simulated widgets, constraints and credential redaction. The upstream and native Windows desktop still require independent acceptance.
