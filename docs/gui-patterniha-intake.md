# Bridge GUI: optional offline Patterniha review

From Bridge Quick Setup, open **Authorized local subscription**, then
**Review Patterniha community export… (offline)**.

The optional source is the documented MIT repository
[patterniha/Free-Configs](https://github.com/patterniha/Free-Configs) (documentation
revision `5ef75c327c8816bfaa0779517d78eea715251d33`). This adapter does not fetch
or include its configuration contents. Repository licensing does not authorize
use of any provider account. Obtain a local export independently and verify
permission/terms; enter a non-secret permission record ID, validity (1–31 days),
optional attested commit, and local text/base64 format.

1. Choose the local file, explicitly attest permission, and preview the mixed
   input. The report uses only item IDs, protocol kinds and redacted status:
   validated, unsupported, malformed or duplicate. Endpoint health remains unknown.
2. Select one validated unique item, then review the exact selected candidate.
   The source digest and selection digest bind file bytes, source, expiry,
   format and candidate. A changed input or expired attestation is refused.
3. Approve writing one private credential-bearing JSON file into an existing
   operator-owned private directory (0700). Existing files are not overwritten;
   new files are 0600. The writer uses the existing POSIX secure local reader and
   private writer. Windows and platforms without these primitives do not read or
   stage this credential-bearing export.
4. To continue voluntarily, use the existing authorized subscription intake for
   the staged single-candidate file: source `patterniha-free-configs`,
   authorization basis `provider-published-authorized`, same non-secret terms
   record and no longer validity than reviewed (see timestamp in preview).
   Perform its separate metadata approval and optional isolated runtime handoff.

No URL fetching, external endpoint probing, provider activation, host route
change, account grant, route registration or automatic selection takes place.
This is private staging only; deleting the pending file is the operator's choice.
The existing basic subscription and OpenVPN workflows remain unchanged.
See [CLI intake](patterniha-community-intake.md) for further details.
