# Bridge Manager: reviewed community category import (optional offline)

The existing group editor now distinguishes plain suffix lists from a separately
reviewed [domain-list-community import](domain-list-intake.md), independently
adapted from the documented category format at
[patterniha/domain-list-community, 8f2ef5bc](https://github.com/patterniha/domain-list-community/tree/8f2ef5bc93f281f1d22c57dbeac7d90d8a2f9e3a).
The source is MIT; copyright V2Ray 2018–2019. No third-party category contents or
code were copied.

1. Open Bridge Manager's **Service groups** editor.
2. Choose **Review community category… (offline)**, not the plain suffix list
   importer for this format. Browse to the authorized local text file.
3. Enter the source category, nonsecret authorization/terms record ID, optional
   attested source revision, desired new group ID and label. Explicitly attest
   authorization. Leave partial review off initially.
4. Click **Preview / review**. Review all accepted suffixes, omitted entries and
   conflicts in the scrollable report. Full-domain, keyword, regex, includes,
   attributes, malformed rules and duplicate/redundant rows are never expanded or
   silently included. Exact-domain rules are never widened to suffix rules.
   Only after reviewing the omissions, explicitly enable **partial review** if
   the resulting group is the intended one, then review again.
5. Existing unsaved group draft text is checked for group ID or domain overlap
   and capacity. Conflicts cannot be bypassed by partial review.
6. Once eligible, click **Append reviewed row** and confirm. Exact file bytes,
   source/group settings, partial approval and the entire current group draft
   are checked again before append. A changed file or group draft requires a
   new preview. The modal simply appends one row to the current **unsaved**
   editor, without enabling service routing, saving the Bridge config or
   granting access to any account.
7. Continue through the ordinary group editor's separate Preview and Save
   workflow, then explicitly review account permissions if desired.

This GUI uses the same existing domain-list parser/confirmation logic. Its
bounded local regular-file reader also supports Windows where final file
identity can be checked. No download, hosted guide opening, endpoint discovery,
credential import, provider health test or automatic route activation occurs.
The separate CLI flow is still available in [domain-list-intake.md](domain-list-intake.md).

Tests: `python -m unittest tests.test_gui_domain_list_intake tests.test_domain_list_intake tests.test_service_routing_setup`.
The new unit/entry tests invoke the actual modal's callbacks through controlled
widgets and real local synthetic input files, including unauthorized and partial
reviews, cancellation, changed input during confirmation, draft changes,
bounded read and no policy mutation. Native desktop rendering and live network
operation are not claimed by these tests.
