# Patterniha domain-list-community: local service group import

This independently implemented parser supports the documented category-text format
from [patterniha/domain-list-community](https://github.com/patterniha/domain-list-community),
reviewed at [8f2ef5bc](https://github.com/patterniha/domain-list-community/tree/8f2ef5bc93f281f1d22c57dbeac7d90d8a2f9e3a).
The project's [MIT license](https://github.com/patterniha/domain-list-community/blob/8f2ef5bc93f281f1d22c57dbeac7d90d8a2f9e3a/LICENSE)
retains Copyright (c) 2018–2019 V2Ray. No actual third-party category list contents,
code or automated update/feed service were copied or embedded.

## Exact rule semantics

The official README describes bare names and `domain:` as subdomain rules, while
`full:` is exact-domain, `keyword:`, `regexp:`, and `include:` have different
meanings and an `@attribute` changes/filters rule membership. TapikVPN service
groups are domain suffixes, not exact-domain or regex matchers.

- Accept a bare domain or `domain:` suffix. Canonicalize with Tapik's existing
  DNS validator (lowercase, IDNA and valid label lengths), reject numeric terminal
  labels/IPs. Match exactly the existing suffix semantics.
- Ignore blank lines and documented comments.
- Explicitly report, never reinterpret, `full:`, `keyword:`, `regexp:`,
  `include:`, attributes, unknown rule prefixes and malformed domain names.
  Includes are **not** followed and source categories are not automatically
  downloaded. A full-domain match is not silently broadened to a suffix.
- Report identical canonical duplicates and nested redundant suffixes. A child is
  redundant only when its actual parent already appears as a suffix in this
  input. The child is omitted with its covering parent recorded; the original
  selected domain scope is not enlarged.
- No more than 32 KiB/4,096 input lines, 128 output suffixes and 32 group slots;
  an over-capacity draft cannot be emitted. Conflict reporting is bounded.
  Existing group ID collision or suffix overlap blocks emission even with
  partial-review approval.

## Operator workflow

Keep an authorized local copy of one category text file. Record the actual source
category, local authorization/terms reference and optional operator-attested
40-character source commit. The repository/license is known, but the origin of
the local bytes is not independently authenticated.

```sh
python -m tapik_bridge.domain_list_intake preview \
  --file /private/authorized-category.txt \
  --category category-demo --terms-ref authorization-001 --authorized \
  --group-id work --label 'Work services' \
  --existing-groups-file /private/current-group-rows.txt
```

The optional existing-groups file is the existing administrator **group row**
format `id | label | comma-separated domain suffixes`, not a raw Bridge config.
Supplying it enables collision/overlap preflight. Without it, only the input's
internal overlaps are checked; the current group editor must still validate
against actual current configuration.

The result lists line numbers, canonical accepted domains/duplicate/overlap
diagnostics, counts and exact review hash. Unsupported rule text is not printed.
If the list contains omitted entries, the preview is not exportable by default.
Review omissions; only if the resulting partial group is intentional, repeat
preview with the explicit `--allow-partial` flag. This does not bypass external
overlap, capacity or syntax constraints.

After review, repeat the **exact same arguments** using `emit`, and provide
`--confirm <review_sha256>`. The digest binds original bytes, source provenance,
selected group ID/label, partial-review flag and optional existing-group-file
bytes. The output contains one reviewed group JSON object plus one text row ready
to copy into the existing service-group editor. No file or configuration is
written, no new policy is installed, and no account permission is granted.
Combine with current group rows only through the actual
`tapik_bridge.service_routing_setup groups-preview` workflow; separately review
and explicitly approve the desired current-policy change and account-specific
route grants. Existing authorization remains authoritative.

No source list is downloaded or auto-refreshed. The secure bounded input reader is
POSIX-only as in existing subscription intake. Normal domain names in this output
are public configuration identifiers rather than provider credentials. No
connectivity or provider health is tested.

Run `python -m unittest tests.test_domain_list_intake` for mixed rule review,
strict suffix handling, IDNA, duplicate/nested/existing group overlap, capacity,
explicit confirmation, real group editor parser/validator compatibility and actual
CLI read-only entry. All fixtures are invented; no external category data or
network operations are required.
