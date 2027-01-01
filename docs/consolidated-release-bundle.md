# Consolidated TapikVPN distribution bundle

The standalone bundle is for a recipient who wants a single file containing
the released Bridge, Windows, Linux, Android and Chrome packages. It is not
an OTA package and does not replace `downloads/latest.json`.

## Build from verified, immutable platform artifacts

1. Publish or stage each platform's **new versioned** package through the
   applicable build/signing process. Never overwrite a previously published
   filename with different bytes. Keep package versions independent where needed.
2. Ensure `downloads/latest.json` lists exact Bridge/Windows/Linux/Android
   filenames, versions, sizes and SHA-256 values. In the current OTA schema,
   Chrome remains a separate checksum entry in `downloads/SHA256SUMS.txt`;
   the builder finds exactly one current Chrome ZIP there and verifies its
   internal manifest version and hash. Do not add the bundle itself to either
   source metadata file.
3. Check the per-platform release gates (including signed APK verification
   and Android version/install/lockdown tests when relevant). Build this
   standalone bundle only from the verified package set:

   ```sh
   mkdir -p /tmp/tapik-bundle
   python tools/build_bundle.py --downloads downloads --output-dir /tmp/tapik-bundle
   ```

   This writes `TapikVPN-bundle-<OTA-manifest-version>.zip`. It returns the
   existing file only if the resulting bytes are identical; otherwise it
   refuses to overwrite the file. If a new platform package set changes
   without changing the OTA manifest's top version (for example a Chrome-only
   revision), use a separate checkpoint/output directory and agree a new
   consolidated distribution version before publishing; do not replace an
   already distributed bundle with different bytes under the same name.

The deterministic outer ZIP stores the five original binary archives without
recompression, exact source `latest.json` and `SHA256SUMS.txt`, optional exact
`RELEASE-NOTES-fa.md`, a bilingual `README-BUNDLE.md`, and
`bundle-manifest.json` with each actual artifact size/hash/version (including
Chrome's measured size, since its source checksum entry has no size).
`BUNDLE-SHA256SUMS.txt` verifies every outer member except itself. Fixed member
ordering/timestamps/modes make two builds from identical inputs byte-identical.
No credentials, live configuration or per-user state should be included.

The builder verifies published hashes and sizes before building and again
while copying; checks filename/manifest version agreement plus embedded
Python/Chrome versions; checks that Android is a valid ZIP with
AndroidManifest.xml; refuses unexpected keys, path traversal, duplicate
members, symlinks, malformed metadata and missing or modified artifacts.
It **does not** parse Android's binary version metadata or verify an APK
signature. The signed Android CI must independently check both, including the
existing signer, before the actual APK is admitted. Hashes alone do not
establish release trust or operational acceptance.

## Next release: include optional Linux GUI without changing existing ZIPs

- The existing `tools/build_release.py` enumerates Python/JSON modules under
  `tapik_bridge/`, and explicitly lists standalone Linux files in `LINUX`.
  A new module under that directory is included automatically; a root-level
  launcher (for example `tapik_linux_gui.py` or an agreed shell launcher),
  a .desktop file, GUI-only dependency file, icon and GUI setup guide are
  **not** included automatically. Add their **actual verified paths** to
  `LINUX` when implementing the launcher. Do not list placeholder files.
- Keep CLI/service install and command line operation working without a
  graphical session or optional GUI dependencies. Document GUI prerequisites,
  launcher command, supported distribution/display environments and whether
  it can manage the service. Do not add GUI startup as a mandatory service
  dependency or automatically activate route/protection settings.
- Bump the Linux client version when its archive bytes change. Build the
  new Linux ZIP (and any other changed platform ZIP) under the new filename;
  verify every launcher and doc is present inside the ZIP and test CLI/service
  on a headless system plus the GUI on its supported display environment.
  Verify old Linux ZIP Git blob and SHA-256 remain unchanged. Only advertise
  the GUI if that actual archive contains the launcher and relevant tests pass.

## Next release: Chrome version and manifest integrity

- Bump Chrome independently in both `chrome-extension/manifest.json` and
  `chrome-extension/package.json` (identical versions), include actual
  files by updating the packager's explicit `CHROME` file list as needed,
  and build `TapikVPN-chrome-<new-version>.zip`. Verify its internal
  `manifest.json` version and complete extension contents. Do not rebuild
  an old published Chrome ZIP at its original filename.
- Keep every historical Chrome ZIP byte-identical. Replace only the current
  Chrome **row** in `SHA256SUMS.txt` with the new independently verified
  file/hash, retaining current checksums for the other components. The current
  OTA `latest.json` schema deliberately has no Chrome entry: the bundle
  derives Chrome metadata from the current checksum and verified ZIP,
  without inventing a platform inside OTA metadata. A future schema change
  must be separately reviewed with old updater compatibility tests.
- Chrome remains an experimental developer-mode **unpacked** extension.
  Update by replacing the unpacked files and reloading it manually.
  A ZIP, bundle, GitHub release or version bump does not turn this into an
  automatic Chrome Web Store updater. Only claim features whose actual Chrome
  version has been built and tested; platform-specific Smart DNS and route
  restrictions must be clearly stated in release notes.

## Validation and delivery

`python -m unittest tests.test_bundle` checks deterministic assembly,
verification and immutable destinations with synthetic artifacts. Run the
same command plus actual manifest/packaging tests and build twice from the
real candidate packages before delivery. Extract in a temporary directory and
verify `sha256sum -c SHA256SUMS.txt` and
`sha256sum -c BUNDLE-SHA256SUMS.txt`; neither command executes the bundled
packages. Share the resulting bundle SHA-256 and the exact source commit
after approval. An all-green bundle integrity check does not prove actual
network/provider support, automatic OTA trust or complete platform protection.
