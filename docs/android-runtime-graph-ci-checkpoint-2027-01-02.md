# Opt-in exact Android runtime graph CI evidence checkpoint — 2027-01-02

This is a **source-only, no-clearance** evidence run from exact parent `10fa5aea7c7241f59fb12b82223a51b8a747b03b`. The CI guard applies only to a push on `dev/integrated-jan02` whose exact HEAD commit message is `TapikVPN graph evidence only (2027-01-02; base 10fa5aea)`. Its checkout verifies that exact parent, exact head, and that only this workflow, this document and the opt-in init script differ from the parent. Any other push or dispatch uses the pre-existing isolated Android candidate pathway; main and ordinary branches retain their original jobs.

The prior integrated branch head `4bb87c179374b98917b007f4f51e7dac50d6f161` passed Windows/Linux/Python/certificate/isolated Android CI. The pending direct Java source evidence adds new Python tests. Updating that existing head to this checkpoint is expected to trigger two workflows by their path filters: Python regression (new tests) and one Android graph-only job. No Windows, Linux, Chrome, certificate or preview bundle workflow path is changed. The actual run list must be verified after authorized ref update.

No local graph execution was possible: Java was present but no Gradle/Android SDK/cache and the audit environment was read-only. A graph-only job installs the pinned SDK prerequisites, uses Java 17 and the existing Gradle wrapper, and runs:

```sh
cd android
./gradlew --no-daemon --console=plain --quiet -I ../tools/android-runtime-evidence.init.gradle :app:tapikRuntimeEvidence
```

The init script captures selected Maven coordinates, requests and constraint edges, actual Gradle resolved artifact SHA-256/lengths, and bounded explicit license/notice candidate paths/hashes in AAR/JAR and nested classes.jar. It does not extract, execute or upload downloaded artifacts. It emits a fresh private runner JSON file when the output environment variable is set. No local file paths or raw exceptions are included in the normalized graph; unexpected formats fail closed. Non-artifact components (such as BOMs) remain explicitly identified for review. Top-level and classes.jar member scanning is not exhaustive source/header/license review of every embedded byte.

The workflow enrichment code fetches POM metadata only from fixed HTTPS Google Maven/Maven Central publishers using validated selected coordinates, bounded reads and restricted redirects. It records POM hash, direct publisher-declared license names and unresolved/inherited declarations as candidate metadata; it does not claim that retrieved POM is exactly the Gradle-used metadata nor that licenses are complete. Raw POMs/URLs from license fields are not emitted. Only the sanitized graph and metadata between TAPIK_RUNTIME_EVIDENCE_BEGIN/END are logged. Known direct six AAR pins are compared to exact resolved artifact digests and any mismatch fails after evidence is printed. Graph/POM evidence cannot confer public release clearance.

The job has read-only contents permission, checkout credentials are not persisted, SDK/Gradle raw logs are not emitted, no secrets read, no APK/native binary build, no signing, no emulator, no upload-artifact, no release or updater writes. No prior full CI gate is replaced for subsequent source changes.

## Local static verification before authorized run

YAML parsed successfully. Original build/install jobs unchanged; original isolated job unchanged except the one-event marker expression. Five guard cases tested: exact marker push triggers only graph job on integrated ref; normal integrated push and manual dispatch retain isolated APK validation; main and other pushes retain normal APK build/install. All four graph run shell scripts pass bash syntax check. Inline Python compiled and synthetic graph, hash mismatch, path/credential/redirect rejection, POM/parent/declaration/entity guards tested. Actual Gradle task runtime remains unverified until this evidence run; no new CI run or remote ref update performed by this checkpoint preparation.

After a successful authorized run, audit all extra selected dependencies and their source/license notices, reconcile final APK DEX/resources and native ABIs with exact source/build/link evidence, and complete independent scope and publication review. This graph alone does not close those remaining gates.
