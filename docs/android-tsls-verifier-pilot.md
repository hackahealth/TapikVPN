# Android TSLS schema-1 metadata verifier (isolated pilot)

This increment implements **only** Android-compatible Kotlin verification and pure acceptance policy
for the existing Python TSLS schema 1. It does not change the Android version, APK, GitHubUpdate,
Bridge client update path, manifest discovery, installer, UI, or network behavior. The feature is
not active on any Android device. Existing unsigned behavior is untouched until a later approved
and tested integration.

## Trust and verification contract

- An authorized installation owner must provision the Ed25519 **public** key independently of the
  update channel and a positive minimum sequence. The strict trust policy JSON contains precisely
  `public_key` (canonical padded Base64 of 32 raw bytes) and `minimum_sequence`.
- An opted-in caller must fetch only `latest.signed.json`. Missing, malformed, incompatible,
  expired, unsigned, wrongly signed or unavailable metadata is a failure, not permission to use
  `latest.json`. `manifestName` rejects an opted-in call with missing policy, and rejects a
  signed policy explicitly paired with unsigned discovery. This utility does not implement HTTP.
- The Ed25519 provider must be available. The verifier uses the platform JCA algorithms
  `KeyFactory.getInstance("Ed25519")` and `Signature.getInstance("Ed25519")`, with RFC 8410
  SubjectPublicKeyInfo wrapping of the raw public key. Unsupported algorithm, rejected key or
  provider exception fails closed. **API 26–35 availability and behavior have not been verified.**
  Android's API support varies by provider/version; do not enable the feature on any API until
  on-device provider and fixture verification passes. No substitute crypto or provider fallback
  is included.
- Exactly the schema-1 payload bytes are authenticated, without a reserialization step. Product,
  stable channel, schema, positive bounded integer sequence, issue/expiry times (max 31 days),
  strict x.y.z release/component version, all platform/component identities, extension, safe
  ASCII basename, exact signed size (max 2 GiB) and lowercase SHA-256 are checked. Metadata is
  capped at 256 KiB. The strict bounded parser rejects duplicate keys (including escaped
  equivalents), invalid UTF-8, unpaired surrogate escapes, unsupported JSON values, excessive
  nesting and trailing content. Values outside schema-1's object/string/integer subset are
  rejected rather than coerced. The Android artifact is selected only when its component version
  is strictly newer than the supplied installed version; it is not chosen based on another
  component's release.
- After downloading a future integrated client must verify actual streamed size and hash, and
  separately require existing Android package identity and platform APK signing checks before
  installation. `checkAndroidArtifact` is a pure final equality check against a verified
  artifact's size/hash, not a file reader or APK signature verifier.

## Durable-state design and non-goals

`initialFloor` is an **explicit owner bootstrap** and initializes a pure immutable floor to the
provisioned minimum minus one. It is not a normal recovery operation. `acceptDiscovery` assumes a
validated persistent floor supplied by a future caller; it returns a new value carrying the key
fingerprint, original minimum, highest accepted sequence and SHA-256 of the exact signed payload.
Older sequence, different payload at the same sequence, corrupted value or changed key is rejected.
An identical accepted payload at the same sequence may retry while still within its validity period.
`selectCurrentAndroid` verifies the envelope again, requires its sequence and payload digest to
match the current accepted state, and does not advance the floor. A later release without an
Android artifact can still advance the metadata acceptance floor.

These values **do not persist themselves**, and do not constitute completed durable Android
anti-rollback. Future integration must explicitly separate first-use/bootstrap from existing
state; persist and compare the new trusted floor in a serialized, atomic transaction before
returning an accepted release to download/installer code, re-check it before activation, fail
closed on missing/corrupt/unavailable state, and preserve it across application updates and
restarts. Key rotation and authenticated journal recovery require a separately approved migration
that preserves the highest floor; there is no reset method. Android backup/restore, privileged
tampering and interrupted update must be included in the acceptance design. Metadata acceptance
does not mean installation or health acceptance. Existing app's storage, APK signature trust,
remote Bridge delivery path, runtime fallback behavior, and cross-process install serialization
are not changed or claimed validated.

## Cross-language fixture evidence

`android/app/src/test/resources/tsls/schema1-fixtures.tsv` contains one test-only public trust
policy and 22 envelope fixtures. Its valid reference was generated with the current Python
`tapik_bridge.sign_release.build_envelope` against two disposable text artifacts, a temporary
deterministic test-only Ed25519 PEM and explicit timestamps. The same Python verifier checked
all 22 (5 valid, 17 invalid). The fixture files contain only the public key and signed metadata;
no private key, executable update, or production artifact is present. Kotlin JUnit verifies
the same fixtures; additional checks cover signature tamper, parser limits, opt-in selection,
installed component version, received size/digest equality, rejection of older/conflicting
accepted metadata and corrupt floor state.

Run when Android SDK/Gradle is available:
```
cd android
./gradlew :app:testDebugUnitTest --tests com.tapik.vpn.SignedUpdateMetadataTest
```

Laboratory evidence: isolated Kotlin 2.0.21 compiler, OpenJDK 21/JUnit 4.13.2, all six test methods
pass with the fixture resource directory on the classpath. This is JVM verification, **not** an
Android Gradle build, emulator test, API 26 provider test, production-signature approval or actual
OTA installation. No network, production key, release or app version change was performed.
