# Rev07 consolidated preview build request

Immutable validated source: 26982524e52655bd67f9c6ec5401d38776e843d1;
workflow validation child: 0169385138f79f924b5eaf247bd59e163fd8e026.
All six platform validation workflows succeeded. This branch triggers one
package-only workflow; no release or deployed server change. Version overlay
1.0.3 (Android code 13) exists only in the isolated build runner, not the
published repository or updater channel. The package is a manual test
candidate, not a public release or automatic update. Do not deliver
individual partial components as a finished bundle.

The one artifact contains one consolidated ZIP with five components,
a legacy-schema manifest for offline compatibility checking, all five
component digests/sizes, source identity, a candidate manifest and
preview notices. ZIPs are rebuilt deterministically and checked for
identical digest; Android signature/version/digest is checked separately.
The candidate APK must match the released 1.0.2 certificate SHA-256
1240587e28f2bf45f1eb87d310c685c0e44d7b104239971966bcdb60dd2fadaf,
otherwise no artifact is uploaded. No private signing key is exported.
A released 1.0.2 updater is exercised offline against candidate metadata,
server archive member filters and Windows extraction; no live auto-update
channel or updater signing trust continuity is asserted for other components.

Keep the candidate private to authorized review until explicitly requested.
Live Shecan/provider, Worker/CDN origin, managed PT, Chrome/Android standalone
direct and independent backend attestation remain incomplete operational
gates; exact current validated behavior is described in the included docs.
No public version promotion, production release, or deployment.
