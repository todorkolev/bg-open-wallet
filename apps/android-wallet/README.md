# APP-AND portable foundation

This module is the platform-independent Kotlin domain core for the synthetic
Android wallet. It deliberately has no AGP, AndroidX, Compose, emulator or
third-party runtime coordinate: the sealed build has none of those inputs.

The core owns closed policy models, exact history-export cryptography,
run-scoped application identity, release admission, and privacy boundaries.
Android calls are represented by contracts:

- `PhysicalAndroidKeyBridge` is the Android Keystore/StrongBox and fresh
  OS-authorization boundary. BGOW-001.48 owns physical proof of that boundary.
- `AndroidShellPlatformBridge` owns no-backup, capture, clipboard/share,
  notification, indexing and encrypted-store platform application. BGOW-001.48
  owns its device evidence.
- `NetworkSecurityConfigPolicy` emits and validates the exact app-scoped input.
  BGOW-001.48 owns Android resource/application wiring; BGOW-001.54 owns OS
  claimed-HTTPS trust and resolver installation.
- `DistributionPolicy` only consumes already-verified `.test` manifest and
  artifact facts. It never installs. BGOW-001.45 produces the APK/evidence set;
  the manager-owned `adb` harness installs it.

Plaintext export residue is removed by construction: the history codec accepts
only bounded streams and byte arrays and has no path, temporary-file, cache,
share-provider, database or WAL API. The platform bridge separately rejects
any observed residue across success, cancellation and failure outcomes.
