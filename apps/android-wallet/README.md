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

BGOW-001.29 adds the portable activation, PID-pair and fixed Proof-of-Age
clients. `AndroidActivationEvidenceBridge` and the existing
`PhysicalAndroidKeyBridge` are facades: BGOW-001.48 owns physical Android
WebAuthn, Keystore/StrongBox, fresh OS user-control and encrypted-store evidence.
The domain core consumes the exact generated `CTR-001`, `CTR-002`, `CTR-010`,
`CTR-025`, `CTR-026` and `CTR-043` operation surfaces without adding runtime
coordinates.

The activation-time WIA/KA hazard and active SVC-WUS/generic-attestation hazards
are removed by closed wire/route allowlists: those extension points do not
exist in the admitted surface. State-dependent failures that cannot be removed
by construction—expiry, replay, wrong binding, mixed state, crashes and
teardown deadlines—are guarded before call or durable commit and destroy
ephemeral protocol material on rejection. Public snapshots contain counts,
states and digests only, never private-key, raw-token or credential bytes.

## Production Android recovery

Production recovery uses Credential Manager on Android 14 and later. The
Self-Care host must publish Digital Asset Links for the signing certificate
of `bg.openwallet.wallet`, and the wallet provider must accept the corresponding
`android:apk-key-hash:` WebAuthn origin.

The production APK defaults to standard WebAuthn enrollment. Set
`-PbgowLiveFullSelfCare=true` for a full Self-Care deployment, or build with
`BGOW_EXECUTION_OVERLAY=SYNTHETIC_FULL_V1`. The Gradle property takes precedence.
For full Self-Care, set `-PbgowSelfCareTlsSpkiSha256` to the base64 SHA-256
digest of the Self-Care HTTPS leaf certificate's SPKI. Full enrollment requires
the deployment to return an `ENROLLED` receipt from enrollment start when a
previous completion already committed.

## Live wallet build configuration

The synthetic Android app accepts signed LoTE provisioning via
`-PbgowSyntheticTrustAnchorsDir=/path/to/run/trust` or
`BGOW_SYNTHETIC_TRUST_ANCHORS_DIR`. Supply the run's public operator anchors in
`wallet-lote-operator-anchors.base64` and its signed list in
`wallet-trust-list.jws`. The app checks the list's signature and validity
before admitting any issuer or reader roots.

Production compiles its service domain, wallet App Link host, and self-care
relying party from `BGOW_SERVICE_DOMAIN`, `BGOW_WALLET_DOMAIN`, and
`BGOW_SELFCARE_DOMAIN`. For deployments using run-scoped issuance and the
catalogue, supply both `BGOW_LIVE_RUN_ID` and `BGOW_LIVE_RELEASE_KEY_SPKI` at
build time. Register the configured HTTPS callback and publish its Digital
Asset Links association for the distributed wallet signing certificate.
