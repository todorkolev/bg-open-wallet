# EXT-DISTRIBUTION — Mobile Distribution and Update Channels

[← External integrations](README.md) · [Platform](../components/ops-platform.md)

> **Status:** `DRAFT`

## Authority and ownership

The project owns the active synthetic install harness and release-policy
manifest. Apple/Google and any approved managed/private distribution operator
control only future production review, store signing, rollout and removal. The
active profile has no Play Store, App Store or TestFlight dependency or claim.

## Active `SYNTHETIC_E2E_V1` profile

- Android produces an exact APK, signed by the run-scoped
  `android-synthetic-apk-signer` SoftHSM key. The harness verifies artifact digest,
  application ID, `versionCode` and signer continuity, then performs clean
  install and in-place upgrade with `adb`. A compatible rollback is exercised
  only when the signed `.test` manifest lists that exact non-blocked version.
  All 32 lowercase hex nybbles of decoded 16-octet `run_id` follow literal `r`:
  IDs are `bg.openwallet.synthetic.r<suffix>.wallet` and `.verifier`.
- iOS simulator distribution stores exact deterministic uncompressed POSIX
  ustar `.app.tar` bytes, not a mutable `.app` directory. The archive contains
  exactly the declared top-level app bundle and follows the machine-profile
  ordering, normalized-header/mode, safe-path, symlink and allowed-entry rules.
  Ustar uses UTF-8 `name≤100`/`prefix≤155`, the unique longest valid split ending
  before `/`, path≤256 bytes including separator/component≤100, no PAX/GNU, and
  exactly two final 512-byte zero blocks with no trailing octets.
  The qualified macOS runner verifies the tar digest and complete tree before
  safe extraction into a new empty directory and only then passes the verified
  app root to `simctl`. The separate physical-device row stores the exact
  Xcode-exported `.ipa` bytes; before install the runner verifies its one
  `Payload/*.app`, safe archive structure, exact bundle/version/build,
  Apple-issued certificate chain and pinned certificate-DER digest,
  provisioning profile, device scope, entitlements and every nested code
  object. It is development/ad-hoc only, not App Store/TestFlight distribution.
  Bundle ID is `bg.openwallet.synthetic.r<suffix>.wallet`. Release version is
  strict canonical `x.y.z` with each component `0..999`; build ID is canonical
  decimal `1..2100000000` and supplies Android versionCode/iOS CFBundleVersion.
- `synthetic-release-manifest-v1` at the reserved `.test` update endpoint binds
  one `artifact_set_digest`, monotonic sequence, minimum and blocked versions
  and the exact compatible rollback set. The unsigned, digest-bound RFC 8785
  artifact-set object contains exactly 21 ordered rows for 20 active artefact
  families, including separate simulator-tar and physical-IPA rows for iOS;
  every row binds exact stored artifact, CycloneDX SBOM, DSSE provenance and
  signature-evidence bytes. The app verifies and enforces release policy, while
  the harness/OS performs installation. The manifest is not an app store,
  package transport or self-update mechanism.
  Every manifest head is exactly 24 hours valid. Authorized policy/content
  change publishes immediately; otherwise a chained unchanged-policy heartbeat
  publishes within 720 minutes and becomes current only with a new Rekor
  checkpoint binding and new 2-of-3 witness bindings. Old bytes are never
  extended after a missed heartbeat.
- Every SBOM is CycloneDX JSON 1.6 and validates only against the exact schema
  bytes pinned by immutable CycloneDX commit and SHA-256 in the machine
  profile; runtime schema resolution is prohibited. Its metadata component
  name is exact artifact ID and its sole SHA-256 component hash equals the row
  artifact digest. Provenance is exact DSSE PAE over an in-toto Statement v1 /
  SLSA Provenance v1 with one matching subject and exact source commit/locks.
- Signature evidence is scheme-specific, never a generic boolean. Android and
  Apple native rows carry exact RFC 8785 JCS evidence bound to artifact/run/
  scheme, verifier-tool ID/digest from the accepted BGOW-001.48/.49
  task-owned qualification lock, signer certificate DER/SPKI, required checks,
  verification time, exact final-C DSSE qualification-result digest and `PASS`;
  Android binds the current run signer version
  and `integration/mobile/android-qualification/locks/android-qualification-v1.lock.json`.
  G1 fixes the Apple qualification schema and rejection semantics only;
  Apple binds the real issued certificate/algorithm and exact
  certificate/profile/entitlement evidence resolved by BGOW-001.49 in
  `integration/mobile/ios-qualification/locks/apple-development-signing-v1.lock.json`.
  Both mobile owner locks are immutable stable pre-build/pre-sign inputs and
  never contain final APK/IPA/archive/signature/time/finding/test/provenance/
  source-commit/self digests. The iOS lock is bounded exact RFC 8785 JCS with fixed
  run/release-context/profile/owner/status, lowercase SHA-256 and UTC-second
  encodings, exact six Apple verifier-tool rows plus the byte-identical
  authoritative `.02` MobSF image/policy/config/command/rule/request-schema/
  result-schema row. It binds
  identical inner/outer DER AlgorithmIdentifier parameters, a retrievable
  official-source bundle containing exact Apple root DER bytes plus separate
  two-role DSSE review. Public DSSE approvals use fresh bundle-scoped random
  references plus a signed distinct-approver outcome; actual workforce
  issuer/subject mapping is protected for exactly 180 days and no stable
  workforce hash enters indefinite history. The lock also binds exact
  embedded/single-SignerInfo mobileprovision CMS
  contents, trusted post-provisioning `input_qualified_at`, and exactly one
  fully verified code-signing/CMS certificate path whose every certificate
  covers through context expiry. It also binds run-derived bundle/team/prefix,
  the one-to-one run-scoped hash projection of all signed
  `ProvisionedDevices` with the exercised device as member, separate profile
  entitlement object and complete xcarchive→IPA
  `{domain,relative_path,entitlements}` code-object projection. Runner-local
  roots, unknown values or any secret/profile/raw-device material reject.
  `.45` regenerates final-C APK/IPA bytes, creates one exact assessment request
  per artefact and separate DSSE results carrying trusted-time, native
  signature/code-object, redacted MobSF, install/test and cleanup evidence;
  Android first emits a separate raw apksigner report, so the
  request→result→qualification→native-evidence graph is acyclic. Exact request,
  time proof, result and redaction evidence remain replayable by digest. Native
  evidence binds those result digests. Because the physical IPA embeds raw
  signed device identifiers, its exact plaintext bytes are available only
  through the protected `/protected/objects/sha256/{digest}` runner/reviewer
  mTLS path with run/digest/purpose authorization, encrypted storage,
  `private,no-store`, no cache/temp/backup/export/hold, and bounded
  delete+crypto-erasure. The public object endpoint and indefinite history
  retain only digest/SBOM/provenance/redacted evidence and never the IPA bytes.
  Every Cosign row uses the exact same DSSE envelope as provenance and therefore
  equal evidence/provenance digests. Simulator evidence is absent and its row
  contains the literal `NONE`.
- BGOW-001.50 first reserves the fresh run ID/horizon, validates the
  caller-pinned three-row reviewer trust set and one exact challenge proof per
  scope, then bootstrap-signs and activates that same run and emits the accepted
  release-run-context owner lock; Android, iOS and Trivy must bind its exact
  run/bootstrap/context digest. Immutable context/key/transport primitives stay
  live through `.45` and `.46`; `.44` may deploy candidate workloads, but its
  teardown suite uses disposable clones. `.50` fixes automatic exact-horizon
  teardown and `.47` owns isolated post-teardown observation/final review with
  no runtime signing. For `SYNTHETIC_E2E_V1`, BGOW-001.44 then deterministically aggregates the
  immutable `baseline/versions.lock` digest and the exact union of seven fixed
  owner locks, their seven path-specific schemas, one common component-manifest
  schema, all exact 29-active/9-inactive `SYNTHETIC_E2E_V1` `COMPONENT.yaml` files and every
  recognized Git-tracked native lock into
  `infra/platform/release/synthetic-e2e-v1-lock-index.json`; the index excludes
  itself, has 53 fixed rows before native de-duplication. FULL uses the [component delta](../../baseline/test-profiles/synthetic-full-v1.yaml): 39 total / 35 active / 4 inactive and FULL profile/overlay manifests, with 54 fixed rows only when this inherited seven-owner index applies; it is no FULL UI/final prerequisite. Both use exactly five
  classification kinds and unique UTF-8 path ordering with exact
  `path`,`sha256`,`lock_kind` rows. The Trivy lock exact pending/accepted state
  machine preserves every
  non-status pending field, recomputes an exact acyclic preactivation projection
  and binds only the three official-source OSV/Trivy rows with authenticated
  fetch proofs; candidate cut plus manifest must remain inside each row's strict
  24-hour window. BGOW-001.45 publishes the index,
  baseline, schemas, every indexed lock and complete digest-referenced Trivy
  activation/image/feed/time-proof and complete MobSF manifest/config/layer
  input closure as
  content-addressed objects, binds the index digest in the signed release
  manifest, and requires two ordered exact `{uri,digest}` provenance
  descriptors: source commit, then the one matching complete index. Missing
  declaration/schema, unregistered recognized lock, path/symlink violation,
  unresolved/non-accepted/placeholder lock, stale index or post-index mutation
  rejects the candidate. Repository completeness is proven before publication;
  remote retrievers validate exact published schemas/bytes and do not pretend
  to rediscover an unavailable Git tree.
  Context/material loss or stale feed reopens all affected downstream tasks in
  reverse dependency order and requires a new run/locks/index/build/evidence.
- Retrieval is exact TLS 1.3 GET: manifest only at
  `/synthetic-e2e-v1/{run_id}/manifest.jws`, every content object only at
  `/objects/sha256/{lowercase_sha256}`. Authentication, cookies, business IDs,
  query, fragment and redirects are prohibited. Kind-specific byte limits are
  applied and path/expected digest is verified on exact response bytes before
  any JCS/JSON/archive/OCI parse, execution or install; partial/mismatched bytes
  are deleted.
- Unsigned/invalid/stale/chain-broken manifest, artifact-digest or signer
  mismatch, below-minimum/blocked version, unlisted rollback, platform-lane
  confusion or production channel identifier fails closed. No automatic
  fallback changes channel, signer or artifact.

## Onboarding

Active synthetic onboarding requires the canonical manager-owned DinD runtime,
qualified Android tooling and a qualified macOS/Xcode runner for iOS. It creates
only run-scoped test signing/provisioning material and records the exact device,
toolchain, artifact and manifest digests. Verified organisational store
accounts, store metadata/privacy declarations, staged rollout and account
compromise recovery are production-promotion inputs only.

## Trust

Synthetic devices trust platform code-signing validation plus the project's
signed `.test` release manifest, SBOM, provenance, minimum/blocked version and
schema compatibility. A successful `adb`/`simctl`/development-ad-hoc install is
engineering evidence only. Future store publication alone is not project
release approval.

Project manifest-ът е exact `bgow-project-wire-v1` RFC 8785 JCS payload в
compact JWS с current immutable `key_version_id` за logical
`release-manifest-signer` като `kid` и release `typ`. Освен
`source_commit`, `artifact_set_digest` и update-policy полетата manifest-ът
задължително bind-ва
lowercase SHA-256 на exact unsigned RFC 8785 local PID/RP profile manifest и
ASCII compact-JWS SHA-256 digests на one-use run trust bootstrap и initial
trust projection. Chain digest-ът е
lowercase-hex SHA-256 върху ASCII предходния compact manifest (64 нули за
genesis). Във всеки от exact 21 artifact-set rows artifact/SBOM са digest-нати
по exact stored bytes, provenance — по exact stored DSSE envelope bytes, а
signature evidence — по exact stored signature/attestation-evidence bytes
(`NONE` само за digest-bound simulator row). Native platform signature, DSSE и
transparency formats не се предефинират от manifest profile-а.

OCI row-ът bind-ва само top-level image-manifest descriptor: `schemaVersion=2`,
exact `application/vnd.oci.image.manifest.v1+json`, без `artifactType`, `subject`,
image index или nested manifest. OCI config document-ът има точно top-level
`architecture`, `os`, `config`, `rootfs`, `history`; `created`, `author`,
`os.version`, `os.features` и unknown fields липсват, top-level `history` е
empty array, а platform е `linux/amd64` без variant. Nested `config` има точно
`User`, `Env`, `Entrypoint`, `Cmd`, `WorkingDir`, `Labels`: user
`65532:65532`, empty `Env`/`Cmd`, entrypoint
`[/opt/bgow/bin/entrypoint]`, workdir `/opt/bgow`, no secret-like config и exact
four-label allowlist. `rootfs.type=layers`; ordered `diff_ids`
са 1:1 с manifest layers и match-ват SHA-256 на exact streamed uncompressed tar
bytes under per-layer/closure caps. Safe relative-path changesets and standard
in-root whiteouts се apply-ват in order; device/FIFO/socket/setuid/setgid/world-
writable entries reject. Entrypoint е root-owned regular `0555` non-symlink, а
`/opt/bgow/profile/active-local-profile-manifest.json` е root-owned regular
`0444` non-symlink и byte-identical to the unsigned JCS manifest bound by the
release digest. Verifier-ът приема само same-origin `sha256` config/layer
descriptors and complete closure; tag/name, foreign URL, mismatch or partial
blob се отхвърлят и изтриват.

Every manifest sequence has exact 24-hour validity and its own immutable
digest-addressed RFC 8785 JCS transparency bundle≤4 MiB. The bundle binds an
exact parsed Rekor v2 C2SP note/proof under a distinct current P-256 signed-note
type-`0x02` key and 2..3 ordered full UTF-8 timestamped C2SP witness lines under
three distinct-domain Ed25519/`CKM_EDDSA` type-`0x04` keys; external keys/private
objects are distinct from paired ES256 project JWS keys. Exact current key
version/name/C2SP ID at signed time, note origin/tree/root, witness key ID/
big-endian timestamp/signature and
`issued_at≤integrated_at≤witnessed_at≤expires_at` are mandatory; all times are
inside the key interval/run horizon and durable 2-of-3 is ready≤15 minutes.
The same sequence has one pre-manifest immutable content-addressed RFC8785 JCS
release-verification trust capsule≤1MiB. It contains only exact bootstrap
JWS/SPKI, exact initial projection, exact required-head sequence/digest/compact
JWS, `created_at=manifest.issued_at`, and nine exact release/log/paired-witness
project/external key IDs; both manifest and transparency bundle bind its digest.
Intervening projection compact JWS values are separate immutable
content-addressed objects≤262 144 bytes, fetched backward by `previous_digest`
and verified forward from sequence zero; they are never embedded in the
capsule. Byte-identical capsule and projection-object D0 history is indefinite,
but expired content is historical-only. Consumers supply the expected bootstrap
SPKI pin from an independent durable release record; capsule discovery/content
never self-authenticates. Missing objects/links reject and unanchored pin
substitution is `INDETERMINATE`.
Exact manifest and complete bundle are durable/fetchable before atomic current-
head CAS. Policy-only/artifact-changing tuple XOR and explicit `KILLED` apply.
Rollback resolves the earliest accepted genesis/artifact-changing tuple origin
and original bundle, never a later same-tuple heartbeat. The full transitive
artifact/SBOM/provenance/signature-evidence/OCI closure remains byte-identical
and retrievable until the later of teardown+31d and last referencing manifest
expiry and deletes only after no current head/rollback reference; manifest and
transparency D0 history is indefinite.

## Exchanged data

Active exchange is limited to signed/test application artefacts, public signing
certificates, manifest/provenance digests, tool/device identifiers and typed
install/update/rollback outcomes. Future production exchange may add store
metadata, screenshots, privacy declarations, rollout/crash aggregates and
review correspondence. Credential, PID, disclosure-authorization and
presentation payloads are prohibited in both profiles.

## Outage behavior

Missing Android/iOS runner, device, signing identity, `.test` endpoint or
manifest pauses the synthetic lane without weakening blocked/minimum-version
rules. A failed install or ambiguous device result is not success and is
reconciled before retry. Future store outage/review delay likewise pauses
production rollout; emergency containment never bypasses the signed policy.

## Evidence

The active evidence set is artifact and manifest digest/signature, exact
toolchain/device, Android signer continuity plus `adb` clean-install/upgrade/
allowed-rollback results, iOS `simctl` clean-install/replace results and the
qualified-runner development/ad-hoc physical result. It explicitly records
`NO_STORE_OR_PRODUCTION_DISTRIBUTION_CLAIM`. Store receipt, staged rollout and
store-account audit are production-promotion evidence only.

## Exit strategy

Synthetic signer loss invalidates the run: keys are not restored, and a fresh
run/application identity is created. Production exit requires an approved
alternate distribution where legally/platform permitted, signing-identity and
account recovery, user export/reissuance guidance and a sunset plan that does
not abandon revocation/support duties.

## Upstream references

- [Android reference application](../../upstream/eu-digital-identity-wallet/eudi-app-android-wallet-ui)
- [iOS reference application](../../upstream/eu-digital-identity-wallet/eudi-app-ios-wallet-ui)
