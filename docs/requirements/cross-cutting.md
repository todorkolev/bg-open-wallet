# Cross-cutting requirements

[← Services](services.md) · [Requirements index](README.md) · [Incidents →](incidents.md)

Това е единственият каноничен дом на governance, data, security, support и
operations requirements и техните source labels.

## Controlled definitions

| ID | Scope | Source labels | Requirement |
| --- | --- | --- | --- |
| <a id="gov-001"></a>GOV-001 | release/legal | `EU + PROJECT` | Application software в приложимия eIDAS scope има explicit open-source license и published source; всяко допустимо ограничено изключение е clause-mapped, review-нато и видимо в SBOM/license report. Няма „open source“ claim само защото source е достъпен. |
| <a id="gov-002"></a>GOV-002 | roles/admin | `EU + PROJECT` | Несъвместимите institutional/service roles, keys, deployment identities, approval groups и audit scopes са разделени; privileged промяна използва four-eyes и named decision owner. |
| <a id="gov-003"></a>GOV-003 | всеки component | `PROJECT` | Всеки component има versioned manifest с owner, upstream/license, interfaces, data classes/retention, keys/secrets, trust assumptions, dependencies/consumers, verification commands, threat model, deployment profile и deviations. |
| <a id="gov-004"></a>GOV-004 | interoperability/conformance | `PROJECT` | Всеки enabled protocol, format, cryptographic, cross-border или external-provider profile има exact-pinned portable project producer/consumer suite с positive, negative, downgrade, replay, version-skew и malformed-input fixtures; резултатът съдържа suite/version/profile, implementation digests, environment, immutable evidence URI и named review. За active remote/proximity lanes тази suite е mandatory `CAP-055` release capability и се приема само чрез `ACC-036`; тя не може да бъде conditional или заобиколена с generic unit/integration tests. Неизбран profile има executable disabled/gate test и не може да бъде обявен за interoperable. OpenID Foundation, independent ISO/IEC 18013-5, certification-authority или друга external suite се pin-ва и одобрява отделно само като promotion evidence; project-suite PASS не е external independence, interoperability, certification или legal-conformance claim. |
| <a id="dat-001"></a>DAT-001 | wallets/services/ops | `EU + PROJECT` | `DAT-001-C01`: Всеки enabled processing activity и data field има versioned inventory със source, classification, mandatory/optional status и забрана за централен usage graph, credential/presentation/disclosure-authorization payload telemetry, identity hashes в public logs и production-like personal fixtures. `DAT-001-C02`: За всеки processing activity са одобрени purpose, lawful basis и controller/joint-controller/processor roles. `DAT-001-C03`: Inventory-то описва recipients, transfers, data location и privileged/support access. `DAT-001-C04`: Всяка data class има retention trigger, duration, legal-hold rule и deletion method за active stores, projections, indexes, caches, queues, DLQs и backups. `DAT-001-C05`: Всяка applicable data-subject right има owner, accessible account-independent contact/intake route, controller-specific risk-proportionate identity-verification method, authoritative source и допустим резултат; допълнителна identity информация се иска само при обосновано съмнение. `DAT-001-C06`: Всеки processor/subprocessor има approved contract, purpose boundary, region, retention и exit/deletion evidence. `DAT-001-C07`: Real-data connector или production processing остава blocked без approved inventory, DPIA/applicability decision, explicit authority и всички предходни controls. `DAT-001-C08`: Public commitment не съдържа reusable artifact/identity handle, exact event correlation value или друго linkable поле без independently reviewed linkability proof и explicit approval. Request/trace identifiers се третират като potentially personal, докато approved assessment не докаже по-тясна класификация. |
| <a id="dat-002"></a>DAT-002 | wallets/verifiers/status/registry | `EU + PROJECT` | `DAT-002-C01`: Presentation path не извършва per-use call към Wallet Provider, PID/attestation issuer, RP Registry или status origin и използва само предварително валидирани signed/cacheable artefacts. `DAT-002-C02`: Wire-visible identifiers, keys, nonces и handles не дават stable cross-RP link извън умишлено disclosed claim value, неизбежния format-specific credential residual и изрично избран RP-specific pseudonym. `DAT-002-C03`: Pass criterion е use-case-specific: online identity lane умишлено разкрива избраните PID identity claims и документира residual linkability на disclosed values/credential material, но не добавя stable cross-RP handle; proof-of-age lane използва one-time predicate grant, 30 distinct single-use credentials/device keys/status indices и coarsened batch validity, така че извън disclosed boolean да остава само одобреният shared signer/cohort residual. Никоя lane не прави абсолютна unlinkability claim срещу values, които самата тя разкрива. `DAT-002-C04`: Trust/status/registry refresh е scheduled или batched и не носи RP, subject, transaction или use identifiers. `DAT-002-C05`: Остатъчната linkability за всеки format/channel е документирана, независимо тествана и изрично одобрена; непреминал profile остава disabled и не се описва като unlinkable. |
| <a id="dat-003"></a>DAT-003 | apps/services/ops | `EU + PROJECT` | `DAT-003-C01`: Operational, security, crash и support telemetry използва versioned field allowlist с data classification, purpose и owner; bodies, credential/presentation values и disclosure-authorization contents са deny-by-default. `DAT-003-C02`: Telemetry не съдържа stable install/device identifier, stable subject/RP pair или high-cardinality key, който позволява usage-graph reconstruction. `DAT-003-C03`: Request и trace identifiers са hop- или transaction-scoped, rotated и не преминават controller/processor boundaries като global correlation key. `DAT-003-C04`: Telemetry egress е endpoint-allowlisted, third-party analytics е disabled по подразбиране и всяко diagnostic submission е изрично и user-controlled, когато съдържа potentially personal metadata. `DAT-003-C05`: За всяко позволено telemetry поле са enforce-нати retention, access, rotation и deletion/hold rules. |
| <a id="sec-001"></a>SEC-001 | всички components | `EU + ARF/TS + PROJECT` | Всеки component има review-нат threat model и negative/security tests за applicable abuse cases. `SEC-001-C01`: Privacy threat model-ът обхваща colluding issuers/RPs, passive network/CDN observers, mobile OS/cloud surfaces, telemetry processors, support access, deletion/restore и public-commitment correlation. `SEC-001-C02`: Runtime security randomness използва само unseeded/unrecorded OS CSPRNG за keys, salts, nonces, challenges, identifiers, certificate serials, mdoc random и status indices. Fixed seeds са допустими само в non-deployable pure-oracle/non-security fixtures; runtime deterministic crypto provider и acceptance на такъв artefact са забранени. Release е blocked при unresolved Critical/High, private-key export, wallet-disclosure-authorization/RP/status bypass, unpinned dependency, PII leakage, invalid QES authorization, deterministic runtime security material или непроверен recovery/rollback. |
| <a id="sup-001"></a>SUP-001 | source/build/release | `EU + PROJECT` | Source/dependencies са exact-pinned; build генерира SBOM, provenance, hashes, licence report и independent verification. Signed manifest има exact ordered machine fields и един `artifact_set_digest`; active profile/overlay/lane и unsigned local-profile/bootstrap/initial-projection digests са exact. Artifact set-ът е unsigned RFC 8785 JCS с 21 ordered rows/20 families; всяка row bind-ва exact artifact, immutable-schema-validated CycloneDX 1.6 SBOM, DSSE/in-toto/SLSA provenance и exact native/Cosign/`NONE` evidence. Run-derived Android/iOS IDs use all 32 lowercase hex nybbles; version is canonical `x.y.z` components0..999, build1..2100000000. Simulator ustar has exact POSIX name≤100/prefix≤155/unique longest split/path≤256/component≤100, no PAX/GNU and exactly two zero blocks/no trailing bytes. OCI accepts only top-level image manifest schema2/exact media/no artifactType/subject/index/nested. Config document top-level is exactly architecture/os/config/rootfs/history; created/author/os.version/os.features/unknown absent and history empty. Nested config is exactly User/Env/Entrypoint/Cmd/WorkingDir/Labels with `65532:65532`, empty Env/Cmd, `/opt/bgow/bin/entrypoint`, `/opt/bgow`, four labels/no secrets. Rootfs diff IDs match ordered streamed uncompressed layers; safe paths/whiteouts only; root-owned regular non-symlink entrypoint `0555` and embedded local profile `0444`; complete same-origin digest-only closure is mandatory. Retrieval is bounded unauthenticated no-redirect digest-before-parse TLS GET except exact physical iOS IPA: embedded `ProvisionedDevices` requires a separate encrypted protected content-addressed path, exact runner/reviewer mTLS+run/digest/purpose, `private,no-store`, no public/cache/temp/backup/export/hold and bounded delete+crypto-erasure; only digest/SBOM/provenance/redacted evidence is public/indefinite. Public Apple source-review approval refs are fresh and unlinkable; actual workforce mapping is protected for 180 days. Every head is exact24h/current≤262144; policy-only tuple is byte-identical, artifact-changing changes digest and strictly raises version+build, partial change rejects. Policy acceptance is separate from artifact admission and a valid kill yields `KILLED`. Every sequence has an immutable digest-addressed JCS transparency bundle≤4MiB: distinct external P-256 C2SP note type0x02 and three Ed25519/`CKM_EDDSA` witness type0x04 keys are separate from paired ES256 project keys; exact key versions/names/IDs at signed times, parsed note origin/tree/root and full UTF-8 cosignature line/timestamp bind. Require `issued_at≤integrated_at≤witnessed_at≤expires_at`, in-interval/run signatures and durable 2-of-3≤15m. Exact manifest+bundle are durable/fetchable before atomic head CAS. Heartbeat≤720m needs a new bundle. Rollback uses the earliest genesis/artifact-changing tuple origin and original bundle, never later same-tuple heartbeat. Complete transitive closure remains byte-identical/retrievable until later of teardown+31d and last referencing expiry and deletes only without current head/rollback reference; manifest/transparency D0 history is indefinite. Missing/unsafe/mismatched/early-GC state fails closed before traffic. |
| <a id="ops-001"></a>OPS-001 | operations/resilience | `EU + PROJECT` | Има reviewed SLO/RTO/RPO, incident/support runbooks, encrypted backups само за допустими data, key-aware restore/rotation/revocation/rollback exercises и immutable security-audit continuity. `OPS-001-C01`: Approved deletion се propagate-ва към active stores, projections, indexes, caches, queues, DLQs, processors и bounded backup lifecycle, а restore test доказва, че deleted data не се връща в active processing. `OPS-001-C02`: Когато се използва crypto-erasure, key scope, destruction, replica coverage и restore behavior имат independently reviewable evidence. Wallet upgrade прилага versioned transactional local credential/history schema migration; downgrade към blocked/under-minimum version се отхвърля, а rollback е допустим само към approved non-blocked compatible artefact. Non-exportable wallet keys остават в secure hardware; при невъзможна migration credential се reissue-ва без key export. Wallet private keys не се backup-ват centrally. |

## Active-profile normative additions

### Implementation lock closure

`SUP-001` treats `baseline/versions.lock` as immutable canonical
product-family/source/protocol/profile input, not as a feature-task output.
Every executable slice resolves exact versions/digests in its owner-local/native
lock and binds the baseline digest. For `SYNTHETIC_E2E_V1`, BGOW-001.44 generates the exact RFC 8785 JCS
`infra/platform/release/synthetic-e2e-v1-lock-index.json` from that baseline
digest and the deterministic union of seven fixed owner locks, their seven
indexed path-specific schemas, one common no-remote-ref component-manifest
schema, all exact 29-active/9-inactive `SYNTHETIC_E2E_V1` `COMPONENT.yaml` files, and every
recognized Git-tracked native lock under
root-direct-only plus exact recursive machine-profile prefixes. Fixed owner
locks, owner schemas, component schema and registry manifest paths take
precedence in that order over native-name recognition; this is exactly 53 fixed
rows plus the de-duplicated native set. FULL follows its explicit [component delta](../../baseline/test-profiles/synthetic-full-v1.yaml): 39 total / 35 active / 4 inactive, exact FULL profile/overlay manifests; an applicable inherited seven-owner index has 54 fixed rows, without becoming a FULL UI/final prerequisite. BGOW-001.50 creates the
late accepted release-run-context owner lock; Android, iOS and final Trivy
inputs bind the same run/bootstrap/context digest or reject.
The accepted context primitives remain live through final RC and evidence-index
signing; `.44` teardown tests use disposable clones, `.50` fixes automatic
exact-horizon teardown and `.47` owns the post-teardown observation/final
review. Mobile locks are stable pre-build/pre-sign
inputs, copy the one authoritative `.02` MobSF row and never contain final-C
outputs. The MobSF request and result schemas are G1-owned under
`packages/contracts/generated/evidence`; `.02` pins both without producing a
second copy, while it solely produces the exact zero-allowlist policy,
platform/severity/config, no-shell offline command and reviewed rule inventory.
Each scan command receives exact request, artifact, accepted qualification/
toolchains locks and trusted-time proof. The complete MobSF manifest/config/
layer plus request/result/redaction/time-proof closure is retained. Final native
evidence instead binds separate exact-C DSSE qualification results; Android
uses an intermediate raw apksigner report so no result/evidence digest cycle
exists. The Trivy lock binds an exact self-reference-free preactivation
projection and immutable official-source OSV/Trivy feed bundle whose trusted
candidate-cut and manifest times are strictly inside every individual row's
24-hour fetch window.
Owner-lock producer/acceptance responsibility is fixed separately in the
profile; index rows contain only normalized repository-relative `path`,
lowercase SHA-256 and `lock_kind`, ordered uniquely by UTF-8 path, so shared
workspace locks have no ambiguous scalar owner. Missing component declaration,
unregistered recognized lock, symlink/path escape, unresolved or non-accepted
owner lock, duplicate/conflicting row, stale digest and post-index mutation all
reject. BGOW-001.45 publishes the exact index, baseline, every indexed schema
and lock, plus the complete digest-referenced Trivy
activation/image/feed/time-proof and MobSF manifest/config/layer/input closure
byte-for-byte through content-addressed retrieval, places
the index SHA-256 in
signed-manifest field `implementation_lock_index_digest`, and requires every
artifact SLSA provenance to contain exactly two ordered `{uri,digest}`
ResourceDescriptors: source commit and then one content-addressed descriptor for
that complete index. There is no implementation-defined “relevant row” subset.
Repository completeness is re-derived from the candidate Git index before
publication; remote retrieval validates indexed bytes/schemas without requiring
an unavailable checkout.

A policy-only release successor preserves the complete artifact identity tuple
`(version, build_id, source_commit, artifact_set_digest,
implementation_lock_index_digest, candidate_cut_record_digest)` byte-for-byte.
Changing source, lock-index or candidate-cut-record identity without a changed
artifact set and strict version/build increments rejects. Rollback origin,
original transparency bundle, retained closure and reverification are selected
by that same complete six-field tuple, including the exact cut record and proof,
index, baseline and indexed lock bytes.

### Synthetic run HTTPS transport

`SEC-001`, `OPS-001` and `SUP-001` require exact
`synthetic-run-transport-v1` for every active HTTPS authority under
`bg-open-wallet.test`. TLS is exactly 1.3 with only
`TLS_AES_128_GCM_SHA256`/`TLS_AES_256_GCM_SHA384`; ALPN is `h2,http/1.1`, PoA
cover traffic is `h2` only, 0-RTT and session resumption are disabled, and each
new connection performs a fresh server `CertificateVerify`.

The distinct `TRANSPORT_TLS` domain has one self-signed P-256/SHA-256 pathLen0
root and one direct serverAuth/digitalSignature edge leaf valid exact
run-start→teardown+31 days, maximum 61 days. `OPS-KEYS` issues the sole
machine-profile exact-SAN edge leaf before run start and then seals root
issuance. The manager distributes exact `transport-root.der` out of band with
the bootstrap JWS, never through network discovery. A client first verifies the
bootstrap against its independent bootstrap-signer SPKI pin and only then
accepts the sidecar after exact DER digest, parsed SPKI, validity, logical-key,
purpose and bootstrap trust-row matching. Trust is scoped to the exact run and
authority set; system/global trust-store mutation and user bypass are
prohibited.

CoreDNS 1.14.6, exact-digest locked by BGOW-001.05 in
`infra/platform/local/locks/synthetic-run-transport-v1.lock.json`, serves the
immutable private split zone
from the exact 24 lowercase machine-profile authorities to one run edge with
TTL 30. There is no wildcard, delegation, public fallback or in-run change;
unknown zone names are authoritative `NXDOMAIN`. Nginx/OpenSSL3 terminates on
TCP 443 with only an opaque non-exportable `transport-tls-edge-signer` key in
the isolated transport SoftHSM token, under a narrow read/sign-only PKCS#11
exception; exact SNI must equal HTTP/2 authority or HTTP/1.1 Host. Static routes
use SPIFFE mTLS upstream without forwarded identity trust. Missing/mismatched
root, SAN, SNI, hostname, provider, PIN, token, key, upstream identity or
bootstrap/release binding closes the connection before HTTP with no file-key or
plaintext fallback.

At exact teardown the edge atomically removes every dynamic route. Only
read-only GET/HEAD for exact final status, trust, time, certification, release
and content-addressed-history bytes remains; every other request returns fixed
`GONE`. DNS, TLS handshakes and edge-key custody continue only for this static
publication plane through teardown+31 days. At that exact horizon the listener
and resolver scope stop and edge private custody is destroyed. No new
connection, route or private operation is accepted afterwards.

`SUP-001` requires one immutable content-addressed RFC 8785 JCS
release-verification trust capsule≤1MiB for every manifest sequence, created
before that manifest is signed. It contains only the exact bootstrap JWS/SPKI
digest, initial projection, required-head sequence/digest/compact JWS,
`created_at=manifest.issued_at`, and nine exact release/log/witness
project/external key IDs. Both manifest and transparency bundle bind its digest.
Each intervening projection is a separate immutable content-addressed object
≤262 144 bytes, fetched backward by `previous_digest` and verified forward
from sequence zero through the required head; it is never embedded in the
capsule. Capsule and projection-object history are indefinite D0 and
byte-identical; expired content verifies historical signature/time intervals
only. The caller supplies an independently durable expected bootstrap-SPKI pin;
capsule content or discovery never self-authenticates, and a missing object/
link/key/time binding rejects.

`DAT-001`/`SEC-001` teardown is fail-closed without preserving identity state.
Status root/four type leaves and trust/time public key history cover run start
through planned teardown+31d (maximum61d). At exact teardown SVC-STATUS and
SVC-TRUST freeze allocation/issuance/reactivation; prepare and expose every
all-invalid final list with fixed decoys, one PID snapshot and one trusted-time
anchor; then sign one successor trust projection binding every digest. All
final times share exact teardown `iat`/`issued_at` and +31d `exp`/`expires_at`.
Only after all referenced bytes are durable/fetchable may one CAS advance the
trust head; consumers accept the complete projection-bound set atomically. No
later private operation, status mutation, successor, allocation, issuance,
reactivation or non-identical republication is allowed. Stored bytes replay
through expiry; custody remains policy-sealed then is destroyed. Identity
mappings delete within 24h. Early shutdown retains only the anonymous
preparation/signing/publication plane to the original horizon; partial/missed
exact-second commit never backdates.

### Post-run release-history delivery

`SUP-001` and `OPS-001` require exact
`synthetic-release-history-archive-v1` as a completion gate. Strictly before
planned teardown, `OPS-EVIDENCE` and the manager atomically publish outside the
run Compose project one immutable D0-only archive containing the complete
release-manifest, transparency and release-verification trust-history closure,
then perform a second full read. Its sole root file is RFC 8785 JCS
`release-history-index.jcs`≤16 MiB with exact
`profile_id,run_id,created_at,releases`; it has at most 10 000 uniquely
UTF-8-sorted release rows with exact
`release_id,signed_manifest_sha256,transparency_bundle_sha256,trust_capsule_sha256,object_digests`.
Each row has at most 1 000 000 sorted unique lowercase SHA-256 digests, and each
exact original object is a regular file only at
`sha256/{first_two_hex}/{remaining_62_hex}` under its existing byte cap.
Pre-allocation bounds, exact JCS/UTF-8, no duplicate member/release/digest and
no symlink, hardlink, device, alias, unreferenced file, reserialization or
recompression are mandatory.

Този public archive изрично изключва plaintext physical iOS IPA, embedded
mobileprovision/UDID bytes и protected workforce approval mapping. IPA digest,
SBOM, provenance и redacted signed qualification/native evidence остават в
public closure; exact IPA е само в bounded protected mTLS store до по-късния от
teardown+31 дни и last manifest expiry, след което ciphertext, metadata и DEK
се delete/crypto-erase-ват. Public Apple approval evidence използва fresh
review-scoped random refs, а exact identity mapping изтича на 180 дни.

The archive and its delivery transport are untrusted inventory. The caller
holds a separate durable record with exact
`profile_id,release_id,signed_manifest_sha256,bootstrap_signer_spki_sha256,trust_capsule_sha256`;
the bootstrap pin never comes from the archive/capsule. Admission verifies
those external anchors, every object digest/signature, witness quorum and the
complete trust-projection chain. Atomic export uses a new run-scoped staging
prefix, streamed bounded verification and publish-after-complete semantics;
byte-preserving offline/object-store/HTTP copy is allowed, but mutable
`LATEST`, overwrite and deletion are prohibited. Retention is indefinite.
A fresh isolated verifier without run private-key, dynamic DNS/TLS-route or
control-plane access must reverify a fresh copy from only the external record
and archive bytes; this gate does not wait for the separate 31-day
listener/key-destruction horizon. Any missing, rewritten, truncated, oversized,
wrong-path, unreferenced or partial closure marks release/run history incomplete
and blocks `COMPLETE`. The final 31-day status/trust/time static publication
plane is separate unless a release manifest explicitly references an object.

## SYNTHETIC_FULL_V1 — scoped project-policy applicability

[`DEC-030`](../governance/decisions/DEC-030.md) определя точната приложимост
на `SUP-001`, `GOV-004`, `SEC-001`, `DAT-001` и `OPS-001` в
[delta profile](../../baseline/test-profiles/synthetic-full-v1.yaml).
`SYNTHETIC_E2E_V1` release-tail текстът по-горе продължава да управлява
само parent overlay. FULL запазва hermetic sealed build, exact source и
dependency pins, SBOM/provenance, unit/integration/negative tests и web axe.
Всяка FULL задача има human demo AC и automated smoke drive.

За UI задачите FULL не изисква DSSE evidence chains, qualification locks,
MobSF gates или implementation evidence index; останалите domain/security
controls не се освобождават. Internal fresh native final review на exact
candidate носи `synthetic engineering only` и замества E2E external
institutional-keyholder ceremony като FULL completion gate. Съответно
E2E-specific RC/INDEX/FINAL artefact cardinalities, CURRENT institutional
signer preflight и physical-only qualification не са FULL UI/final
prerequisites. Това не променя подписване/проверка на operational trust,
status, registry или privileged-action records.

KVM emulator с exact SDK 37 x86_64 image е валиден Android qualification и
run-context input при `assurance_claim: NONE`. iOS е web rendering на
SwiftUI screens върху core и не дава native/platform claim.
`SYNTHETIC_ONLY`, `SYNTHETIC TEST / NOT CERTIFIED` и
`production_use: PROHIBITED`, no-real-data, no-runtime-fallback, purpose
separation и retention/deletion controls остават mandatory. Няма централен
data-subject dossier, superadmin, Trust Mark, manual AMBIGUOUS merge или
store console; реалните applicability/legal/actor gates не се затварят.
