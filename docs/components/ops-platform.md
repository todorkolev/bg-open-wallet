# OPS-PLATFORM — Runtime Platform

[← Component catalog](README.md) · [Operations](../delivery/operations.md) · [Distribution](../integrations/ext-distribution.md)

| Field | Value |
|---|---|
| Kind / ownership | platform / project-owned |
| Target path / work package | `infra/platform/` / `WP-10` |
| Specification status | `DRAFT` |
| Primary contracts | `CTR-021`, release commitment `CTR-013`, release verification `CTR-014`; supporting `CTR-035`–`CTR-038`, deletion lifecycle `CTR-042` |

Каноничният [implementation technology
baseline](../architecture/implementation-technology-stack.md) избира
runtime, gateway и data-plane product families за този component.
Този dossier остава `DRAFT`, докато applicable exact versions,
digests, licences, environment profile и acceptance evidence не са пиновани;
агентът следва каноничния baseline и не избира паралелна
technology или непинован artefact.

## Purpose and boundary

`OPS-PLATFORM` supplies compute, networking, ingress/egress, deployment and
runtime foundations and owns the project release controller. It assembles and
promotes an exact release candidate only from approved source/build inputs, but
does not own signing keys, transparency/witness assurance or evidence-review
verdicts. IAM, keys, observability and evidence remain separate controlled
components with explicit contracts.

The active `SYNTHETIC_E2E_V1` runtime is the manager-owned embedded Docker
Engine 29.6.2 DinD inside the canonical development container. Every component
owns a Dockerfile and a bounded Docker Compose profile; the manager/bootstrap
starts, stops and inspects those profiles, while workloads and candidate code
never receive the Docker socket. Rocky Linux 10, Podman 5.8, rendered
Quadlet/systemd and Ansible are a separate production/Q-25 admission target,
not a prerequisite or alternative runtime for the active synthetic campaign.

`OPS-PLATFORM` also owns exact `synthetic-run-transport-v1`. Manager-generated
CoreDNS 1.14.6 serves only the selected machine profile's exact
`bg-open-wallet.test` authority list to one run edge. `SYNTHETIC_E2E_V1` keeps
its immutable 24-name list; `SYNTHETIC_FULL_V1` uses the explicit inherited-plus-
FULL list in `baseline/test-profiles/synthetic-full-v1.yaml`. Both keep TTL30,
no wildcard/delegation/public fallback/activation-time change, and authoritative
`NXDOMAIN` for every unknown name. One pinned Nginx/OpenSSL3 TCP443 terminator presents the
single exact-SAN `TRANSPORT_TLS` P-256 edge certificate, requires exact
SNI=`:authority`/`Host`, and routes static authority/path mappings over SPIFFE
mTLS without forwarded identity trust. TLS is exactly 1.3 with only the two
machine AES-GCM suites, ALPN `h2,http/1.1`, PoA `h2`, no 0-RTT or resumption,
and therefore a fresh server `CertificateVerify` on every new connection.

The P-256 pathLen0 transport root and direct serverAuth leaf are valid exact
run-start→teardown+31d, maximum61d. `OPS-KEYS` signs the sole edge leaf pre-run
and then seals root issuance. Platform distributes exact `transport-root.der`
out of band beside the bootstrap JWS, never by network discovery. Clients first
verify bootstrap with an independent bootstrap-signer SPKI pin, then exact DER
digest/SPKI/validity/logical-key/purpose/trust-row before scoped install. Nginx
uses only opaque `transport-tls-edge-signer` from its isolated SoftHSM token
under the narrow read/sign-only PKCS#11 exception and `0600` tmpfs PIN; no
private PEM/JKS/PKCS12/env/image/volume/backup/evidence copy exists.

At exact teardown platform atomically removes every dynamic route and leaves
only GET/HEAD for exact final status/trust/time/certification/release and
content-addressed-history bytes; every other request is fixed `GONE`. CoreDNS,
listener and the TLS handshake key continue only for that static plane through
teardown+31d. At the final horizon resolver/listener/private operation stop and
edge custody is destroyed. Wrong/missing root, SAN, hostname, SNI, provider,
PIN, token, key, upstream identity or bootstrap/release binding fails before
HTTP without file/plaintext/user-bypass fallback.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-OPS-PLATFORM-001` | approved environment definition | isolated local, staging, pilot or production environment is reproducibly provisioned | `OPS-001`, `SRV-030` | `ACC-043`, `ACC-058` |
| `CAP-OPS-PLATFORM-002` | approved workload manifest | workload, service and network controls reach a declared healthy state | `OPS-001`, `SRV-030` | `ACC-043`, `ACC-058` |
| `CAP-OPS-PLATFORM-003` | approved exposure/egress/privacy policy | gateway, WAF, rate, DDoS/CDN and egress enforce positive route/field allowlists, hop-local identifiers and prohibited metadata joins | `OPS-001`, `SRV-030`, `DAT-001` | `ACC-013`, `ACC-042`, `ACC-043`, `ACC-058` |
| `CAP-OPS-PLATFORM-004` | component data-service declaration | relational, object or durable-job service is bound to classification, identifier namespace, retention, processor, backup and deletion-propagation profile | `OPS-001`, `SRV-030`, `SRV-033`, `DAT-001` | `ACC-015`, `ACC-042`, `ACC-043`, `ACC-058`, `ACC-068`, `ACC-069` |
| `CAP-OPS-PLATFORM-005` | approved source/build inputs, release request or continuity/deletion action | exact candidate and backup/restore outcome remain linked; restore reconciles deletion markers, revoked state and destroyed keys before traffic, and only binary release transparency is enabled | `GOV-001`, `OPS-001`, `SUP-001`, `SRV-030`, `SRV-033`, `DAT-001` | `ACC-014`, `ACC-015`, `ACC-026`, `ACC-042`, `ACC-043`, `ACC-058`, `ACC-068`, `ACC-069` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-OPS-PLATFORM-001` | Environment provisioner | creates isolated accounts/projects, regions and baseline policies | infrastructure-as-code state |
| `ELM-OPS-PLATFORM-002` | Runtime fabric | runs and supervises workloads and applies service/network controls | Active synthetic: embedded Docker Engine 29.6.2 DinD plus repository-owned component Docker Compose profiles, exclusively manager-controlled. Production/Q-25 only: Rocky Linux 10 minimal, SELinux enforcing, Podman 5.8, rendered Quadlet/systemd and Ansible; hosting remains open. |
| `ELM-OPS-PLATFORM-003` | Edge and egress controls | enforces ingress/WAF/rate/DDoS/CDN/egress plus IP/UA/TLS/path/query/time/size minimisation and hop-local ID policy | project gateway/network tier plus external volumetric-DDoS/scrubbing contract under Q-25 |
| `ELM-OPS-PLATFORM-004` | Managed data plane | provides separated classification/retention/backup/deletion-aware relational, object and durable-job profiles | isolated per-component services; no shared schema/search/data lake |
| `ELM-OPS-PLATFORM-005` | Build, release and continuity controller | orchestrates builds/releases and only release-manifest `CTR-013`; controls backup/recovery with deletion-marker/key reconciliation before serve | CI/release and isolated recovery control planes; no identity `CAP-050` producer path |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-021` | bidirectional | all deployed components | `001`–`005` | unhealthy, incompatible or policy-rejected workload does not become ready |
| `CTR-013` | publish/finalize | `SVC-TLOG` | `005` | release is not distributable when exact manifest-hash finalization, inclusion/checkpoint or required witness evidence is missing/conflicting |
| `CTR-014` | read/verify | `SVC-TLOG`, `SVC-WIT` | `005` | invalid, inconsistent, unavailable or untrusted proof/checkpoint/witness material blocks distribution and remains an explicit release outcome |
| `CTR-035` | read | `OPS-IAM` | `001`–`005` | missing or unauthorised workload/operator identity blocks the action |
| `CTR-036` | read | `OPS-KEYS` | `002`–`005` | unavailable/unapproved secret or key operation blocks the dependent action |
| `CTR-037` | publish | `OPS-OBS` | `001`–`005` | telemetry loss is visible and follows bounded buffering/safe-degradation policy |
| `CTR-038` | publish | `OPS-EVIDENCE` | `001`, `003`, `005` | rejected provenance/integrity leaves the action without accepted evidence |
| `CTR-042` | enforce/reconcile | accountable component stores/processors and recovery workflow | `004`, `005` | incomplete active-store/processor/backup disposition stays pending/partial; restore remains isolated until deletion markers and crypto-erasure state are applied |
| `EXT-DISTRIBUTION` | publish/test-install or future promote | mobile test harnesses or production channel | `005` | active synthetic accepts only the manifest-bound APK/`adb`, exact deterministic simulator `.app.tar` safely verified/extracted before `simctl`, and exact development/ad-hoc `.ipa` bytes on the qualified physical-device runner; channel/artifact-template mismatch fails closed. Store/TestFlight publication is production-promotion-only and has no direct CI bypass. |

Platform APIs never expose application payloads to unrelated workloads or
infrastructure administrators by default.
Public edge/CDN/WAF logs use positive field allowlists. Caller IDs are replaced
per hop; raw source IP, UA, TLS fingerprint, path/query, referrer, exact time and
size are not forwarded to services or observability except an explicitly
approved short-lived isolated security form. There is no global trace key.

## State, data and trust

Stores only data declared by each component inventory. Environment, workload
identity, process/host and network policy are hard isolation boundaries. Platform
administrators are not automatically business-data or key custodians. Release
source/digests, dependency lock, SBOM/licence inventory, provenance, approval,
manifest and distribution outcome are D0–D2 supply-chain records; private
signing keys remain D4 inside `OPS-KEYS` and never enter CI or release storage.

## Security, privacy and failure handling

`synthetic-release-manifest-v1` е exact `bgow-project-wire-v1` JCS payload в
compact JWS с current immutable `key_version_id` за logical
`release-manifest-signer` като `kid` и release-manifest `typ`.
`previous_digest` е lowercase-hex SHA-256 върху ASCII предходния compact JWS
(64 нули за genesis); `artifact_set_digest` е SHA-256 върху exact unsigned RFC
8785 JCS artifact-set file bytes, а `implementation_lock_index_digest` е
SHA-256 върху exact stored RFC 8785 JCS pre-RC implementation-lock-index bytes.
В първата pre-activation фаза на BGOW-001.50 manager-ът резервира fresh
`run_id` и immutable horizon, материализира caller-pinned three-row external
reviewer trust set и проверява по един exact five-minute one-use Ed25519
challenge proof за всеки scope. Projection-ът подписва exact
`reserved_run_start`/`reserved_expires_at`, отделно от five-minute proof
`expires_at`. След три `PASS` същият `run_id` се bootstrap-sign-ва; handoff
readiness, immutable controller-trigger installation, nonce consumption,
activation и lock write завършват преди всички proofs да изтекат. Accepted
release-run-context lock-ът bind-ва trust-set/readiness/controller/installation
digest-ите; Android, iOS и Trivy bind-ват същите run/bootstrap/context bytes.
Context/key/transport/reviewer-trust/controller primitives и
accepted locks са immutable и остават live през `.45`; `.44` може да
deploy/restart-ва exact
candidate workloads, а teardown tests работят само в disposable clones.
За `SYNTHETIC_E2E_V1` BGOW-001.44 генерира index-а без
source-commit/self reference от immutable `baseline/versions.lock` digest и
exact union-а на седемте profile-fixed owner locks, техните седем indexed
schemas, common component schema, всичките exact 29-active/9-inactive `SYNTHETIC_E2E_V1`
`COMPONENT.yaml` files и всички recognized Git-tracked native locks: 53 fixed
rows плюс native set. FULL има 39 total / 35 active / 4 inactive с exact profile/overlay manifests по [delta profile](../../baseline/test-profiles/synthetic-full-v1.yaml); seven-owner index, когато е приложим, има 54 fixed rows, без да става UI/final prerequisite. Петте exact kinds са `OWNER_IMPLEMENTATION_LOCK`,
`OWNER_LOCK_SCHEMA`, `COMPONENT_MANIFEST_SCHEMA`, `COMPONENT_MANIFEST` и
`NATIVE_LOCK`, с precedence в този ред. Fixed owner locks са registry-only, не
component native-lock rows. Index row-ът съдържа само normalized
`path`, exact file SHA-256 и `lock_kind`, защото fixed owner mapping-ът е
отделен и shared workspace lock няма един task owner. BGOW-001.45 публикува
index-а, baseline-а, every indexed schema/lock и complete digest-referenced
Trivy activation/image/feed plus MobSF input closure като content-addressed
objects и проверява exact
ordered provenance descriptors: source commit, после един URI/digest за целия
index; “relevant rows” subset няма.
Missing declaration, unregistered recognized lock, path/symlink violation,
placeholder, stale или post-index-mutated lock reject-ва.
Trivy schema-ът допуска само exact pending и accepted variants; final pending
`status` се променя, но всички останали pending field values и
digest-addressed exact preactivation projection bytes остават непроменени при
activation. Indexed offline bundle приема само official OSV
`storage.googleapis.com/osv-vulnerabilities/all.zip` и exact GHCR
`aquasecurity/trivy-db:2`/`trivy-java-db:1` OCI contracts, с trusted fetch
proof за всеки ред, общ acquisition window≤15m и full manifest/config/layer
closure. OSV ZIP се stream-ва с hard caps compressed≤4 GiB,
entries≤2 000 000, entry≤64 MiB и total uncompressed≤16 GiB плюс strict
path/type/duplicate/UTF-8/schema rejects. Trusted candidate cut и manifest
issuance трябва поотделно да са в
`[fetched_at,fetched_at+24h)` за всеки от трите реда; newest aggregate
timestamp не може да прикрие стар feed. Context/material loss, untrusted source
или stale feed reopen-ва downstream stages и не оставя stale `Done`.
Всеки от exact 21
ordered rows за 20 families
bind-ва artifact и SBOM digest върху exact stored bytes, provenance digest върху
exact stored DSSE envelope bytes и signature-evidence digest върху exact stored
signature/attestation bytes (`NONE` само за simulator row). DSSE,
transparency leaf/checkpoint/proofs и native APK/iOS signatures запазват
собствените си пиннати wire formats.

Immutable run horizon идва само от verified bootstrap: exact
`generated_at < run_start < expires_at`, preparation gap≤15m и duration strictly
>24h/≤30d от run start. Никой component не го derive-ва/extend-ва;
missed pre-run deadline създава new run/triple without backdating, а early
shutdown спира issuance веднага, без да пренаписва signed
crypto/status/retention horizons.

Преди client build platform-ът генерира само initial `CURRENT` run
keys/certificates и zero `NEXT`, както и immutable sequence-zero RP-registry,
PID-status и trusted-time bytes с effective `issued_at=run_start`; тези bytes не
са public/приемливи преди start. После platform-ът използва
`synthetic-run-bootstrap-signer` точно веднъж за exact nine-root/key-history
bootstrap в exact `generated_at`, който bind-ва genesis digests и explicit
future `run_start`/`expires_at`. След durable JWS write и strictly before run start
private key се унищожава и history row atomic
става `RETIRED_VALIDATION_ONLY` с zero `CURRENT`/`NEXT`. Едва тогава се генерира
trust-projection successor, stage-ва се като sole `NEXT` и initial projection
sequence zero се подписва и издава exact at run start с `CURRENT+NEXT` rows, включително
terminal bootstrap row-а. Replacement/private bootstrap use in-run е
prohibited; missing deadline rejects и recreates the run without backdating. Точният release payload съдържа
`schema_version`, `profile_id`, `run_id`, `release_profile_id`, `execution_overlay`,
`active_local_profile_manifest_digest`, `trust_bootstrap_digest`,
`initial_trust_projection_digest`, `release_verification_trust_capsule_digest`,
`implementation_lock_index_digest`, `candidate_cut_record_digest`,
`device_signing_lane`, `build_id`, `version`, `sequence`, `issued_at`,
`expires_at`, `previous_digest`, `source_commit`, `artifact_set_digest`,
`minimum_supported_version`,
`blocked_versions` и `compatible_rollback_versions`. Local-profile digest-ът е
lowercase SHA-256 върху exact RFC 8785 JCS bytes на unsigned embedded manifest;
двата trust digests са lowercase SHA-256 върху ASCII exact compact JWS. Липсващ
или несъвпадащ local/bootstrap/initial-projection/index/candidate-cut/
artifact-set binding блокира build/install преди runtime traffic. OCI row
допуска само проверен top-level
image manifest (`schemaVersion=2`, exact OCI manifest media type, no
`artifactType`/`subject`, index/nested manifest prohibited) и complete
same-origin digest-only config/layer closure. OCI config document-ът има точно
top-level `architecture`, `os`, `config`, `rootfs`, `history`; `created`,
`author`, `os.version`, `os.features` и unknown top-level members липсват, а
top-level `history` е empty array. Platform е `linux/amd64`/no variant. Nested
`config` има точно `User`, `Env`, `Entrypoint`, `Cmd`, `WorkingDir`, `Labels`:
user `65532:65532`, empty `Env`/`Cmd`, entrypoint
`[/opt/bgow/bin/entrypoint]`, workdir `/opt/bgow`, exact four labels и no
secret-like configuration.
`rootfs.type=layers`; ordered `diff_ids` са 1:1 с manifest layers и match-ват
streamed uncompressed tar hashes under caps. Changesets use safe relative paths,
standard in-root whiteouts and reject devices/FIFO/socket/setuid/setgid/world-
writable entries. Entrypoint е root-owned regular `0555` non-symlink;
`/opt/bgow/profile/active-local-profile-manifest.json` е root-owned regular
`0444` non-symlink и byte-identical to unsigned JCS local manifest whose digest
release-ът binds. Tag/foreign URL/missing/extra/mismatch/partial closure reject.

Decoded 16-octet run ID supplies all 32 lowercase hex nybbles after literal
`r`: Android application IDs are `bg.openwallet.synthetic.r<suffix>.wallet`
and `.verifier`; iOS bundle ID is `bg.openwallet.synthetic.r<suffix>.wallet`.
Version grammar is canonical `x.y.z` with each component `0..999`; build ID is
canonical decimal `1..2100000000`. Simulator ustar uses UTF-8 name≤100,
prefix≤155, unique longest slash split, path≤256/component≤100, no PAX/GNU,
and exactly two final 512-byte zero blocks/no trailing bytes.

Every release head has exact 24-hour validity and current response≤262 144
bytes. Authorized content change publishes immediately; unchanged policy gets
a chained successor≤720m that becomes current only after new Rekor checkpoint
and new 2-of-3 witness bindings. Missed heartbeat never extends old bytes;
consumers fail closed at signed expiry.

Every sequence, including genesis and unchanged heartbeat, is first stored as
an immutable compact manifest together with its digest-addressed immutable JCS
transparency bundle≤4 MiB. Both must be fetchable and byte-verifiable before one
atomic single-writer CAS on run/prior-sequence/prior-digest exposes the new
current head. The bundle binds a distinct external C2SP signed-note P-256/type
`0x02` checkpoint key and three distinct-domain external C2SP timestamped
Ed25519/type `0x04` witness keys to separate ES256 project JWS keys; no key or
private-object reuse is allowed. The exact note origin/tree-size/root and the
full UTF-8 witness signature line are parsed and bound, including its key ID,
big-endian timestamp and signature. Time order is
`manifest.issued_at≤integrated_at≤each counted witnessed_at≤manifest.expires_at`;
every time is inside the exact current key interval and run horizon, and durable
2-of-3 quorum is ready≤15 minutes after `issued_at` and before expiry. Crash
before CAS leaves only unreferenced prepared objects; crash after CAS is safe.

Before each manifest signature platform creates one immutable content-addressed
RFC8785 JCS release-verification trust capsule≤1MiB. It contains only exact
bootstrap compact JWS, bootstrap-signer SPKI digest, exact initial projection,
exact required-head sequence/digest/compact JWS,
`created_at=manifest.issued_at`, and exactly
`release-manifest-signer`, `transparency-log-c2sp-note-signer`,
`transparency-log-signer`, `witness-audit`, `witness-audit-c2sp`,
`witness-independent-review`, `witness-independent-review-c2sp`,
`witness-release-operator`, `witness-release-operator-c2sp` in UTF-8 lexical
order. Every intervening projection is stored as a separate immutable
content-addressed compact-JWS object≤262 144 bytes; a verifier fetches backward
by `previous_digest` and verifies forward from sequence zero through the
required head, and those objects are never embedded in the capsule. Exact
manifest and transparency bundle bind the capsule digest. The byte-identical
capsule and projection-object history are indefinite D0; expired content proves
historical signatures only. A
verifier must supply the expected bootstrap SPKI pin from an independent durable
release record; capsule bytes/discovery never self-anchor, missing objects/links reject
and an unanchored pin yields `INDETERMINATE`.

Successor tuple rules are exclusive: policy-only keeps
version/build/source-commit/artifact-set/implementation-lock-index/
candidate-cut-record identity
byte-identical; artifact-changing changes the artifact digest, binds exact
source/index/cut record and strictly raises both version and build. Source-only,
lock-only, cut-record-only or any other partial change rejects. A valid
policy-only emergency head may place clients in
`KILLED`, but cannot become a new artifact origin. Rollback resolves the exact
tuple to its earliest accepted origin—sequence zero or its artifact-changing
successor—and uses that origin sequence's original verified bundle, never a
later same-tuple heartbeat. The complete content-addressed transitive closure
(candidate-cut record and proof, implementation-lock index, baseline and every
indexed lock input, artifact
set, artefacts, SBOM, provenance, signature evidence, OCI config and layers)
remains retrievable byte-identically until the later of planned
teardown+31d and the last referencing accepted manifest expiry, and only while
no current head/rollback policy references it may it be deleted. Manifest,
checkpoint, proof and cosignature D0 history is retained indefinitely.
Единственото physical-byte изключение е development/ad-hoc iOS IPA, чийто
embedded profile съдържа `ProvisionedDevices`: exact bytes се retrieve-ват
само от protected `OPS-EVIDENCE` mTLS namespace за exact runner/reviewer и
matching run/digest/purpose, encrypted per object, `private,no-store`, без
public path/cache/temp/backup/export/hold. След същия minimum boundary те се
delete/crypto-erase-ват; public/indefinite closure пази само digest, SBOM,
provenance и redacted signed results. Public Apple trust-review DSSE също
използва fresh unlinkable approval refs; actual workforce mapping е protected
security-audit data за 180 дни, не D0 history.

At exact planned teardown platform coordinates the one final SVC-STATUS/
SVC-TRUST publication set. Status root/four leaves and trust/time public-key
history are valid through teardown+31d (maximum61d). Allocation/issuance/
reactivation freezes first. All-invalid final lists preserve decoys; one PID
snapshot and one trusted-time anchor are persisted/fetchable; then one trust
projection successor binds every digest. All final `iat`/`issued_at` equal the
same teardown second and all `exp`/`expires_at` equal +31d. Platform permits one
trust-head CAS from the exact predecessor only after every object is durable;
that CAS atomically publishes all-or-none to consumers. Afterwards stored bytes
replay without signing; no successor/status mutation/allocation/issuance/
reactivation/non-identical publication is possible; custody is sealed and
destroyed at expiry. Identity mappings still delete within 24h. Early shutdown
deletes identity/application state but keeps only the anonymous preparation/
signing/publication plane to the original horizon. Partial or missed exact-
second set fails closed without backdating.

Release-candidate commit C съществува преди source-bound release outputs.
Fresh trusted-time proof и candidate-cut record се създават след C и bind-ват
exact run/context/index/feed/C без self-reference. Record/proof,
distributables, SBOM, provenance и manifest с `source_commit=C` са external,
content-addressed artefacts и не се записват в tree C. След exact manifest
transparency/witness execution, fresh RC review и Done checkpoint, canonical
unsigned completion-evidence index и неговата отделна evidence DSSE signature
platform-ът създава
`implementation-evidence-release-binding.dsse.json`. Payload-ът му съдържа
само exact source/profile, release-manifest digest, index-file digest,
index-DSSE digest и binding time/domain и се подписва с
`release-provenance-signer`. Existing release manifest вече съдържа exact
pre-RC `implementation_lock_index_digest`, но остава независим от този по-късен
completion-evidence index и не получава неговия или release-binding digest;
binding-ът не влиза в собствения си input.
Manifest `source_commit` е exact strict ancestor на index-generating candidate
и съвпада с `release_candidate_commit` в index-а; индексът никога не се опитва
да запише собственото си бъдещо commit SHA. Binding `source_commit` съвпада
едновременно с manifest `source_commit` и index `release_candidate_commit`.

INDEX candidate-ът променя точно index JSON, detached index DSSE и release
binding DSSE преди immutable horizon-а. След fresh review и INDEX Done
автоматичният exact-`expires_at` cutover публикува final status/trust/time и
премахва dynamic routes без extension. Fresh isolated verifier използва само
frozen public DNS/TLS static edge-а без run private key, workload mTLS, dynamic
upstream или control-plane access за static/GONE probes. Precommitted automatic
teardown controller-ът използва one-shot inventory-bounded internal adapters,
изнася complete purge/non-resurrection receipts към отделен caller-controlled
external handoff store и унищожава internal access-а си; `.47` проверява
embedded receipt bytes offline. `.50` е инсталирал empty one-way inventory
slot и exact-project fail-safe primitive, а `.44` е CAS-seal-нал exact
inventory/controller digest преди freeze; unsealed run пак се teardown-ва, но
е неприемлив. `.47` качва само static/GONE/archive roots чрез отделна
create-if-absent capability и я унищожава след verified read-back. Друг fully
offline lane reverify-ва archive-а само от
caller anchor и archive bytes. Така се създава canonical
`real-teardown-observation.json`.
FINAL candidate-ът променя точно observation-а и
`final-review-request.json`: RFC 8785 JCS с domain
`BGOW_FINAL_REVIEW_REQUEST_V1`, exact profile/overlay/run/source,
manifest/index/index-DSSE/binding/observation/trust-set digests и ordered
scopes `PRIVACY`, `SECURITY`, `TECHNICAL`. Request-ът не съдържа собственото
си future commit SHA или verdict, а post-teardown runtime signing/time refresh
е забранено. След candidate commit се изисква точно един current external
`FINAL_REVIEW_VERDICT_DSSE_V1` с една Ed25519 signature от matching caller-
pinned institutional scope-role key за всеки scope, bound към exact request-
file SHA-256 и exact FINAL candidate commit. Runtime/run/`OPS-KEYS`/
`evidence-dsse-signer`, shared или cross-scope key reject-ва. Само три `PASS`
разрешават FINAL Done; missing/extra/duplicate/stale/wrong-candidate verdict
reject-ва, а `FAIL` връща Rework. Final Summary записва immutable evidence URI
и stored DSSE-envelope digest за трите verdict-а.

Misconfiguration, capacity exhaustion, dependency outage, failed deployment,
regional loss and backup/restore failure have explicit degraded/fail-closed
behaviour. A rollback is allowed only to an approved compatible non-blocked
release.
Backups are data-class/key scoped and never become an undeclared archive.
Deletion markers, processor receipts, tombstones and destroyed-key versions are
outside ordinary application rollback; clean-room restore replays/reconciles
them before endpoints become ready. A restored row without current retention
authority is quarantined, not served.

Mobile/verifier network design is supported with signed cacheable/bulk
registry/trust/status distribution and default-deny egress. Platform routing
does not require a presentation-triggered status/control-plane call and must not
create one for monitoring, rate limiting or cache fill.

## Deployment and operations

Infrastructure is code-reviewed, digest-pinned, policy-checked and reproducible.
The active manager creates one isolated Compose project/network and named-volume
set per candidate, consumes exact image digests, exports evidence and tears the
project down. Application-domain synthetic volumes and SoftHSM token volumes
are excluded from backup; recovery is clean rebuild/reseed/reissue, never
restoration of a test key or synthetic payload. Multi-zone/region topology,
SLO/RTO/RPO, patching, backup/restore and Rocky/Podman/Quadlet/Ansible exercises
are production/Q-25 controls and remain component/data-class specific rather
than blanket claims.

## Verification and traceability

Active evidence includes clean DinD bootstrap, exact Docker Engine version,
Compose schema/config rendering, isolated project/network/volume ownership,
health/restart/failure behavior, absence of a workload Docker socket, exact OCI
digest use and teardown/non-restoration. Reproducible-build comparison,
dependency/SBOM/licence and provenance verification, manifest-signing
authorization, exact-hash transparency finalization, synthetic distribution
gate, policy-as-code, network isolation, incompatible rollback and secret
scanning also produce evidence. Production admission separately adds
Rocky/Podman/Quadlet/Ansible parity, load/soak, chaos/failover, backup/restore and
regional recovery. Active privacy evidence adds edge/service metadata allowlist
inspection, cross-layer graph-reconstruction and no-phone-home packet capture.
Production/Q-25 privacy evidence additionally includes
restore-from-pre-deletion-backup drills proving no record is readable before
deletion/key reconciliation.

Primary coverage: `GOV-001`, `OPS-001`, `SUP-001`, `SRV-030`, `SRV-033`,
`ACC-014`, `ACC-015`, `ACC-026`, `ACC-042`, `ACC-043`, `ACC-058`,
`ACC-068`, `ACC-069`, `J-22`, `J-27`,
`CTR-013`, `CTR-014`, `CTR-021`, `CTR-035`–`CTR-038` and `CTR-042`.

## Decisions, risks and deviations

- `DECIDED` for active engineering: Docker Engine 29.6.2 DinD and component
  Docker Compose are the only `SYNTHETIC_E2E_V1` runtime; the manager is the only
  daemon owner.
- `OPEN` only for production/Q-25: provider, regional topology, component
  SLO/RTO/RPO values, exact managed-versus-self-hosted PostgreSQL/Ceph profiles,
  external volumetric-DDoS/scrubbing, production distribution and break-glass
  continuity require approval. Rocky/Podman/Quadlet/Ansible remains the selected
  promotion target but is not active synthetic runtime evidence.
- Risk: shared control-plane failure or privilege can cross component boundaries;
  isolation, recovery and administrative separation require independent evidence.

## Upstream references

- [EUDI CI workflows](../../upstream/eu-digital-identity-wallet/eudi-infra-ci)
- upstream component Docker/Compose examples inform component packaging but do
  not replace the repository-owned active Compose profiles; no complete EUDI
  production runtime platform is provided upstream.
