# OPS-EVIDENCE — Assurance Evidence Repository

[← Component catalog](README.md) · [Evidence model](../evidence/README.md)

| Field | Value |
|---|---|
| Kind / ownership | platform / project-owned |
| Target path / work package | `infra/evidence/` / `WP-90` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-038`; preservation evidence boundary `CTR-041`; deletion disposition `CTR-042` |

## Purpose and boundary

`OPS-EVIDENCE` stores immutable or versioned assurance artefacts and their
metadata. It does not decide compliance, replace specialist/final review or
permit application components to dump arbitrary runtime/business data.
It is not a subject dossier, rights-request router or identity-search service;
immutability applies only inside the approved purpose and retention window.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-OPS-EVIDENCE-001` | authorised evidence or conformance-result submission | privacy-classified content-addressed artefact, enabled/disabled profile verdict and integrity result are recorded; synthetic/minimised output is required by default | `GOV-003`, `GOV-004`, `SUP-001`, `SRV-030`, `DAT-001`, `DAT-002` | `ACC-002`, `ACC-013`, `ACC-017`, `ACC-032`, `ACC-036`, `ACC-039`, `ACC-041`, `ACC-042`, `ACC-050`, `ACC-058`, `ACC-062`, `ACC-063`, `ACC-064` |
| `CAP-OPS-EVIDENCE-002` | source/licence disposition, provenance, SBOM, test, review, approval or qualified-preservation proof metadata | versioned metadata and retention state are linked to the artefact without turning this repository into the qualified service | `GOV-001`, `GOV-003`, `SUP-001`, `SRV-030`, `SRV-032` | `ACC-026`, `ACC-041`, `ACC-042`, `ACC-058`, `ACC-061` |
| `CAP-OPS-EVIDENCE-003` | authorised reviewer access | isolated legal, technical, security or CAB workspace view is produced | `GOV-003`, `SRV-030` | `ACC-041`, `ACC-042`, `ACC-058` |
| `CAP-OPS-EVIDENCE-004` | hold, supersession, privacy deletion/crypto-erasure or export action | audited lifecycle state or independently verifiable assurance/preservation pack is produced without returning unrelated personal evidence | `GOV-003`, `SUP-001`, `SRV-030`, `SRV-032`, `SRV-033`, `DAT-001` | `ACC-041`, `ACC-042`, `ACC-058`, `ACC-061`, `ACC-068`, `ACC-069` |
| `CAP-OPS-EVIDENCE-005` | traceability reference resolution or disabled-profile gate | safe immutable URI resolves to pinned object/version and access outcome; disabled `CAP-050` identity type resolves only to gate evidence, never an identity event/membership query | `GOV-003`, `SUP-001`, `SRV-030`, `DAT-001` | `ACC-011`, `ACC-012`, `ACC-041`, `ACC-042`, `ACC-058`, `ACC-070` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-OPS-EVIDENCE-001` | Ingestion and integrity gateway | authorises producer, validates metadata and verifies content digest | protected ingestion service |
| `ELM-OPS-EVIDENCE-002` | Evidence object store | preserves encrypted, replicated, write-protected artefact bytes | content-addressed immutable/versioned storage |
| `ELM-OPS-EVIDENCE-003` | Metadata and access service | owns provenance, privacy classification, purpose/retention, review workspace and access history | versioned metadata/access store without identity/presentation search index |
| `ELM-OPS-EVIDENCE-004` | Lifecycle and export service | enforces hold/supersession/deletion/crypto-erasure and builds selected-scope verifiable packs | protected workflow/export workers; no plaintext temp or general subject export |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-038` | ingest/read | CI, components and review processes | `001`–`005` | unknown producer, digest mismatch, unsafe URI or retention conflict rejects the action or records visible pending state |
| `CTR-041` | future/disabled; no active evidence transaction state | future `ADP-QTSP`, `SVC-VAL` | `002`, `004`, `005` | active invocation rejects before adapter call/state; after promotion missing qualification, validation or export proof remains explicit and cannot become a qualified-preservation claim, and this repository never calls the external qualified service directly |
| `CTR-042` | bounded deletion/retention receipt | accountable controllers and recovery workflow | `002`–`005` | stores only minimised proof/reference when required; it never receives the returned rights payload or acts as central coordinator, and pending/partial/retained/backup-erasure states remain explicit |

`PKG-TESTKIT` and release pipelines produce signed result manifests. The
derived implementation evidence index joins their immutable URIs/typed outcomes
to the exact G1 control-plan digest, while this component owns artefact bytes,
integrity and access history. Canonical `docs/evidence/traceability.csv` remains
an immutable source/applicability registry during the campaign and its status is
not rewritten by ingestion.

## State, data and trust

Evidence is classified before ingestion. Personal/business payloads are rejected
unless an explicit evidence requirement, authority and protected retention exist.
Every object carries digest, producer identity, timestamp, source/version,
classification, owner and supersession state.
Personal-data exceptions additionally carry controller, exact purpose/basis,
data-subject/observer risk, allowed reviewers/exports, field/object retention,
legal hold, deletion/crypto-erasure and backup behavior. Object/reference IDs
are evidence-scoped random values and cannot be queried by wallet, credential,
RP, notification destination or support-case identifier.

For `SYNTHETIC_E2E_V1` the only application-run evidence admitted is a bounded,
minimised artefact with run-scoped opaque references, retained for the
180-day test-evidence window and never beyond it. Raw verifier/validation reports are not
stored: only a digest and typed outcome may enter that artefact. Allowlisted
public non-identity release manifests/proofs may be retained indefinitely in
their separate release namespace. Account/unit, PID/projection, notification
payload/destination and mobile diagnostic state are rejected rather than copied
here to evade their 30-day teardown, 24-hour purge or no-backup rules.

## Security, privacy and failure handling

Evidence result и operational-audit batch запазват standard DSSE v1 envelope
и PAE. Подписваният DSSE payload обаче е exact RFC 8785 JCS UTF-8 от
`bgow-project-wire-v1`, с отделни payload types и съответно
`evidence-dsse-signer`/`audit-dsse-signer`. Content address е 64-char
lowercase-hex SHA-256 на canonical payload bytes, не на пренареден DSSE JSON;
`subject_digest_input` е винаги `EXACT_RAW_SUBJECT_OCTETS`, а subject digest е
върху тези exact bytes. Exact metadata
fields, 64-zero no-supersession sentinel и no-extra-member rule премахват
producer-specific serialization choices.

Completion index-ът е трифазен и acyclic: unsigned canonical
`implementation-evidence-index.json`; DSSE signature върху exact file bytes в
`implementation-evidence-index.dsse.json`; и отделен
`implementation-evidence-release-binding.dsse.json`, който с
`release-provenance-signer` bind-ва release-manifest, index-payload и index-DSSE
digest-ите. Index result set не съдържа собствената signature или release
binding. Release manifest не съдържа index/binding digest и provenance digest-ът
му не сочи binding-а; така никой artefact не зависи пряко или косвено от
собствения си signature/digest.

Преди index generation вече съществуват exact release-candidate commit C,
external content-addressed distributables/SBOM/provenance/manifest с
`source_commit=C`, post-manifest transparency/witness result evidence и fresh
RC review/Done checkpoint, които bind-ват C към exact digest-ите. Source-bound
release bytes не са в tree C и не създават Git self-reference.
`implementation_base_commit` е campaign-start commit преди първия
implementation candidate; `implementation_candidate_commit` е последният
accepted implementation-task ancestor; `release_candidate_commit` е strict
prior ancestor на index candidate-а и е точно `source_commit` на manifest-а.
Същата стойност е `source_commit` и на release binding-а. Никое поле не
съдържа SHA на WP-90/index candidate-а. Result rows покриват само
по-рано accepted task controls; index-task review, final review и двата
signature/binding файла са external Backlog/campaign evidence, не result rows.

Digest mismatch, unknown producer, unsafe URI, missing metadata, retention
conflict or storage outage rejects ingestion or leaves a visible pending state.
An uploaded artefact is never automatically treated as reviewed or compliant.
Raw presentation transcripts, production packet captures, mobile backups,
exports, notification destinations and support payloads are rejected. Privacy
test evidence contains synthetic fixtures and aggregate/digest-bound results;
reviewer access does not justify copying the underlying personal data.

`CAP-050` identity-adjacent types are executable-disabled. The repository may
retain the signed disabled-gate result but neither accepts an identity event nor
offers membership/search/proof resolution for one. Release-manifest evidence
under `CAP-052` remains a separate non-identity namespace.

## Deployment and operations

Uses encrypted, replicated, write-protected storage with separate administration,
auditor access and tested restore. The active lifecycle controller expires
bounded synthetic test evidence at 180 days and permits indefinite retention
only in the separate allowlisted non-identity release namespace.
Deletion/hold actions require policy and audit; immutable does not mean
unlimited retention, and a hold cannot turn synthetic application records into
evidence or bypass their no-backup rule.
Per-object encryption enables crypto-erasure where physical immutable-media
expiry is delayed. Restore reconciles deletion/expired-key state before index or
review access; deleted metadata cannot be rebuilt into an identity index.

## Verification and traceability

Tests cover tampering, producer spoofing, access isolation, privacy-canary
rejection, prohibited identity search, supersession, selected-scope encrypted
export, legal hold/deletion/crypto-erasure, pre-deletion-backup restore,
`CAP-050` disabled membership probes and traceability-link integrity.

Primary coverage: `GOV-001`, `GOV-003`, `GOV-004`, `SUP-001`, `SRV-030`,
`SRV-032`, `SRV-033`, `DAT-002`, `ACC-002`, `ACC-017`, `ACC-026`,
`ACC-032`, `ACC-036`, `ACC-039`, `ACC-041`, `ACC-042`, `ACC-050`,
`ACC-058`, `ACC-061`–`ACC-064`, `ACC-068`–`ACC-070`, `J-22`,
`J-26`, `J-27`, `CTR-038`, `CTR-041` and `CTR-042`.

## Decisions, risks and deviations

- `DECIDED` for `SYNTHETIC_E2E_V1`: bounded minimised test evidence is retained
  180 days; raw validation reports are not stored; allowlisted public
  non-identity release evidence alone may be indefinite; application-domain
  records cannot be reclassified as evidence to escape teardown/no-backup.
- `OPEN` only for promotion: production evidence classes, producer/reviewer
  authorities, lawful retention/hold and independent export-verification
  profiles.
- Risk: immutable storage can conflict with minimisation/deletion obligations;
  classification and lawful retention are mandatory before ingestion.
- This repository stores bounded assurance artefacts only; qualified
  preservation remains an external qualified-service responsibility.

## Upstream references

- [Functional conformance assessment](../../upstream/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment)
- [E2E testing application](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application)

No full production assurance-evidence repository is provided upstream.
