# Data ownership and event architecture

[← Архитектура](README.md) · [Capabilities](capabilities.md) ·
[Deployment](deployment.md) · [Interfaces and contracts](interfaces.md) ·
[Journeys](journeys.md) · [Components](../components/README.md) ·
[Security and privacy](security-and-privacy.md) ·
[Requirements](../requirements/README.md) ·
[Decision register](../governance/decision-register.md) ·
[Operations](../delivery/operations.md) · [Evidence](../evidence/README.md) ·
[Controlled baseline](../../baseline/README.md)

Тази страница определя кой component притежава authoritative state, как се
изграждат projections и как cross-component workflow-ите остават recoverable.
Тя не определя wire field names или дублира `CTR-*` semantics. Exact API/event
schemas, error codes, versions и protocol profiles живеят само в
[interfaces and contracts](interfaces.md) и controlled baseline.

## Ownership principles

1. Всеки aggregate има точно един logical write owner.
2. Друг component получава state само чрез reviewed API/event contract; няма
   shared database, cross-service foreign key или direct table read.
3. Projection/cache не става втори source of truth. Тя пази source version,
   freshness и deterministic rebuild path.
4. Wallet credential, disclosure-authorization и transaction history payload остават на
   устройството; backend correlation не е допустим substitute.
5. Business outcome, transport attempt, audit record, evidence artefact и
   public transparency proof са различни records с различни owners.
6. Identifier е local to aggregate/service, освен ако controlled contract не
   докаже необходимост и privacy properties на по-широк scope.
7. Network observation е част от data model-а: endpoint, path/query, IP,
   user-agent, TLS fingerprint, exact time, size и request/trace identifiers имат
   owner, purpose, retention и join constraints, а не се приемат за безвреден
   transport exhaust.
8. Account/recovery, Wallet Unit, credential/status, RP/presentation,
   notification/support и evidence domains използват отделни identifier
   namespaces, stores, keys и access roles; user action не разрешава cross-domain
   join.
9. Privacy-critical read data се разпространява като signed/cacheable artefact
   извън user transaction. Presentation, disclosure authorization, local-history view/export и
   offline verification не създават status/trust/registry/telemetry usage event.

## Aggregate ownership

| Aggregate / record family | Authoritative owner | Permitted projections/consumers | Boundary and invariant |
|---|---|---|---|
| Wallet credential/document set | `APP-AND` or `APP-IOS` on the active device | Device-local UI, presentation, migration and validation modules | Full credential copy не се съхранява centrally след issuance; private key остава в WSCD/secure hardware. |
| Local transaction history, pseudonyms, disclosure authorizations and user preferences | `APP-AND` or `APP-IOS` | User-controlled authenticated-encrypted export/migration only | Няма default central/cloud/device-transfer sync, plaintext export temp, central disclosure-authorization graph или cross-RP pseudonym index. Local deletion обхваща database auxiliary files, caches и expired encrypted exports. |
| Wallet Provider user account, alias, recovery methods and account-to-unit relation | `SVC-WP` | `APP-SELFCARE` and optional `SVC-WUS` through bounded contracts | Wallet-user authentication е независимо от Wallet Unit/device and from `OPS-IAM` workforce identity. Account, unit и entitlement aggregates имат отделни opaque handles; няма credential, RP или presentation history и reusable cross-service natural-person key. |
| Wallet Unit lifecycle, WIA/KA association, project hold and replacement relation | `SVC-WP` | Optional technical transaction/projection in `SVC-WUS`; `SVC-STATUS`, `ADP-NOTIF`, `SVC-INCIDENT` | `SVC-WP` is the single semantic/write owner. Enabled `SVC-WUS` executes idempotent delegated work and returns results but cannot advance or redefine authoritative lifecycle state independently. |
| PID proofing/initial-or-ordinary-reissuance transaction, canonical mapping and issuer lifecycle | `SVC-PID` | `ADP-IDPROOF`, `ADP-MATCH`, `ADP-REG`, `SVC-STATUS`, wallet client | Source and predecessor provenance plus issuance state are retained only as required; no presentation history or reusable central subject graph. |
| Generic attestation issuance transaction and issuer lifecycle | `SVC-ATTEST` | `ADP-REG`, `SVC-CATALOG`, `SVC-STATUS`, wallet client | Each rulebook/profile is versioned; PID and non-PID issuer states are not merged. |
| External EAA/PuB-EAA/QEAA issuance and lifecycle | Respective `EXT-ATTEST-ISSUER`; wallet owns only its local credential/use state | Wallet client; approved `SVC-CATALOG`/`SVC-TRUST` projections used to validate schema, rulebook and authority | `CTR-039` is direct to the wallet. External issuer status is consumed under its pinned profile and is not mirrored into project `SVC-STATUS` without a separately approved producer contract. |
| Verifier/presentation session | `SVC-VERIFIER` for online server session; `APP-VERIFIER` for device-local proximity session | `PKG-RP-SDK`, wallet client, RP application | Raw response is encrypted, one-time and transient; final result is minimised and RP/tenant scoped, with no stable field across RP/session boundaries. An intermediary keeps no presentation/response/result after forwarding or terminal failure; offline verification creates no mandatory central telemetry. |
| RP registration and intended-use record | `SVC-RPREG` | `SVC-VERIFIER`, wallet clients, `ADP-RP-ACCESS-CA`, `ADP-RP-REGCERT-CA` | Registry lifecycle and certificate-provider state remain distinct; registration owner does not custody CA signing keys. `SVC-PREG` is a separate provider-registry authority and is not an implicit consumer. |
| Provider registration/notification record | `SVC-PREG` | authorised providers/admins/consumers through `CTR-040`; `ADP-PROVIDER-NOTIF`, `SVC-TRUST`, `SVC-CATALOG` | National actor record, signed discovery projection, TS2-eligible projection and Commission publication keep source/provenance/version boundaries; registry status is not qualification. |
| Attribute and attestation-rulebook catalogue projection | `SVC-CATALOG` for the project/national cache; external authority remains source owner | `APP-AND`, `APP-IOS`, `SVC-PID`, `SVC-ATTEST`, `SVC-VERIFIER`, `SVC-RPREG`, `SVC-PREG`, `SVC-TRUST`, `SVC-VAL` | Cache cannot invent or silently amend Commission/authoritative catalogue content; stale/unknown state is visible. |
| Trust artefact and trust-history projection | `SVC-TRUST` for actor-scoped project/national publication | Wallet/verifier clients, `SVC-VAL`, `SVC-STATUS` | Commission/external trust artefact ownership is not reassigned to the project mirror. |
| Credential, Wallet Unit and provider status projection | `SVC-STATUS` | Wallet/verifier/issuer/validation consumers | Status representation exposes no stable subject/credential lookup, activity or enumeration oracle. Consumers use signed cacheable/bulk artefacts refreshed independently of use; issuer remains owner of the underlying lifecycle decision. |
| Validation transaction/report | `SVC-VAL` | Requesting wallet, verifier or QTSP adapter; evidence reference when approved | Report is policy/version bound and is not retained by default without an approved retention purpose. |
| QES provider transaction and external evidence reference | `ADP-QTSP` for project adapter state; external QTSP owns its service record | Wallet client, `SVC-VAL`, conditional `SVC-TLOG` only for an enabled `CAP-050` QES type, optional `ADP-NOTIF` | Adapter stores minimum references/evidence hashes, never a default document archive or private signing key; disabled QES transparency causes no log call/wait. |
| Qualified seal/preservation transaction and proof | `ADP-QTSP` for project adapter state; external QTSP owns qualified service state | Wallet client, `SVC-VAL`, bounded proof references in `OPS-EVIDENCE` | Seal keeps entity/capacity/mandate and typed credential distinct from holder QES; preservation package/proof/renewal/export follows `CTR-041`, while project stores never self-assert qualified status. |
| Payment-SCA attestation/presentation transaction | Wallet owns its local SCA Attestation and user-authorization state; `SVC-VERIFIER` owns the RP presentation session; `ADP-SCA` owns only provider-connector state; external ASPSP/PSP actors own attestation issuance and account/payment state | `PKG-RP-SDK`, authorised payment RP and bounded external connector | External ASPSP/PSP issuance follows `CTR-039`; TS12 category/type metadata, transaction schema, OID4VP request and KB-JWT response follow `CTR-033`. Neither `SVC-ATTEST` nor the adapter becomes the SCA Attestation issuer or account ledger. |
| Notification transport attempt | Corresponding `ADP-NOTIF`, `ADP-INCIDENT-NOTIF` or `ADP-PROVIDER-NOTIF` | Originating business aggregate and `OPS-EVIDENCE` | Adapter owns dispatch/retry state only; it does not decide revocation, suspension, publication or incident outcome. |
| Support/vulnerability case hand-off | `ADP-SUPPORT` for bounded integration state; external case system owns the case | `APP-SELFCARE`, wallet client, `SVC-INCIDENT` where classified | Credential/disclosure payload is excluded by default; DPA report remains a separate external route. |
| Security incident, assessment, containment decision and notification plan | `SVC-INCIDENT` | `ADP-INCIDENT-NOTIF`, `SVC-WP`, `OPS-OBS`, `OPS-EVIDENCE` | Internal severity, legal assessment, competent-authority decision and transport status are separate fields/stages. Unit action goes to semantic owner `SVC-WP`, which may delegate technical work and separately publishes authoritative `CTR-010` status. |
| Public commitment and checkpoint | `SVC-TLOG` | `SVC-WIT`, public verifier, `OPS-EVIDENCE` | Published commitment/checkpoint/proof is D0 only after integrity/privacy review; protected producer and witness journals remain D1–D3. No raw identity, credential or low-entropy identity derivative. |
| Witness checkpoint/archive and split-view finding | `SVC-WIT` | Auditors, `OPS-EVIDENCE`, incident orchestration | Witness does not modify source log; incompatible views produce separate verifiable finding. |
| Workforce/workload identity, role and privileged session | `OPS-IAM` | All runtime/control-plane components | Identity domain is separate from wallet-user identity; least privilege, short lifetime and four-eyes where required. |
| Key/secret metadata, custody policy and ceremony record | `OPS-KEYS` | Named component identity and `OPS-EVIDENCE` | Key material follows its HSM/WSCD boundary; metadata/evidence does not enable plaintext export. |
| Operational telemetry and protected security audit | `OPS-OBS` | Operators/SOC; immutable evidence reference under policy | Operational log, trace and security audit are separate; no body sampling or user usage graph. |
| Immutable test, release, review, recovery and compliance evidence | `OPS-EVIDENCE` | `PKG-TESTKIT` as synthetic producer plus verification/legal/security/CAB roles through controlled access | Digest-addressed artefact with provenance; evidence registry/status remains in `docs/evidence`, not in runtime store. |

Onboarding correlation does not merge the `SVC-WP` account/unit aggregate with
the `SVC-PID` proofing/canonical-subject aggregate. `CTR-003` and, whenever the
selected issuance profile requires proofing, `CTR-004` bind their source and
proofing results to the issuer transaction and target wallet key by opaque,
purpose-bound references. A Q-06/Q-29-approved activation confirmation
to `SVC-WP`, if selected, is a one-time bounded result under an explicit
contract; it contains no PID attributes, raw proofing artefacts, authentic-source
identifier or reusable cross-service person key. Retry/reconciliation uses the
transaction/idempotency reference and does not create a durable subject graph.

## Store and projection model

```mermaid
flowchart LR
    Owner["Authoritative aggregate store"] -->|"committed state + outbox"| Bus["Durable event transport"]
    Bus --> Inbox["Consumer inbox / deduplication"]
    Inbox --> Projection["Versioned projection or cache"]
    Projection --> Consumer["Consumer API / policy decision"]
    Owner --> Audit["Protected security audit"]
    Owner --> Evidence["Digest-bound evidence when required"]
```

Logical store classes are:

- encrypted device-local wallet store;
- private per-component transactional database/schema;
- durable queue with transactional outbox/inbox;
- bounded, rebuildable cache/projection with source version and freshness;
- append-only protected security audit;
- append-only transparency/witness stores;
- immutable digest-addressed evidence/object store;
- isolated encrypted backup vault.

Database, queue and storage product families are selected in the
[implementation technology baseline](implementation-technology-stack.md).
Exact provider/SKU, physical topology, capacity, patch/digest locks and
deployment profile remain controlled deployment decisions. A managed product
does not change aggregate ownership or create permission for provider access
to wallet content.

## Event topology

The table names logical **event families**, not final schema names. A family may
be implemented as synchronous API plus durable internal transition when that is
safer. Exact event names, fields and delivery contracts must be created/reviewed
under `PKG-CONTRACTS` and registered in [interfaces](interfaces.md).

| Domain transition | Producer | Consumers/projections | Existing contract home / gap |
|---|---|---|---|
| Wallet Unit activated, held, revoked or replaced | `SVC-WP` | Optional executor `SVC-WUS`; `SVC-STATUS`, `ADP-NOTIF`, `SVC-INCIDENT`, `APP-SELFCARE` | `CTR-001`, `CTR-010`, `CTR-015`, `CTR-022`, `CTR-024`, `CTR-025`; WUS result and authoritative WP lifecycle event are distinct; canonical event schema remains OPEN. |
| PID initial issuance, ordinary reissuance/finalization or issuer lifecycle change | `SVC-PID` | Wallet client, `SVC-STATUS`; conditional `SVC-TLOG`/`OPS-EVIDENCE` only when the PID event type is enabled by `CAP-050` | `CTR-002`, `CTR-010`, conditional `CTR-013`; reissuance preserves predecessor/provenance linkage, and without the approved identity-transparency profile the issuer neither calls nor waits for the log. |
| Attestation issuance/reissuance/revocation change | `SVC-ATTEST` | Wallet client, `SVC-STATUS`, `SVC-CATALOG` | `CTR-026`; OPEN: generic lifecycle/status event schema; no implicit transparency event type. |
| Identity-proofing or matching result/remediation referral | `ADP-IDPROOF` or `ADP-MATCH` for its own transaction | `SVC-PID`, `SVC-ATTEST`, authorised remediation flow | Issuer-normalized proof result `CTR-004`, external provider ceremony `CTR-029`, matching `CTR-032`; provenance does not create a reusable RP-visible matching identifier. |
| RP registration/intended-use lifecycle change | `SVC-RPREG` | `SVC-VERIFIER`, wallet clients and both RP-CA adapters | `CTR-005`–`CTR-007`; OPEN: signed projection/update event. No feed to `SVC-PREG` exists without a separately justified least-data contract. |
| Provider registration/discovery or notification/publication lifecycle change | `SVC-PREG` | authorised consumers, `ADP-PROVIDER-NOTIF`, `SVC-TRUST`, `SVC-CATALOG` | `CTR-040` owns registry/admin/discovery state; `CTR-030` owns TS2 package/receipt state. Neither creates qualification/certification. |
| Catalogue source version or rulebook status change | `SVC-CATALOG` | `APP-AND`, `APP-IOS`, `SVC-PID`, `SVC-ATTEST`, `SVC-VERIFIER`, `SVC-RPREG`, `SVC-PREG`, `SVC-TRUST`, `SVC-VAL` | `CTR-031`; OPEN: refresh/invalidation event schema and stale-cache projection tests. |
| Trust/status source version change | `SVC-TRUST` or `SVC-STATUS` for its own aggregate | Wallet/verifier/issuer/validator projections | `CTR-009`, `CTR-010`; consumers retain source version/freshness, not subject activity. |
| Presentation/verifier session created, validated, partially completed or failed | `SVC-VERIFIER` or device-local `APP-VERIFIER` for its own session | RP through `PKG-RP-SDK`, wallet local history | `CTR-008`, `CTR-027`, `CTR-028`; no default central payload retention or offline interaction event. |
| Validation completed/failed | `SVC-VAL` | Calling wallet/verifier/QTSP flow and evidence sink when required | `CTR-011`; async publication is optional and must not leak the validation payload. |
| Qualified signature/seal transaction prepared, authorized, created, validated or failed | `ADP-QTSP` with wallet/validator-owned stages | `SVC-VAL`, optional `SVC-TLOG` only under `CAP-050`, optional `ADP-NOTIF`, `OPS-EVIDENCE` | `CTR-012`, conditional `CTR-013`, `CTR-015`; natural-person `qes_event_commit` and legal-entity `qseal_event_commit` are distinct, and typed credential/role plus exact owner/state come from the contract, not a generic bus status. |
| Qualified-preservation package submitted, renewed, validated, exported or failed | `ADP-QTSP` for integration state; external qualified service owns preservation truth | `SVC-VAL`, bounded `OPS-EVIDENCE` references | `CTR-041`; validation/evidence-store state cannot be promoted to qualified-preservation success. |
| SCA Attestation issued, presentation requested, authorized, verified or rejected | External ASPSP/PSP Attestation Provider for issuance; Wallet for local authorization; `SVC-VERIFIER` for the RP session; `ADP-SCA` for connector state only | Wallet, `PKG-RP-SDK`, external authorised payment RP/PSP | External issuance `CTR-039`; presentation `CTR-033`. OID4VP result is the SCA authentication result; any later payment-network/PSP acceptance is a separate external event and project state never becomes an account/payment ledger. |
| Incident assessed, containment requested, authority decision recorded or notice due | `SVC-INCIDENT` | `SVC-WP`, `ADP-INCIDENT-NOTIF`, `OPS-OBS`, `OPS-EVIDENCE`; authoritative unit status is then published by `SVC-WP` to `SVC-STATUS` | `CTR-022`, `CTR-034`, followed by owner-controlled `CTR-010`; competent actor decision remains distinct from project containment and no direct incident-to-status mutation exists. |
| Notification accepted, delivered, failed or expired | The selected notification adapter | Originating aggregate and `OPS-EVIDENCE`; `SVC-WP`/wallet lifecycle and optional QES notices use `CTR-015`, `SVC-INCIDENT` originates regulated packages only through `CTR-022`, and `SVC-PREG` owns TS2 state under `CTR-030` | Business/authority state remains owned by the origin; generic, incident and TS2 transport classes cannot substitute for one another. |
| Commitment/checkpoint/finding created | `SVC-TLOG` or `SVC-WIT` for its own record | `SVC-WIT`, public verifier, `OPS-EVIDENCE`, incident orchestration on finding | `CTR-013`, `CTR-014`. |
| Release/build/profile promoted, blocked or rolled back | `OPS-PLATFORM` | Wallet/release policy, `SVC-TLOG`, `OPS-OBS`, `OPS-EVIDENCE` | `CTR-013`, `CTR-021`; exact release manifest remains the supply-chain contract. |
| Privileged operation/security finding | Every affected component | `OPS-IAM`, `OPS-OBS`, `OPS-EVIDENCE`, `SVC-INCIDENT` when triage threshold is met | `CTR-021`, `CTR-035`–`CTR-038`; per-component audit allowlist and severity mapping are required. |
| Controller-scoped data-right request, disposition and deletion propagation | Each accountable controller for its own aggregate; `PKG-POLICY` owns only the shared vocabulary | Wallet/self-care user, authorised stores/processors and bounded `OPS-EVIDENCE` reference | `CTR-042`; there is no central rights/data aggregator. `ACCEPTED`, external hand-off, active-store deletion, processor receipt and backup/crypto-erasure completion are distinct states, with explicit retained-field reason/expiry. |

## Consistency and transaction rules

### Local commit and outbox

A component commits aggregate state, aggregate version and outbox record in one
local transaction. Publishing to transport is retryable. A state change without
its required outbox/audit record is a failed transaction, not a successful but
unobservable outcome.

### Delivery and idempotency

- The architecture does not claim network-level exactly-once delivery.
- Producers provide stable event/transaction IDs and aggregate version.
- Consumers persist inbox/deduplication state and make side effects idempotent.
- Ordering is guaranteed only inside the explicitly selected aggregate/key
  scope; global user/identity ordering is neither required nor permitted by
  default.
- Idempotency/replay windows cover the maximum retry, outage and reconciliation
  horizon of the contract.
- Duplicate notification, issuance, signing or revocation commands cannot
  create a second business outcome.

### Cross-component workflows

Long workflows use an explicit saga/process manager owned by the business
aggregate (`SVC-WP`, `SVC-PID`, `SVC-ATTEST`, `ADP-QTSP` or `SVC-INCIDENT`), not
by the queue. Every step defines timeout, retry, compensation or terminal manual
review. There is no distributed database transaction across components.

External delivery does not support rollback of an already valid legal/security
event. Compensation is a new, audited domain action such as revoke, supersede,
re-notify or open a finding. External browser/e-mail/phone hand-off never proves
recipient delivery/action; exact TS7/TS8 semantics remain in
[security/privacy](security-and-privacy.md#local-history-и-gdpr-действия).

### Projections and reconciliation

Projection records carry `source_component`, source record/version, schema and
policy version, `observed_at`, validity/freshness and rebuild cursor. Consumers
fail closed or risk-gate according to the canonical capability/contract when a
projection is missing, stale or unverifiable. Reconciliation compares source
versions and creates a finding; it does not overwrite authoritative state from a
projection.

Transparency log finalization has its own stronger state machine in
[Transparency](transparency.md). Generic outbox success must not be substituted
for `LOG_FINALIZED` or exact-artifact hash binding.

## Retention and deletion references

No new retention duration is established here. The approved schedule is owned
by Q-14/`DEC-014`, [operations](../delivery/operations.md#retention-profile),
legal source mapping and component data inventory.

| Record family | Retention authority / constraint |
|---|---|
| Device credentials and local history | User control plus pinned credential/TS10/legal profile; no default central sync. User deletion and issuer revocation remain different actions. |
| RP registration/certificate-change records | Applicable RP regulation and canonical operations exception; current controlled documentation records the ten-year duty. |
| Provider/PID/attestation issuance metadata | Issuer legal/operational purpose, minimisation and reviewed lifecycle policy; never presentation history. |
| Trust/status/catalogue projection | Source validity/history, offline/freshness and rollback evidence needs; stale data is marked rather than silently current. |
| Validation report | No retention by default until Q-14/profile establishes purpose; immutable test evidence is a separate bounded artefact. |
| Notification/support/incident record | Applicable delivery, security, regulatory deadline and evidence purpose, with protected content and role-based access. |
| Operational telemetry/security audit | Separate Q-14 classes and access paths; audit duration does not justify payload logging. |
| Transparency/witness record | Q-08/Q-14/DPIA and approved event profile; public retention never permits identity-derived content. |
| Evidence artefact | Evidence/certification purpose, digest/provenance and approved access/retention schedule. |
| Backup | Never outlives the authoritative record without an approved archival basis; deletion and crypto-erasure propagate through a documented backup lifecycle. |

Deletion is event/evidence aware: active records, projections, search indexes,
caches, queues/dead letters, backups and external processors are covered by the
component inventory. Append-only audit/evidence records use minimised content
and a separately approved legal/assurance basis; „append-only“ is not a blanket
exception from data-protection review.

Deletion completion uses a per-controller state machine, not a global user row:

```text
INTAKE_ACCEPTED → VERIFICATION_REQUIRED? → VERIFIED_FOR_ACTION → SCOPED
                → ACTIVE_STORES_APPLIED → PROCESSORS_PENDING
                → BACKUP_ERASURE_PENDING → COMPLETED
                ↘ VERIFICATION_FAILED / REJECTED / PARTIAL
                  / RETAINED_WITH_BASIS_AND_EXPIRY
```

Intake не зависи от wallet/account. `VERIFICATION_REQUIRED` е
controller-specific, risk-proportionate gate само преди disclosure/mutation;
additional identity data се иска само при записано reasonable doubt.
`COMPLETED` requires bound receipts for every applicable active store,
projection/index/cache, durable queue/dead letter and processor plus either
expiry/overwrite evidence or crypto-erasure for affected backups. An old backup
may be restored only into an isolated reconciliation phase; deletion markers,
revocation and key-destruction state are applied before read traffic. Receipt
and tombstone records contain only purpose-bound opaque handles and the minimum
scope/time/basis needed to prevent resurrection; they are not a new subject
activity ledger.

## Prohibited correlations and payloads

The following data products and event patterns are forbidden unless a new
controlled requirement, DPIA and explicit authority prove necessity and scope:

- a central graph linking person, Wallet Unit, credential, RP and presentation;
- a stable cross-service or cross-RP subject identifier;
- identity, PID attribute or low-entropy identity hash in public commitments;
- credential, presentation, disclosure-authorization, document or DTBS/R payload in generic
  telemetry, audit bus, queue headers or dead-letter diagnostics;
- status API or event variation that enables subject enumeration;
- reuse of request/trace ID as a durable business identity;
- propagation of a caller, edge, CDN/WAF or service request/trace ID across trust
  boundaries, or joining IP, user-agent, TLS fingerprint, path/query, exact time
  and size into a person/RP usage graph;
- central collection of offline/proximity interactions;
- joining notification destination, support case and wallet activity for an
  unrelated purpose;
- copying production personal data into fixtures, evidence or replay tools;
- using a data lake/search index as an undocumented second source of truth.

Correlation required for a single transaction uses random, purpose-bound,
short-lived handles with explicit retention and access. Evidence references are
treated as potentially personal/linkable until review proves otherwise.

## Required data and event contract fields

Every owned aggregate, projection and event schema must declare:

- accountable component and aggregate/version key;
- source of truth versus projection/cache role;
- schema, policy and source-profile versions;
- field-level classification, lawful purpose/basis and actor;
- identifier scope, entropy, linkability and correlation expiry;
- observer exposure, transport/edge metadata, allowed resolution and prohibited
  joins across network, service, audit, evidence and processor boundaries;
- create/read/update/delete/export rules and user rights;
- retention, backup, archival and deletion propagation;
- restore ordering, deletion-marker/crypto-erasure semantics and evidence needed
  to prevent deleted data from becoming readable again;
- encryption/key boundary and privileged-access audit;
- producer, consumers, ordering key and delivery expectation;
- idempotency/deduplication window and replay behavior;
- timeout, retry, dead-letter, reconciliation and manual-review path;
- compatibility/migration and rollback behavior;
- telemetry/audit allowlist, prohibited fields and evidence output;
- linked `CAP-*`, requirement/control, `CTR-*`, `ACC-*` and threat references.

These fields belong in versioned component manifests and
`PKG-CONTRACTS`/`PKG-POLICY` artefacts. This page remains the ownership and
consistency map, not a duplicate schema repository.
