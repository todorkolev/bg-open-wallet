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
Profile-scoped rows preserve the parent restrictions; [FULL additions](#synthetic_full_v1-aggregates-and-transitions) below define the admitted internal synthetic paths. Тя не определя wire field names или дублира `CTR-*` semantics. Exact API/event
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
| `SYNTHETIC_E2E_V1` — Wallet credential/document set | `APP-AND` or `APP-IOS` on the active device | active device-local UI, presentation and validation; future migration only after `DEC-027` | Full credential copy не се съхранява centrally след issuance; private key остава в WSCD/secure hardware. Active `CAP-030` migration/import route is absent. |
| `SYNTHETIC_E2E_V1` — Local transaction history, pseudonyms, disclosure authorizations and user preferences | `APP-AND` or `APP-IOS` | active user-controlled `synthetic-history-export-v1`; future migration only after `DEC-027` | Active export contains only 1..10 000 unique visible-ASCII identifiers (1..128 octets) in exact order under a five-segment compact JWE `PBES2-HS256+A128KW`/`A128GCM`. Password is 14..128 Unicode scalars after NFC, ≤512 UTF-8 bytes; invalid UTF-8/NUL/C0/C1 rejects. PBKDF2-HMAC-SHA256/600000 derives 16 bytes from RFC 7518 `alg || 0x00 || decoded p2s`; exact interoperability fixture is machine-pinned. Protected header≤4 096, plaintext≤1 048 576 and file≤2 097 152 bytes; import checks file/segments/bounded exact header and parameters before prompting/PBKDF2 and stream-decrypts without temp. It is not TS10 migration/device transfer. Няма default central/cloud/device-transfer sync, plaintext export temp, central disclosure-authorization graph или cross-RP pseudonym index. Local deletion обхваща database auxiliary files, caches и expired encrypted exports. |
| Wallet Provider user account, alias, recovery methods and account-to-unit relation | `SVC-WP` | `APP-SELFCARE`; future optional `SVC-WUS` through a bounded contract | Account ID е random opaque 128-bit value; поне един phishing-resistant WebAuthn credential с независим key е required преди `OPERATIONAL`. Wallet-user authentication е независимо от Wallet Unit/device and from `OPS-IAM` workforce identity. Account, unit и entitlement aggregates имат отделни opaque handles; няма credential, RP or presentation history, PID/account confirmation или reusable cross-service natural-person key. Active `CTR-025` rejects immediately and creates no WUS state. |
| Wallet Unit lifecycle, WIA/KA association, project hold and replacement relation | `SVC-WP` | active `SVC-STATUS`, `SVC-INCIDENT` and `PKG-TESTKIT` `.test` mailbox; future `SVC-WUS`/`ADP-NOTIF` | `SVC-WP` is the single semantic/write owner. Active profile has no WUS or notification-adapter process/state; notice queue/state is confined to the bounded testkit mailbox. After separate promotion, WUS may execute delegated work but can never advance or redefine authoritative lifecycle state independently. |
| `SYNTHETIC_E2E_V1` — PID proofing/initial-or-ordinary-reissuance transaction, canonical mapping, atomic pair activation and issuer lifecycle | `SVC-PID` | active `ADP-IDPROOF`, `ADP-REG`, `SVC-STATUS` and wallet client; future `ADP-MATCH` | Exact `pid_mdoc_v1` and `pid_sd_jwt_vc_v1` artefacts share one immutable canonical snapshot/saga but distinct keys/security randomness/status indices. Under one still-valid one-process WIA each ordered format has its own nonce→fresh nonce-bound single-key KA→Credential Endpoint subflow and exact JWT header/body/JWK membership; one `invalid_nonce` restarts only that affected three-leg subflow with replacement KA/proof and never PAR/token/other format, while second/expiry invokes partial compensation. Neither is usable before two target-key activation proofs yield one pair receipt. Their `VALID`/`INVALID`/`SUSPENDED` decision/outbox is atomic; SVC-STATUS exposes it as one signed `STATUS_PID_PAIR_SNAPSHOT.sequence` shared epoch binding ordered URI+exact compact-JWS digests for both format lists, and a consumer commits only a complete equal-epoch snapshot/list/trust set. Source and predecessor provenance plus issuance state are retained only as required; no presentation history or reusable central subject graph. Active matching invocation rejects before call/state. |
| `SYNTHETIC_E2E_V1` — Future generic attestation issuance transaction and issuer lifecycle; active narrow PoA exception | `SVC-ATTEST` | active `SVC-PID`, `SVC-STATUS`, wallet client; future `ADP-REG`/`SVC-CATALOG` | Generic EAA/PuB-EAA/QEAA offer/deferred/reissuance/source/catalogue routes and state are executable-disabled. Active PoA consumes only a one-time, 5-minute ES256 `age_over_18=true` grant bound to request/run, random one-time 16-octet `derivation_reference`, WIA/KA and 30-key-set digests. Source snapshot in the grant and SVC-ATTEST source lookup are prohibited; SVC-PID keeps bound evidence internally. Before batch release SVC-ATTEST durably registers the exact WIA+KA status refs and ordered 30 PoA status refs with SVC-STATUS; association state has independent random ID/profile/run/times but no person/PID/credential/derivation ref. DOB, exact age and PID/source/person/account identifiers never enter the attestation aggregate. |
| `SYNTHETIC_E2E_V1` — Future external EAA/PuB-EAA/QEAA issuance and lifecycle | Respective `EXT-ATTEST-ISSUER`; wallet owns only its local credential/use state after promotion | future wallet route and approved `SVC-CATALOG`/`SVC-TRUST` projections | Active `CTR-039` rejects before call/state and the narrow PoA route has no external issuer/catalogue dependency. After promotion, external issuer status is consumed under its pinned profile and is not mirrored into project `SVC-STATUS` without a separately approved producer contract. |
| Verifier/presentation session | `SVC-VERIFIER` for online server session; `APP-VERIFIER` for device-local proximity session | `PKG-RP-SDK`, wallet client, RP application | Raw response is encrypted, one-time and transient; final result is minimised and RP/tenant scoped, with no stable field across RP/session boundaries. An intermediary keeps no presentation/response/result after forwarding or terminal failure; offline verification creates no mandatory central telemetry. |
| `SYNTHETIC_E2E_V1` — RP registration and intended-use record | `SVC-RPREG` | `SVC-VERIFIER`, wallet clients, active `ADP-RP-ACCESS-CA`; future `ADP-RP-REGCERT-CA` | Registry lifecycle and certificate-provider state remain distinct; registration owner does not custody CA signing keys. Active registration-certificate route rejects before adapter call/state. `SVC-PREG` is a separate future provider-registry authority and is not an implicit consumer. |
| `SYNTHETIC_E2E_V1` — Future provider registration/notification record after promotion | future `SVC-PREG` | future authorised providers/admins/consumers through `CTR-040`; `ADP-PROVIDER-NOTIF`, `SVC-TRUST`, `SVC-CATALOG` | Active profile has no registry/adapter process, endpoint, credential, egress, queue, projection or state and rejects `CTR-030`/`CTR-040` immediately. After promotion, national actor record, discovery, TS2-eligible projection and Commission publication keep source/provenance/version boundaries; registry status is not qualification. |
| `SYNTHETIC_E2E_V1` — Future attribute and attestation-rulebook catalogue projection after promotion | future `SVC-CATALOG`; external authority remains source owner | future separately approved consumers | Active profile has no catalogue service/source worker, endpoint, credential, egress, resolver/cache or state and rejects `CTR-031` immediately; it uses only the unsigned release-bound local PID/RP manifest. A future cache cannot invent or silently amend Commission/authoritative catalogue content; stale/unknown state remains visible. |
| Trust artefact, release and trust-history projection | `SVC-TRUST` owns actor-scoped trust publication; `OPS-PLATFORM` owns release head/closure | Wallet/verifier clients, `SVC-VAL`, `SVC-STATUS` | Commission/external trust ownership is not reassigned. RP registry, trust, release, PID snapshot and time use one profile/run chain: current≤262144, exact24h validity, content-change immediate and heartbeat≤15m except release≤720m. PID republishes both sets/epoch before CAS; missed heartbeat never extends old bytes. Recovery captures one head and atomically validates contiguous byte-aware JCS pages≤120 objects, each≤262144/page≤33554432; expired objects are historical links only. Every release sequence additionally has a digest-addressed immutable JCS bundle≤4MiB whose distinct external P-256 C2SP note type0x02 key and three external Ed25519/`CKM_EDDSA` witness type0x04 keys are separate from paired project JWS keys. Parsed note origin/tree/root and full UTF-8 witness line/timestamp bind exact current key versions/names/IDs at `integrated_at`/`witnessed_at`; require `issued≤integrated≤witnessed≤expires`, key/run intervals and durable 2-of-3≤15m. Manifest+bundle are durable/fetchable before current-head CAS. Rollback binds the earliest accepted genesis/artifact-changing tuple origin and original bundle, never later heartbeat. Complete transitive content-addressed closure is retrievable byte-identically through later of teardown+31d and last referencing expiry and deletes only without current head/rollback reference; manifest/transparency D0 history is indefinite. |
| `SYNTHETIC_E2E_V1` — Active credential/Wallet Unit status projection; future provider status after promotion | `SVC-STATUS` | Wallet/verifier/issuer/validation consumers | Active type-separated 16 384-entry lists use 1 bit for WIA/KA/PoA and 2 bits for PID mdoc/SD-JWT. Exactly 4 096 immutable reserved decoys leave 12 288 allocatable positions; one-bit decoys are all code-1, PID decoys are 2 048 code-1 + 2 048 code-2 randomly permuted. Allocation is CSPRNG only from unused allocatable with atomic CAS collision retry/no reuse; rollover is exactly assignment 9 216. JWT protected header is exact RFC8785 `{alg,kid,typ,x5c}`, `typ=statuslist+jwt`, one direct leaf/root omitted, with no unprotected/extra/remote-key members. PID list JWS objects carry the same private epoch and are bound by one exact-24h signed snapshot; lists publish first, then CAS head, and consumers atomically swap only a complete snapshot/list/trust/CRL candidate. Producer key is `CURRENT`; time-valid/fresh `RETIRED_VALIDATION_ONLY` is verifier-only. No provider namespace/projection/state exists actively. |
| Validation transaction/report | `SVC-VAL` | Requesting wallet, verifier or approved adapter; evidence reference when approved | Report returns `VALID`, `INVALID`, `INDETERMINATE` or `UNSUPPORTED`, exact artefact/profile/policy versions and stable findings. It is not retained by default; caller-controlled URL fetch is prohibited. `SYNTHETIC_E2E_V1` scopes follow `DEC-021`; `SYNTHETIC_FULL_V1` adds type-separated generic/PSP/provider status and experimental AgeAtLeast18V1 findings under `DEC-022`/`DEC-030`, while QES/qseal/qualified timestamp/preservation are `UNSUPPORTED`. |
| Future QES provider transaction and external evidence reference after promotion | future `ADP-QTSP`; external QTSP owns its service record | future wallet client, `SVC-VAL`, separately enabled `SVC-TLOG`, optional future `ADP-NOTIF` | Active profile has no QTSP adapter process/route/queue/state and rejects `CTR-012`; synthetic device signing is separate. After promotion, adapter stores minimum references/evidence hashes, never a default document archive or private signing key. |
| Future qualified seal/preservation transaction and proof after promotion | future `ADP-QTSP`; external QTSP owns qualified service state | future wallet client, `SVC-VAL`, bounded proof references in `OPS-EVIDENCE` | Active `CTR-041` rejects before adapter call/state. After promotion, seal keeps entity/capacity/mandate and typed credential distinct from holder QES; project stores never self-assert qualified status. |
| `SYNTHETIC_E2E_V1` — Future Payment-SCA attestation/presentation transaction after promotion | future wallet/SVC-VERIFIER/ADP-SCA route; external ASPSP/PSP actors own attestation issuance and account/payment state | future `PKG-RP-SDK`, authorised payment RP and bounded external connector | Active profile has no SCA configuration, adapter/endpoint or `CTR-033`/`CTR-039` route/state. After promotion, neither `SVC-ATTEST` nor the adapter becomes the SCA Attestation issuer or account ledger. |
| `SYNTHETIC_E2E_V1` — Notification transport attempt | active user lifecycle: `PKG-TESTKIT` synthetic mailbox; active incident drill: `ADP-INCIDENT-NOTIF`; future user/provider paths: `ADP-NOTIF`/`ADP-PROVIDER-NOTIF` | Originating business aggregate and bounded `OPS-EVIDENCE` | Active user queue/state exists only in the isolated `.test` mailbox; no real adapter/provider delivery is claimed. Future adapters own dispatch/retry state only and never decide revocation, suspension, publication or incident outcome. |
| Support/vulnerability case hand-off | `ADP-SUPPORT` for bounded integration state; external case system owns the case | `APP-SELFCARE`, wallet client, `SVC-INCIDENT` where classified | Credential/disclosure payload is excluded by default; DPA report remains a separate external route. |
| Security incident, assessment, containment decision and notification plan | `SVC-INCIDENT` | `ADP-INCIDENT-NOTIF`, `SVC-WP`, `OPS-OBS`, `OPS-EVIDENCE` | Internal severity, legal assessment, competent-authority decision and transport status are separate fields/stages. Unit action goes to semantic owner `SVC-WP`, which may delegate technical work and separately publishes authoritative `CTR-010` status. |
| Public release commitment and checkpoint | `SVC-TLOG` | `SVC-WIT`, public verifier, `OPS-EVIDENCE` | Only binary `release` is enabled. Project JWS binds profile/run/release-manifest digest, exact external Rekor v2 C2SP checkpoint-note and inclusion-proof digests plus authenticated `integrated_at`; the external formats remain unchanged and exact bytes verify before admission. Published commitment/checkpoint/proof is D0 only after integrity/privacy review; identity-adjacent types are disabled by `DEC-008`. No raw identity, credential or low-entropy identity derivative. |
| Witness checkpoint/archive and split-view finding | `SVC-WIT` | Auditors, `OPS-EVIDENCE`, incident orchestration | Witness does not modify source log. Each purpose-separated project JWS binds the exact checkpoint-binding digest, checkpoint-note digest, external Omniwitness cosignature digest and authenticated `witnessed_at`. Active policy requires 2-of-3 distinct key/tenant/process domains and checkpoint ≤15m; missing/wrong binding or quorum, stale/unknown/`NEXT`/`REVOKED` key, inconsistency or split view blocks release without emergency bypass. |
| Workforce/workload identity, role and privileged session | `OPS-IAM` | All runtime/control-plane components | Identity domain is separate from wallet-user identity; least privilege, short lifetime and four-eyes where required. |
| Key/secret metadata, custody policy and ceremony record | `OPS-KEYS` | Named component identity and `OPS-EVIDENCE` | Key material follows its HSM/WSCD boundary; metadata/evidence does not enable plaintext export. |
| Operational telemetry and protected security audit | `OPS-OBS` | Operators/SOC; immutable evidence reference under policy | Operational log, trace and security audit are separate; no body sampling or user usage graph. |
| Immutable test, release, review, recovery and compliance evidence | `OPS-EVIDENCE` | `PKG-TESTKIT` as synthetic producer plus verification/legal/security/CAB roles through controlled access | Digest-addressed artefact with provenance; evidence registry/status remains in `docs/evidence`, not in runtime store. |
| Post-run D0 release-history archive | `OPS-EVIDENCE`; manager owns atomic export | release verifier, auditors and caller-controlled external anchor custodian | Strictly before teardown, exact `synthetic-release-history-archive-v1` exports the complete manifest, candidate-cut record/proof, transparency, trust-capsule/projection and indefinitely retained release-object closure outside Compose, then verifies a second full read. One untrusted exact-JCS index≤16MiB has ≤10 000 sorted unique releases and ≤1 000 000 sorted unique lowercase object digests per release; exact original bytes are regular files only at `sha256/{first_two_hex}/{remaining_62_hex}` under their existing caps. Caller separately retains exact profile/release/manifest/bootstrap-SPKI/capsule anchor fields; archive or transport never supplies trust. Publish is atomic from a new staging prefix; mutable alias/delete/overwrite, link/device/alias/unreferenced/rewritten/oversize/partial content rejects. A fresh isolated verifier without run private-key, dynamic-DNS/TLS-route or control-plane access must reverify from only the external anchor and archive bytes; this does not wait for the separate 31-day listener/key-destruction horizon. Failure marks history incomplete and blocks completion. Retention is indefinite D0; the 31-day final status/trust/time plane stays separate unless manifest-referenced. |
| Release-verification trust capsule | `OPS-PLATFORM` owns per-manifest construction; `SVC-TRUST` supplies exact bootstrap/projection history | release verifier, wallet clients, `SVC-VAL`, auditors | One immutable content-addressed RFC8785 JCS capsule≤1MiB is created before each manifest signature. It contains only exact bootstrap JWS/SPKI digest, exact initial projection, exact required-head sequence/digest/compact JWS, `created_at=manifest.issued_at`, and nine exact release/log/paired-witness project/external key IDs; manifest and transparency bundle bind its digest. Every intervening projection is a separate immutable content-addressed object≤262 144 bytes retrieved backward by `previous_digest` and verified forward from sequence zero. Byte-identical capsule/object D0 history is indefinite. Expired content proves historical signature namespace/sequence/digest/time only. Caller supplies the independently durable expected bootstrap SPKI pin; content/discovery cannot self-authenticate. |
| Final teardown publication set | `SVC-STATUS` and `SVC-TRUST` jointly prepare; exact trust-head CAS is the public commit; `OPS-KEYS` owns restricted custody | wallet/verifier/issuer/validation and static-publication consumers | Status root/four WIA/KA/PID/PoA leaves plus trust/time public key history cover run-start→teardown+31d (max61d). At exact teardown allocation/issuance/reactivation freezes; all-invalid lists preserve decoys, one PID snapshot and one trusted-time anchor are persisted/fetchable, then one successor trust projection binds every digest. All final `iat`/`issued_at` equal teardown and all `exp`/`expires_at` equal +31d. One CAS from exact predecessor commits the complete set only after every object is durable; consumers stage and atomically accept all or retain prior complete unexpired state. Post-commit successor/status mutation/sign/allocation/issuance/reactivation/non-identical republication rejects. Exact bytes replay through expiry under sealed custody, then restricted status/trust/time keys are destroyed. Identity mappings delete≤24h; early shutdown keeps only anonymous preparation/publication to the original horizon. |

Onboarding correlation does not merge the `SVC-WP` account/unit aggregate with
the `SVC-PID` proofing/canonical-subject aggregate. `CTR-003` and, whenever the
selected issuance profile requires proofing, `CTR-004` bind their source and
proofing results to the issuer transaction and target wallet key by opaque,
purpose-bound references. `DEC-006` keeps activation inside `SVC-PID`/`CTR-002`,
and `DEC-029` forbids activation/account confirmation to `SVC-WP`. It contains
no PID attributes, raw proofing artefacts, authentic-source identifier or
reusable cross-service person key. Retry/reconciliation uses the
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
| Wallet Unit activated, held, revoked or replaced | `SVC-WP` | active `SVC-STATUS`, `SVC-INCIDENT`, `APP-SELFCARE` and `PKG-TESTKIT` `.test` mailbox; future `SVC-WUS`/`ADP-NOTIF` | `CTR-001`, `CTR-010`, `CTR-015`, `CTR-022`, `CTR-024`, `CTR-025`; active `SYNTHETIC_E2E_V1` uses one authoritative SVC-WP aggregate transaction plus separate recipient-specific idempotent outbox commands, not a shared fan-out event. Each recipient sees only its contract-scoped opaque reference; there is no common cross-consumer subject/unit correlation identifier. `CTR-025` rejects before WUS call/state, real notification routing is absent, and self-care reads `CTR-024`. |
| PID initial issuance, ordinary reissuance, atomic-pair activation or issuer lifecycle/status-epoch change | `SVC-PID` | Wallet client, `SVC-STATUS`; conditional `SVC-TLOG`/`OPS-EVIDENCE` only when the PID event type is enabled by `CAP-050` | `CTR-002`, `CTR-010`, conditional `CTR-013`; ordered mdoc/SD-JWT request results remain jointly pending until one pair receipt, and WIA/KA missed/valid/invalid outcomes produce one atomic both-format status outbox. SVC-STATUS publishes all list objects, then CAS-advances one signed snapshot head; mixed/missing/partial epoch never commits. Reissuance preserves predecessor/provenance linkage; without approved identity transparency the issuer neither calls nor waits for the log. |
| `SYNTHETIC_E2E_V1` — Attestation issuance/reissuance/revocation change | `SVC-ATTEST` | Wallet client, `SVC-STATUS`; future `SVC-CATALOG` only after its own promotion | Active `CTR-026` returns the exact Proof-of-Age batch to the wallet and enqueues a separate type-scoped status command/projection for `SVC-STATUS`; it emits no generic attestation-lifecycle event and never invokes `SVC-CATALOG` or transparency. Generic attestation lifecycle/catalogue publication remains executable-disabled and needs a future domain contract before promotion. |
| `SYNTHETIC_E2E_V1` — Identity-proofing or future matching result/remediation referral | active `ADP-IDPROOF`; future `ADP-MATCH` for its own transaction | active `SVC-PID`/narrow-PoA `SVC-ATTEST`; future authorised matching remediation flow | Issuer-normalized proof result uses `CTR-004`/`CTR-029`; active `CTR-032` is immediate no-route with no matching process/egress/remediation/state. After promotion, matching provenance still cannot create a reusable RP-visible identifier. |
| RP registration/intended-use lifecycle change | `SVC-RPREG` | `SVC-VERIFIER`, wallet clients, active `ADP-RP-ACCESS-CA`; future `ADP-RP-REGCERT-CA` | Active `CTR-005`/`CTR-006` use a signed, versioned, cacheable least-data projection and exact synthetic access certificate. `CTR-007` rejects before registration-CA call/state; no registration certificate exists. No feed to `SVC-PREG` exists without a separately justified least-data contract. |
| `SYNTHETIC_E2E_V1` — Future provider registration/discovery or notification/publication lifecycle change | future `SVC-PREG` | future authorised consumers, `ADP-PROVIDER-NOTIF`, `SVC-TRUST`, `SVC-CATALOG` | Active `CTR-030`/`CTR-040` reject before call/state; no provider registry, queue, projection or TS2 receipt exists. After promotion, `CTR-040` owns registry/admin/discovery state and `CTR-030` owns TS2 package/receipt state; neither creates qualification/certification. |
| `SYNTHETIC_E2E_V1` — Future catalogue source version or rulebook status change | `SVC-CATALOG` only after promotion | separately approved consumers | `CTR-031`; active `SYNTHETIC_E2E_V1` has no such event, route, external fetch, resolver/cache or catalogue state and uses only release-bound local PID/RP manifests. Future refresh/invalidation schema, publisher pins and stale-cache tests remain `OPEN — PROMOTION ONLY`. |
| Trust/status source version change | `SVC-TRUST` or `SVC-STATUS` for its own aggregate | Wallet/verifier/issuer/validator projections | `CTR-009`, `CTR-010`; consumers retain source version/freshness, not subject activity. |
| Presentation/verifier session created, validated, partially completed or failed | `SVC-VERIFIER` or device-local `APP-VERIFIER` for its own session | RP through `PKG-RP-SDK`, wallet local history | `CTR-008`, `CTR-027`, `CTR-028`; no default central payload retention or offline interaction event. |
| Validation completed/failed | `SVC-VAL` | Calling wallet/verifier/approved adapter and evidence sink when required | `CTR-011`; outcome is one of `VALID`/`INVALID`/`INDETERMINATE`/`UNSUPPORTED`; async publication is optional and must not leak the validation payload. |
| Proof-of-Age predicate grant/credential set issued, replenished, reserved, consuming, consumed or revoked | `SVC-PID` owns the narrow DPoP family/access token/grant; `SVC-WP` owns WIA/KA; `SVC-ATTEST` owns nonce/issuance/association; `SVC-STATUS` owns cascade/retirement; wallet owns local pool/use | `APP-AND`, `APP-IOS`, `SVC-WP`, `SVC-PID`, `SVC-ATTEST`, `SVC-STATUS`, `PKG-TESTKIT` | Exact admitted-true order is standard empty unprotected nonce/fresh five-minute `c_nonce` → fresh WIA plus 30-key KA whose required `nonce` equals it → atomic token rotation → grant → one standard Credential Endpoint request returning 30 credentials in KA order; daily adds retirement at +120s. The dedicated-family-bound access token is a project-private ES256 compact JWS with exact custom replenishment `typ`, exact `iss,aud,iat,exp,jti,scope,cnf,profile_id,run_id,epoch_id`, no `sub`/`client_id`/identity claim and no RFC 9068 claim; wallet treats it as opaque and only release-bound SVC-ATTEST/SVC-PID validate locally without introspection; SVC-STATUS never receives it and retirement instead uses the separate status-signed receipt plus bound DPoP. Active request has exactly one `proofs.jwt`, signed by `attested_keys[0]`; protected JOSE header exact `alg,typ,jwk,key_attestation` carries `jwk=attested_keys[0]` as the exact same four-member `crv,kty,x,y` public object with no `alg,use,key_ops,kid`, and exact `key-attestation+jwt` KA, body exact `aud,iat,nonce` carries the same `c_nonce`. A top-level/separate KA, missing/different nonce, extra protected/body member or no-hyphen KA `typ` rejects. False/unknown ends terminal non-enrolled after four connections: SVC-PID atomically commits family revocation plus fixed padded HTTP 200 typed `PREDICATE_NOT_SATISFIED` bytes, commands idempotent cleanup and waits for SVC-WP-owned durable `CTR-010` WIA/every-per-KA invalidation receipt before response. Same binding replays stored bytes; wallet atomically deletes 30 keys/WIA/KA/tokens/dedicated DPoP and disables schedule. Only fresh explicit authorization/current PID decision with all-fresh material re-enrolls; no pool/dummy credential/fake success. Ordered body pairs are 16 384/16 384, 65 536/65 536, 65 536/32 768, 16 384/16 384, 65 536/1 048 576 and 32 768/32 768. Every leg is one dedicated connection: admitted true initial five/daily six. Empty-nonce retry sends a new request/new nonce; WIA/token/grant replay keeps body with fresh required proof. No later leg precedes durable acceptance. Nonce/WIA/token/grant recovery is UTC-minute; retirement alone is UTC-five-minute. Token Endpoint rejects expired WIA/KA and committed-token replay ends at earliest first request+24h/teardown/pre-rotation refresh absolute expiry/`WIA.exp`/`KA.exp`. A committed credential body replays at most in its first next UTC-minute slot while access token, KA, `c_nonce` and proof (`iat+60s`) are valid and nonce state is unused or identical-digest committed. One authenticated `invalid_nonce` before any credential/status/grant-consumption commit permits one fully fresh five-leg restart after exact server/client cleanup; its connections are outside 5/6. A second nonce error, another protocol error, old-material reuse or insufficient 150s initial/300s daily restart gate terminates fail-closed. Never-sent initial arms next five-minute slot; daily no catch-up. Initial remaining-time gates before nonce/WIA/token/grant/credential are 150/120/90/60/30s; daily gates are 300/270/240/210/180s and retirement requires 30s. At/after teardown no new commit. Credential Endpoint never accepts expired access token/KA/nonce/proof; after its one slot or any expiry/different binding, fixed terminal fails the run, deletes raw response and invalidates all committed-unclaimed credentials. No recovery endpoint or 24-hour credential replay exists; token idempotency never revives expired WIA/KA. Before release exact identity-free WIA+KA→30 PoA refs are durable; invalid/missed≤24h cascades all unexpired PoA indices. Generation atomically cuts over sole-active/prior-draining and retires prior before deletion; `CONSUMING` commits before first response byte. |
| Synthetic device-signing transaction prepared, certificate-issued/revoked, authorized, created, validated or failed | `APP-AND` or `APP-IOS` for device operation; `PKG-TESTKIT synthetic-signing-ca-v1` for isolated `CTR-044` certificate lifecycle; `SVC-VAL` for final validation | Calling synthetic RP/test harness and bounded evidence sink | Active V1-A uses generated-PDF PAdES Baseline B-B mechanics and a signed-manifest-selected physical or CI synthetic lane with no fallback. `CTR-044` fixes challenge/binding/replay/idempotency and identity-free ≤30d leaf/CRL. Final typed validation is required; no УЕП/AdES, timestamp, QES/QC, legal-effect or production claim is emitted. |
| Future qualified signature/seal transaction prepared, authorized, created, validated or failed | `ADP-QTSP` with wallet/validator-owned stages | `SVC-VAL`, optional `SVC-TLOG` only under a future enabled `CAP-050`, optional `ADP-NOTIF`, `OPS-EVIDENCE` | `CTR-012`, conditional `CTR-013`, `CTR-015`; active V1-A keeps QES/qseal routes disabled. A future natural-person `qes_event_commit` and legal-entity `qseal_event_commit` remain distinct, and typed credential/role plus exact owner/state come from the contract, not a generic bus status. |
| Future qualified-preservation package submitted, renewed, validated, exported or failed | future `ADP-QTSP`; external qualified service owns preservation truth | future `SVC-VAL`, bounded `OPS-EVIDENCE` references | Active `CTR-041` is immediate no-route with no adapter/evidence transaction state. After promotion, validation/evidence-store state still cannot be promoted to qualified-preservation success. |
| `SYNTHETIC_E2E_V1` — Future SCA Attestation issued, presentation requested, authorized, verified or rejected | future external ASPSP/PSP Attestation Provider, Wallet, `SVC-VERIFIER` and `ADP-SCA` route | future Wallet, `PKG-RP-SDK`, authorised payment RP/PSP | Active `CTR-033`/`CTR-039` reject before external call, wallet authorization or state; no adapter/endpoint exists. After promotion, OID4VP result remains only SCA authentication and any PSP/payment outcome is a separate external event. |
| Incident assessed, containment requested, authority decision recorded or notice due | `SVC-INCIDENT` | `SVC-WP`, `ADP-INCIDENT-NOTIF`, `OPS-OBS`, `OPS-EVIDENCE`; authoritative unit status is then published by `SVC-WP` to `SVC-STATUS` | `CTR-022`, `CTR-034`, followed by owner-controlled `CTR-010`; competent actor decision remains distinct from project containment and no direct incident-to-status mutation exists. |
| `SYNTHETIC_E2E_V1` — Notification accepted, delivered, failed or expired | active user notice: `PKG-TESTKIT` fixture; active incident drill: `ADP-INCIDENT-NOTIF`; future `ADP-NOTIF`/`ADP-PROVIDER-NOTIF` | Active `SVC-WP` lifecycle uses internal `CTR-015`; `SVC-INCIDENT` uses separate `CTR-022`; future `SVC-PREG`/TS2 uses `CTR-030` only after promotion | Active user receipt proves only `.test` mailbox delivery. Business/authority state remains owned by the origin; generic, incident and TS2 transport classes cannot substitute for one another. |
| Commitment/checkpoint/finding created | `SVC-TLOG` or `SVC-WIT` for its own record | `SVC-WIT`, public verifier, `OPS-EVIDENCE`, incident orchestration on finding | `CTR-013`, `CTR-014`. |
| Release/build/profile promoted, blocked or rolled back | `OPS-PLATFORM` | Wallet/release policy, `SVC-TLOG`, `OPS-OBS`, `OPS-EVIDENCE` | `CTR-013`, `CTR-021`; exact release manifest remains the supply-chain contract. |
| Privileged operation/security finding | Every affected component | `OPS-IAM`, `OPS-OBS`, `OPS-EVIDENCE`, `SVC-INCIDENT` when triage threshold is met | `CTR-021`, `CTR-035`–`CTR-038`; per-component audit allowlist and severity mapping are required. |
| Controller-scoped data-right request, disposition and deletion propagation | Each accountable controller for its own aggregate; `PKG-POLICY` owns only the shared vocabulary | Wallet/self-care user, authorised stores/processors and bounded `OPS-EVIDENCE` reference | `CTR-042`; there is no central rights/data aggregator. `ACCEPTED`, external hand-off, active-store deletion, processor receipt and backup/crypto-erasure completion are distinct states, with explicit retained-field reason/expiry. |
| PoA credential/retirement recovery slot | wallet/SVC-ATTEST or wallet/SVC-STATUS | exact durable `CTR-026` credential or `CTR-010` retirement binding | Credential has at most one original-body replay on a separate connection in the first next UTC-minute slot, with fresh DPoP and still-valid access token/KA/`c_nonce`/proof (`iat+60s`), and only unused or identical-digest-committed nonce state. Later/expired/different binding is fixed terminal, fails the run, invalidates committed-unclaimed credentials and deletes raw bytes; no recovery endpoint/24h replay. Retirement alone repeats one original body/fresh authorization/byte-identical response on fixed UTC-five-minute slots strictly pre-teardown. Recovery never changes normal 5/6 counts or reveals pool state; retirement ambiguity blocks presentation/later generations through teardown. |
| PoA grant request and committed identifier state | wallet owns one fresh 16-octet `issuance_request_id` per epoch; `SVC-PID` owns the server-generated `derivation_reference`, grant `jti` and one-time state | wallet, `SVC-PID`, then `SVC-ATTEST` receives only the committed grant | Request binding contains profile/run/request ID plus WIA/KA/ordered-key-set digests and excludes `derivation_reference`. Only a true predicate causes SVC-PID to generate the 16-octet reference and atomically store binding digest/reference/`jti`/exact grant bytes/state before response. Same binding replays stored grant/reference without new evaluation/reference; conflict rejects. |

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
aggregate (`SVC-WP`, `SVC-PID`, `SVC-ATTEST` (parent PoA plus FULL DEC-022 generic branches), future
`ADP-QTSP` only after promotion, or `SVC-INCIDENT`), not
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

`DEC-014` and the machine profile establish the complete active engineering
schedule below. These are synthetic-test limits, not legal minimums or a
real-data basis; real-data durations remain a G5 admission package.

| Record family | Retention authority / constraint |
|---|---|
| Synthetic environment | Verified bootstrap authenticates immutable `generated_at < run_start < expires_at` with a pre-run preparation gap≤15m and duration strictly >24h≤30d from run start. Generation begins with initial `CURRENT` keys/zero `NEXT` and immutable sequence-zero RP-registry/PID-status/trusted-time bytes whose effective `issued_at` is run start but which remain non-public/non-acceptable before it. Bootstrap signs their digests at `generated_at`; strictly before run start its signer retires durably, then the trust successor is generated/staged as sole `NEXT`. Initial trust projection is signed/issued exactly at run start with current+next and terminal bootstrap rows; missed deadlines recreate the run without backdating. Exact cutover is run start+24h with a non-zero successor interval. Every run-start/teardown literal resolves to the signed triple; no local derivation/extension. Early shutdown acts immediately and prohibits issuance but never rewrites signed crypto/retention horizons. Planned teardown starts a maximum 24-hour purge. Application-domain records have no backup. |
| Account, Wallet Unit, PID and Proof-of-Age issuance/lifecycle | Until environment teardown, never beyond 30 days; subject/index mappings purge within 24 hours after all allocated WIA/KA/PID/PoA indices are invalidated. Local deletion, issuer revocation and unit revocation remain different actions. |
| Parent `SYNTHETIC_E2E_V1` signed trust/status/RP projections and unsigned local PID/RP manifest | Ordinary RP/trust/PID-status/time heads retain exact ≤24h signed validity and normal heartbeat rules; the unsigned RFC8785 local manifest remains release-embedded/digest-bound with no catalogue cache. Final exception: status root/four leaves and trust/time public keys cover run-start→teardown+31d/max61d. One exact teardown set prepares all-invalid lists, PID snapshot and trusted-time anchor, then a +31d final trust projection binds them and CAS-commits the complete candidate from the exact predecessor. Exact bytes replay under sealed custody without post-commit signing/successor; identity mappings still delete≤24h and restricted custody destroys at final expiry. Static transport serves only allowed GET/HEAD final/release/history objects through that horizon. Release exception: every retained manifest keeps its byte-identical digest-bound ≤1MiB capsule and separate ≤262144 trust-history objects indefinitely as D0 historical verification material, never current policy/trust. |
| Device credentials and local history | Device-local and user-controlled, without default sync. `SYNTHETIC_E2E_V1` export is only `synthetic-history-export-v1`: exact five-segment compact JWE `PBES2-HS256+A128KW`/`A128GCM`, `p2c=600000`, decoded 16-octet OS-CSPRNG `p2s`, 96-bit IV and 128-bit tag. Password is 14..128 Unicode scalars after NFC/≤512 UTF-8 bytes; invalid UTF-8/NUL/C0/C1 rejects. RFC 7518 salt is ASCII alg + `00` + decoded p2s; PBKDF2-HMAC-SHA256 derives 16 bytes and matches the exact machine fixture. Exactly 1..10 000 unique visible-ASCII identifiers of 1..128 octets are allowed; header/plain/file caps are 4 096/1 048 576/2 097 152. Import validates file, five segments and bounded exact header/parameters before password/PBKDF2, then stream-decrypts with no temp; credential/private key/plaintext success/cancellation/failure residue is prohibited. `SYNTHETIC_FULL_V1` also permits DEC-027 migration under its separate standard-header profile, including the current log and user-selected credential metadata/full-transfer choices; parent history-export limits do not redefine the migration schema. User deletion and issuer revocation remain different actions. |
| RP registration/certificate-change records | Applicable RP regulation and canonical operations exception; current controlled documentation records the ten-year duty. |
| Issuance/verifier raw/session data | One-time and absolute maximum 15 minutes, no backup; verifier raw response and decryption key delete after parse. |
| Verifier minimised result | One-time, maximum 15 minutes, no backup; delete after committed delivery. Only digest+typed outcome may become evidence. |
| Validation report | No storage by default; encrypted input is ≤15 minutes/no-backup. |
| Notification and synthetic rights/DPA/support/incident hand-off | Payload ≤24 hours, metadata ≤30 days, no backup; `.test` receipt is not human/external/authority action. |
| Operational logs and release-transparency ordinary journal | 30 days; neither justifies payload or identity logging. |
| Security audit and transparency conflict/security journal | 180 days with protected purpose/access; no credential/presentation payload. |
| Bounded test evidence | 180 days, only synthetic digest+typed outcome/provenance; no identity index or raw credential/presentation/document. |
| Public release transparency | D0 non-identity manifest/leaf/checkpoint/inclusion+consistency proof/cosignature only: indefinite. Identity-adjacent events remain forbidden by `DEC-008`; internal journals do not inherit indefinite retention. |
| Backup | Prohibited for active application-domain, verifier, notification and hand-off records. Where platform/evidence backup exists, deletion/key state is reconciled before serving restored data. |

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
- deterministic or fixed-seed runtime keys, salts, nonces, challenges,
  identifiers, certificate serials, mdoc random or status indices; fixed seeds
  are limited to explicitly non-deployable pure-oracle/non-security fixtures;
- using a data lake/search index as an undocumented second source of truth.

Correlation required for a single transaction uses random, purpose-bound,
short-lived handles with explicit retention and access. Evidence references are
treated as potentially personal/linkable until review proves otherwise.

## Required data and event contract fields

Every owned aggregate, projection and event schema must declare:

- accountable component and aggregate/version key;
- source of truth versus projection/cache role;
- schema, policy and source-profile versions;
- field-level classification and purpose; synthetic-only records use explicit
  `NOT_APPLICABLE_SYNTHETIC` for legal actor/basis/rights fields, while every
  non-synthetic profile requires approved lawful basis and actor;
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


## SYNTHETIC_FULL_V1 aggregates and transitions

These rows add the admitted synthetic paths to the parent rows above. They
apply only to `SYNTHETIC_FULL_V1` under [DEC-030](../governance/decisions/DEC-030.md),
[DEC-022](../governance/decisions/DEC-022.md),
[DEC-026](../governance/decisions/DEC-026.md) and
[DEC-027](../governance/decisions/DEC-027.md). Internal `.test` peers are
separate actor boundaries even when hosted by `PKG-TESTKIT`; none represents
real provider, national registrar, Commission, financial or qualified-service
authority. Real/external promotion gates and the parent PID/PoA contracts remain.

| SYNTHETIC_FULL_V1 aggregate / record family | Authoritative owner | Permitted projections/consumers | Boundary and invariant |
|---|---|---|---|
| Independent Wallet Units and local W2W session/history/quota state | `SVC-WP` owns each unit lifecycle; each wallet owns its local W2W session, history and quota counters | `APP-AND`, `APP-IOS`, `APP-SELFCARE`; two internal KVM wallet peers exercise DEC-026 | DEC-013 allows at most two independent units per holder, fresh keys/activation and no primary, cloning or SVC-WUS route. DEC-026 uses the scoped synthetic ReaderAuth substitute and use-independent signed verifier-unit status, never WIA/KA presentation; 5/hour, 20/day, 50/week timestamp-only quota state survives restart and expires after seven days or teardown, whichever is earlier. Each attempt records only local minimised history; no central interaction graph or TS9 conformance claim. |
| Migration package, import/reissue provenance and local history | Source/destination wallet for its local state; issuer retains only its own reissuance transaction | User-controlled `synthetic-ts10-migration-v1` destination; internal synthetic issuers only | DEC-027 carries current transaction log and existing `CredentialInfo` metadata for every metadata/reissue choice, including non-device-bound credentials as an explicit TS10 semantic deviation. Full non-device-bound credential transfer uses the existing field only by user choice. Compact JWE uses `PBES2-HS256+A128KW`/`A128GCM`, `p2c=600000`, standard headers and out-of-band profile pin; destination activates fresh keys and reissues metadata-only items. No private key, proprietary wire field, central package/history copy, default sync or unmodified TS10 interoperability claim. |
| Generic non-qualified membership issuance/lifecycle | `SVC-ATTEST`; `PKG-TESTKIT` is only the isolated synthetic source | Wallet, type-scoped `SVC-STATUS`; separate RP-SYN-DEMO-MEMBERSHIP-A/B consumers; `SVC-CATALOG` is a use-independent policy input through `CTR-031` only, never a recipient of the credential lifecycle payload | DEC-022 `synthetic-generic-attestation-v1` uses holder-bound ES256 SD-JWT VC, `vct=urn:bg-open-wallet:synthetic:demo-membership:1`, selectively disclosed `member=true`, validity ≤24h clipped to teardown/key expiry; immediate, deferred ≤15m, batch of two fresh keys and explicit/rulebook reissue are distinct branches. Encrypted deferred state has no backup; PID, PoA grant/pool and qualified-policy state remain separate. Local delete is not issuer revocation. |
| Provider registration, discovery and notification reference | `SVC-PREG`; `ADP-PROVIDER-NOTIF` owns transport attempt only | `APP-OPERATOR` registrar, `SVC-CATALOG`, `SVC-TRUST`, dedicated `SVC-STATUS` namespace and internal synthetic TS2 receiver | DEC-030 `CTR-040` is a versioned generated registry/discovery projection with authenticated least-data consumers. `CTR-030` carries exactly WRP registrar, Wallet Provider/solution, PID Provider and RP Access-CA records to the internal synthetic receiver; PubEAA rejects before submission until its separate 2025/1569 Article 5/Annex III real-actor promotion gate is satisfied. Source/version/role, registration state and submitted/accepted/published transport states remain distinct; no qualification, certification or official dispatch. No wallet/person/credential fields or shared subject key. |
| Common catalogue definition/state and deployment snapshot | `SVC-CATALOG` owns the synthetic projection; definition owners retain their contract/policy authority | the declared `CTR-031` consumers `ADP-REG`, `APP-AND`, `APP-IOS`, `APP-VERIFIER`, `SVC-PID`, `SVC-ATTEST`, `SVC-PREG`, `SVC-RPREG`, `SVC-TRUST`, `SVC-VAL` and `SVC-VERIFIER`, each refreshing use-independently | DEC-022/DEC-030 permit restricted worker ingestion only from allowlisted internal fixtures and authenticated `CTR-040` provider projection. Namespaced generic/age/proof/SCA snapshots use immutable exact JCS and SHA-256 digests bound by the existing signed release manifest; no new catalogue signer or authoritative TS11 source. Missing/stale/unknown/conflicting/rollback input blocks affected policy; no presentation-time resolver fetch. |
| Type-separated generic, PSP and provider status/projection | `SVC-ATTEST` owns generic lifecycle; internal ASPSP fixture owns PSP status; `SVC-PREG` owns provider lifecycle; `SVC-STATUS` owns only admitted publication/read mechanics | Wallet/verifier/validator, `SVC-TRUST` and `SVC-CATALOG` under their exact contracts | DEC-022 generic status is two-bit `VALID`/`INVALID`/`SUSPENDED` with random indices and separate signer/namespace. DEC-030 PSP input remains original signed issuer status; provider state uses its own owner/profile/namespace and authenticated `CTR-040` projection or dedicated `CTR-010` publication. Signed/cacheable input is refreshed independently of use; unknown/stale/wrong-type/owner/rollback rejects. No PSP re-signing or transfer of issuer authority, PID-policy reuse, qualification inference or TS2-receipt-as-status. |
| Generated matching transaction, outcome and replay marker | `ADP-MATCH` owns bounded matching state; `SVC-PID` owns issuance continuation | Issuer transaction and separately authenticated new-proofing entry point only | DEC-030 `synthetic-cross-border-match-v1` uses minimum generated country-pair inputs/provenance. Only exact `MATCH` may continue; `NO_MATCH`, `AMBIGUOUS`, `INSUFFICIENT` block. Raw input deletes at terminal/≤15m and replay marker ≤24h/no backup; no person index, stable subject hash, manual outcome or merge. |
| Browser, combined and named-intermediary session | Wallet owns disclosure authorization/local history; `SVC-VERIFIER` and final RP own their session/result | Separately registered internal synthetic RP/intermediary through `CTR-008`/`CTR-027` and `PKG-RP-SDK` | `synthetic-browser-intermediary-v1` binds ordered PID/membership queries, both actors/purposes, exact claims, origin/audience/nonce/expiry. Intermediary forwards encrypted bytes without decryption or persistence, queue, dead-letter, raw result/consent/handle cache or backup. Crash/uncertain forwarding is terminal; replay and minimal result stay at the final verifier with the inherited 5m session/15m result limits. No partial combined success or issuer/registry phone-home. |
| SCA attestation and transaction-bound authentication session | Separate internal `PKG-TESTKIT` ASPSP issuer/payment-RP peers; wallet owns local factor use/history; `ADP-SCA` owns bounded connector state and `SVC-VERIFIER` validation | Wallet, `PKG-RP-SDK`, synthetic payment RP under `CTR-039`/`CTR-033` | DEC-030 `synthetic-ts12-sca-v1` uses the four pinned TS12 schemas, embedded policy, original signed type-separated PSP status and holder/KB-JWT transaction binding. Connector session ≤5m, raw payload/result ≤15m, replay digest ≤24h, no backup; factor secrets and backend account/payment history are absent. SVC-ATTEST/ADP-SCA never issue as PSP; authentication and simulated PSP acceptance remain separate, with no financial/platform assurance claim. |
| Experimental age proof and profile binding | Wallet owns local witness/prover; `SVC-VAL` owns isolated verification result; shared catalogue owns only versioned metadata | `SVC-VERIFIER` through `CTR-008`/`CTR-027`/`CTR-028`/`CTR-011`; internal synthetic RP | DEC-030 AgeAtLeast18V1 uses only issuer-derived age-only mdoc, exact definition/state/deployment/circuit/session binding and startup circuit hash verification. Witness never leaves wallet; transient proof/result has no backup or reusable proof-digest evidence. Unknown profile is `UNSUPPORTED`; unresolved holder/status is `INDETERMINATE`/overall `NON_PRODUCTION`, never RP business success; parent PoA lifecycle and no raw-attribute fallback remain. |
| User mailbox and provider-notification attempt | `PKG-TESTKIT` owns receiver/viewer; `SVC-WP` owns user lifecycle; `SVC-PREG` owns provider lifecycle and `ADP-PROVIDER-NOTIF` its transport state | Authenticated `APP-SELFCARE`/mailbox viewer via `CTR-015`; separately authorised provider workflow via `CTR-030` | User `synthetic-notification-sink-v1` mailbox and internal TS2 receiver are distinct contracts/records. One-time challenge is 256-bit, ≤5m and run/destination/read-bound; user notice payload ≤24h and receipt metadata ≤30d, no backup. Delivery never changes business authority. No deployed ADP-NOTIF or real e-mail/SMS/push/Commission route is admitted. |

| SYNTHETIC_FULL_V1 domain transition | Producer | Consumers/projections | Existing contract home and boundary |
|---|---|---|---|
| Independent unit activated/held/revoked; W2W attempt accepted/rejected | `SVC-WP` for lifecycle; each wallet for local session/quota/history | Unit-specific `SVC-STATUS`/`APP-SELFCARE` and internal wallet peer | DEC-013 `CTR-001`/`CTR-010`/`CTR-024`; DEC-026 `CTR-008` (FULL Holder Wallet Unit ↔ Verifier Wallet Unit branch) plus the wallet-side signed trust/status reads of `CTR-009`/`CTR-010` for verifier-unit genuineness and status, while `CTR-028` stays a verifier-service/application contract. No shared subject fan-out or SVC-WUS call; synthetic ReaderAuth/status rejection and durable quota advancement precede release, and every attempt is logged only locally. |
| Migration exported/imported/rejected; metadata-only item reissued | Source/destination wallet; each internal issuer for its own transaction | User's destination wallet and local history | DEC-027 `WAL-023`/`ACC-022` defines the wallet-local TS10 package, not a new central event/API; fresh activation and issuer reissuance use their existing `CTR-001`/`CTR-002`/`CTR-026` branches. Wrong password/tamper/replay/oversize/key export fails closed; no partial import is reported as complete and reissuance uses fresh destination activation/keys. |
| Membership offer/immediate/deferred/batch/reissue/revoke transition | `SVC-ATTEST` with isolated synthetic source | Wallet and type-scoped `SVC-STATUS`; catalogue is a use-independent policy input, not a recipient of credential lifecycle payload | DEC-022 `CTR-026`/`CTR-010`/`CTR-031`. Exact branch nonce/WIA/KA/DPoP/proof and idempotency gates apply; expired/cancelled deferred state yields no credential, local deletion does not revoke issuer state and parent PoA events are unchanged. |
| Generated matching result or refusal/new-proofing action | `ADP-MATCH` | `SVC-PID`, separately authenticated new proofing entry point | DEC-030 `synthetic-cross-border-match-v1`, `CTR-032`: only exact `MATCH` permits issuance continuation; `NO_MATCH`, `AMBIGUOUS`, `INSUFFICIENT` block. Raw data deletes at terminal/≤15m, replay marker ≤24h/no backup; no manual outcome/merge or stable person/RP identifier. |
| Provider lifecycle/discovery/status changed; TS2 package attempted/receipted | `SVC-PREG`; `ADP-PROVIDER-NOTIF` for its own attempt | `SVC-TRUST`, `SVC-CATALOG`, dedicated `SVC-STATUS`, `APP-OPERATOR`, internal synthetic TS2 receiver | DEC-030 `CTR-040`/`CTR-010`/`CTR-030`. Per-recipient/version idempotency and least-data projections preserve the semantic owner; submitted/accepted/published/failed are distinct, and a transport receipt cannot advance registration, certification or qualification state. |
| Catalogue definition/state/source version admitted or rejected | `SVC-CATALOG` with internal fixture/source worker and authenticated provider projection | the declared `CTR-031` consumers `ADP-REG`, `APP-AND`, `APP-IOS`, `APP-VERIFIER`, `SVC-PID`, `SVC-ATTEST`, `SVC-PREG`, `SVC-RPREG`, `SVC-TRUST`, `SVC-VAL` and `SVC-VERIFIER` | DEC-022/DEC-030 `CTR-031`/`CTR-040`: exact immutable JCS/digests are bound by the existing release manifest; consumers commit only verified matching snapshots. Stale/unknown/conflicting/rollback fails closed; no new signing authority or user-triggered source fetch. |
| Generic/PSP/provider status refreshed or rejected | Respective semantic owner; `SVC-STATUS` for its own publication/read transition | Wallet/verifier/validator/trust consumers | DEC-022/DEC-030 `CTR-010`/`CTR-028`/`CTR-040`: separate type/owner/key/freshness gates, original signed PSP input and no presentation/use event. Provider withdrawal is not qualification and TS2 receipt is not status. |
| Browser/combined/named-intermediary request authorised, forwarded, verified or failed | Wallet and final `SVC-VERIFIER`/RP; intermediary performs transient forwarding only | Separately registered internal actors and wallet local history | DEC-030 `CTR-008`/`CTR-027`/`CTR-028`: signed actor/request/session bindings, explicit authorization and all-item success required. No intermediary durable event/outbox/inbox, queue or handle retention; uncertain forwarding/crash terminates the request. |
| SCA attestation issued; transaction authorised/verified/rejected | Internal ASPSP fixture via `CTR-039`, wallet and `SVC-VERIFIER`; `ADP-SCA` for connector result only | Internal payment RP/`PKG-RP-SDK`, wallet local TS12 history | DEC-030 `CTR-033`/`CTR-039`: all four schemas, independent factor categories and holder/KB-JWT transaction binding apply. OID4VP authentication result and simulated PSP/payment outcome are separate; no factor-secret or backend payment-history event. |
| Experimental age proof produced/verified/rejected | Local wallet prover; isolated `SVC-VAL` verifier | Final synthetic verifier/RP and local history | DEC-030 `CTR-008`/`CTR-027`/`CTR-028`/`CTR-011`/`CTR-031`: exact profile/circuit/request binding, resource limits and typed findings; no reusable proof digest, raw witness or per-use issuer/status fetch. Unresolved holder/status never becomes business success. |
| User notice delivered/read; provider notice accepted/failed/expired | `PKG-TESTKIT` mailbox; `ADP-PROVIDER-NOTIF` internal receiver route | `SVC-WP`/authenticated self-care for `CTR-015`; `SVC-PREG` for `CTR-030` | DEC-030 keeps distinct user/provider/incident namespaces and receipts. Viewer read is not delivery authority or user comprehension; TS2 receipt is not official publication. Payload/receipt TTL, replay, retry/expiry and no-external-fallback tests apply. |

FULL application-domain state remains synthetic-only, without backup, bounded
by teardown/max30d unless a shorter row/profile limit applies. Provider/catalogue
projections retain exact source/version/freshness and deletion disposition;
retention of release-bound immutable definition bytes does not retain mutable
provider or credential state. Inherited release-history/final-status retention
exceptions apply only to their named artefacts, not all new namespaces.
Intermediary forwarding and local proof/session buffers are explicitly transient;
the general outbox/inbox rule never authorises persistence prohibited by their
contracts. Exact schemas and machine pins are G1 implementation inputs, not a
claim of completed implementation, conformance or real-authority promotion.
