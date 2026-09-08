# Full target deployment architecture

[← Архитектура](README.md) · [Capabilities](capabilities.md) ·
[Interfaces and contracts](interfaces.md) ·
[Components](../components/README.md) ·
[Security and privacy](security-and-privacy.md) ·
[Operations and resilience](../delivery/operations.md) ·
[Work packages](../delivery/work-packages.md) ·
[Decision register](../governance/decision-register.md) ·
[Evidence](../evidence/README.md) · [Controlled baseline](../../baseline/README.md)

Тази страница определя production deployment **shape** за пълната target
architecture. Избраните product families са в
[implementation technology baseline](implementation-technology-stack.md) и
тази страница не ги отменя. Тя не фиксира provider/SKU, регион, physical
topology, capacity, SLO, RTO/RPO, cryptographic suite, protocol version или
exact version/digest locks. Тези стойности се активират само чрез
controlled baseline, Q-16/Q-25 decisions, component manifests и reviewed
deployment profile. Runtime API, event, error и adapter semantics остават
единствено в [contract register](interfaces.md).

Диаграмата и zone inventory по-долу са **full future target**, не active build
graph. Exact active `SYNTHETIC_E2E_V1` overlay е по-тесен: няма `SVC-WUS`,
`SVC-PREG`, `SVC-CATALOG` runtime/source worker, `ADP-MATCH`,
`ADP-RP-REGCERT-CA`, `ADP-QTSP`, `ADP-PROVIDER-NOTIF` или real `ADP-NOTIF`
process/profile, нито `catalog-source-worker`, `trust-fetch-worker` или
`status-fetch-worker`. За тях се изграждат само declared schemas/models и
immediate negative no-route fixtures. Active `SVC-TRUST`/`SVC-STATUS` core
publisher/validator/read paths остават, а lifecycle notice state е единствено
в изолирания `PKG-TESTKIT` `.test` mailbox. Active application execution-unit
SYNTHETIC_E2E_V1 set-ът е exact 17-family inventory от technology baseline-а. Заедно с трите
platform-extension families той образува exact 20-family/21-row release
artefact set; target zone membership не разрешава допълнителен executable unit
или release artefact. SYNTHETIC_FULL_V1 separately admits the DEC-030/DEC-022 internal provider/catalogue/source-worker/matching/SCA and portal/mailbox units, with exact deployment/owner locks before G1; no real external route is implied.

## Active synthetic run transport overlay

Active Compose runtime-ът има един `synthetic-run-transport-v1` edge
за всички exact machine-profile HTTPS authorities под
`bg-open-wallet.test`. Manager-ът генерира immutable CoreDNS zone за
точно 24 lowercase names, всички към един run-scoped edge address,
с TTL30. Zone-ата няма wildcard, delegation или public fallback;
unknown names връщат authoritative `NXDOMAIN`, а activation забранява
по-нататъчна промяна.

`TRANSPORT_TLS` е отделен trust/key domain с един self-signed
P-256/SHA-256 pathLen0 root и един direct edge leaf с exact SAN set,
serverAuth EKU и digitalSignature. Двата са valid exact
run-start→teardown+31d, maximum61d. `OPS-KEYS` ги издава pre-run и
след единствения leaf seal-ва root private operation. Manager-ът
подава exact `transport-root.der` като out-of-band sidecar до bootstrap
JWS; никога не се discover-ва по network. Всеки client първо
верифицира bootstrap-а със своя independent signer-SPKI pin, после
exact DER digest/SPKI/validity/logical-key/purpose/trust-row и тогава
инсталира root-а само за exact run/names.

Pinned Nginx/OpenSSL3 е единствения TCP443 terminator. Той вижда
само mounted public chain и opaque `transport-tls-edge-signer` в отделен
SoftHSM token; narrow persistent ACL е read/
`TLS13_ECDSA_SECP256R1_SHA256`-sign only с `0600` tmpfs PIN secret. Няма
PEM/JKS/PKCS12/env/image/volume/backup/evidence private-key copy. TLS е exact
1.3 с двете AES-GCM suites, ALPN `h2,http/1.1`, PoA=`h2`, zero-RTT
и resumption disabled. Exact SNI съвпада с `:authority`/`Host`, а
upstream-ът е static path+authority route през SPIFFE mTLS без forwarded
identity trust.

В exact teardown edge-ът атомарно премахва всички dynamic routes.
Остават само GET/HEAD за exact final status/trust/time/
certification, release и content-addressed-history bytes; всичко друго
връща fixed `GONE`. Static DNS/TLS plane-ът се пази до exact
teardown+31d; тогава listener/resolver scope спират и edge key-ът се
унищожава. Missing/mismatch на SAN/SNI/root/provider/PIN/token/key/
upstream identity затваря new connection без file/plaintext fallback.

## Production topology

```mermaid
flowchart TB
    subgraph Device["User and verifier device zone"]
        AND[APP-AND]
        IOS[APP-IOS]
        VAPP[APP-VERIFIER]
        DEVICESEC["OS / WSCA / WSCD / reader secure keystore"]
        AND --- DEVICESEC
        IOS --- DEVICESEC
        VAPP --- DEVICESEC
    end

    subgraph Edge["Public edge and application zone"]
        EDGE["OPS-PLATFORM ingress, WAF, L7 limits; external volumetric-DDoS boundary"]
        SELF[APP-SELFCARE]
        VER[SVC-VERIFIER]
        RPSDK[PKG-RP-SDK]
    end

    subgraph Core["Private service data plane"]
        WP[SVC-WP]
        WUS[SVC-WUS]
        PID[SVC-PID]
        ATT[SVC-ATTEST]
        RPREG[SVC-RPREG]
        PREG[SVC-PREG]
        CAT[SVC-CATALOG]
        TRUST[SVC-TRUST]
        STATUS[SVC-STATUS]
        VAL[SVC-VAL]
        INC[SVC-INCIDENT]
    end

    subgraph Integration["Restricted egress and integration zone"]
        ADAPTERS["ADP-* provider-neutral adapters"]
        TRUSTINGEST["SVC-TRUST source-ingestion worker"]
        CATINGEST["SVC-CATALOG source-ingestion worker"]
    end

    subgraph Assurance["Assurance and public-verification zone"]
        TLOG[SVC-TLOG]
        WIT[SVC-WIT]
        EVID[OPS-EVIDENCE]
    end

    subgraph Control["Administrative control plane"]
        IAM[OPS-IAM]
        KEYS[OPS-KEYS]
        OBS[OPS-OBS]
        PLATFORM[OPS-PLATFORM]
    end

    subgraph SupplyChain["Build and release supply-chain zone"]
        SOURCE["Reviewed source, dependency locks and toolchains"]
        BUILD["Isolated CI/build runners"]
        RELEASE["OPS-PLATFORM release controller"]
        ARTEFACT["Immutable signed artefact/release repository"]
        SOURCE --> BUILD --> RELEASE --> ARTEFACT
    end

    External["Authoritative sources, EU systems, CAs, QTSP, SCA, CIRAS, DPA, notification/support providers"]
    Distribution["EXT-DISTRIBUTION mobile/package channels"]

    Device --> EDGE
    EDGE --> Core
    Core --> ADAPTERS
    ADAPTERS --> External
    TRUSTINGEST <--> External
    CATINGEST <--> External
    TRUSTINGEST --> TRUST
    CATINGEST --> CAT
    Core --> Assurance
    Control --> Edge
    Control --> Core
    Control --> Integration
    Control --> Assurance
    Control --> SupplyChain
    RELEASE --> KEYS
    RELEASE --> EVID
    RELEASE --> TLOG
    WIT --> RELEASE
    ARTEFACT --> Distribution --> Device
    TLOG --> WIT
    OBS --> EVID
```

Стрелките са network/trust directions, не API contracts. Всеки concrete flow
трябва да сочи `CTR-*` artefact. `ADP-*` е family label само в диаграмата; всеки
adapter запазва отделния canonical component ID и deployment identity.
`TRUSTINGEST`/`CATINGEST` са отделно deployable елементи на съответния
`SVC-TRUST`/`SVC-CATALOG`, не нови component или contract owners.

## Deployment zones and boundaries

| Zone | Components/elements | Mandatory boundary |
|---|---|---|
| User device | `APP-AND`, `APP-IOS`, OS, WSCD/secure hardware, encrypted local store | Wallet private keys не напускат device boundary. `SYNTHETIC_E2E_V1` допуска explicit user-authorized encrypted local-history export, но няма migration route; `SYNTHETIC_FULL_V1` допълнително допуска encrypted `transactionLog` в exact `synthetic-ts10-migration-v1` по `DEC-027`, metadata/reissue default и explicit non-device-bound full-transfer choice, без private-key/factor export или central history sync. Application update и device-integrity policy са подписани и versioned. |
| Verifier device | `APP-VERIFIER`, reader hardware/OS, optional local cache | Proximity verification и cached trust/status са отделени от central RP telemetry; offline result не се представя като online freshness. |
| Public edge | `OPS-PLATFORM` ingress/WAF/application-layer rate limiting plus a separately contracted external volumetric-DDoS/scrubbing boundary, public routes към `APP-SELFCARE` и разрешени service APIs | Няма direct service/DB exposure; project L7 controls are not claimed as volumetric protection; TLS termination policy, request limits и egress са profile-controlled; payload logging е забранено. |
| Application/API | `APP-SELFCARE`, `SVC-VERIFIER`, static/client assets and RP SDK distribution | Browser session, RP session и workforce session са различни trust domains; frontend няма service credentials или direct DB access. |
| Private core | `SVC-WP`, `SVC-WUS`, `SVC-PID`, `SVC-ATTEST`, `SVC-RPREG`, `SVC-PREG`, egressless validation/store/read units of `SVC-CATALOG` and `SVC-TRUST`, `SVC-STATUS`, `SVC-VAL`, `SVC-INCIDENT` | Default-deny east/west policy, workload identity, explicit service contracts, per-service data ownership and no shared database. |
| Restricted integration | `ADP-REG`, `ADP-IDPROOF`, `ADP-MATCH`, `ADP-RP-ACCESS-CA`, `ADP-RP-REGCERT-CA`, `ADP-QTSP`, `ADP-NOTIF`, `ADP-INCIDENT-NOTIF`, `ADP-PROVIDER-NOTIF`, `ADP-SUPPORT`, `ADP-SCA`; only the source-ingestion workers of `SVC-TRUST` and `SVC-CATALOG` | Egress allowlist and credentials isolated per adapter/ingestion-worker identity, bounded retries/circuit breakers and no fallback that changes legal/trust semantics. Core read/admin workloads cannot inherit these egress identities. |
| Build and release supply chain | `OPS-PLATFORM` `ELM-OPS-PLATFORM-005`, isolated build runners, immutable signed artefact/release repository and controlled source/dependency/toolchain inputs | Reproducible build, dependency lock, SBOM/licence/provenance, four-eyes signing/promotion, `OPS-EVIDENCE` record and exact-manifest `CTR-013` inclusion/checkpoint/witness gate precede distribution. CI has no production runtime or signing-key custody. |
| Build-time/shared packages | `PKG-CONTRACTS`, `PKG-TESTKIT`, `PKG-POLICY`, `PKG-RP-SDK` | Libraries are digest-pinned inputs. `PKG-TESTKIT` additionally owns isolated manifest-selected runtime fixtures: `SYNTHETIC_E2E_V1` includes its `.test` mailbox; `SYNTHETIC_FULL_V1` adds the receiver/viewer and exact internal TS2/PSP/provider peers under their accepted scoped contracts. These fixtures have separate identities/state and remain excluded from production; RP SDK executes inside the approved RP/application boundary. |
| Data | Per-component databases, queues/outboxes, encrypted object stores and caches operated through `OPS-PLATFORM`/`OPS-KEYS` | No shared schema, no natural-person identifier as cross-service key, encryption and backup policy by data class, audited privileged access. |
| Administrative control | `OPS-IAM`, `OPS-KEYS`, `OPS-PLATFORM`; `SYNTHETIC_FULL_V1` adds `APP-OPERATOR`; controlled policy artefacts from `PKG-POLICY` | Separate workforce/workload identities, PAM, four-eyes for privileged changes, short-lived credentials and no hidden support override. FULL Operator Portal has five isolated modules, distinct audiences/sessions/data and OPS-IAM authentication; REGISTRAR grants registrar scope only, maps to exactly one approval side and cannot bypass distinct MAKER/CHECKER principals and keys. |
| Observability and security | `OPS-OBS` | Telemetry allowlists, separate immutable security audit, no credential/presentation/disclosure-authorization payload and controlled SIEM/SOC export. |
| Evidence and public verification | `OPS-EVIDENCE`, `SVC-TLOG`, `SVC-WIT` | Evidence store access is separate from runtime administration; public commitments contain only approved data; witness diversity is governed independently. |
| Recovery | Isolated backup vault, clean-room restore and secondary failure domain under `OPS-PLATFORM`, `OPS-KEYS`, `OPS-EVIDENCE` | Separate credentials, immutable/digest-bound backups, key-aware restore and no central backup of wallet private keys. |

## Control plane and data plane

The **data plane** executes wallet, issuance, presentation, validation, status,
notification and incident transactions. It consumes immutable/versioned policy
artefacts but cannot modify its own trust roots, release allowlist, retention
schedule or authorization model.

The **control plane** performs deployment, configuration, policy promotion,
identity/role administration, key lifecycle, audit review and incident
containment. It MUST:

- authenticate workforce and workload identities through `OPS-IAM`;
- resolve secret/key references through `OPS-KEYS`, never through plaintext
  deployment variables;
- enforce reviewed change, four-eyes and break-glass records for privileged
  operations;
- publish deployment/configuration provenance to `OPS-EVIDENCE`;
- bind every release candidate to source, dependency/toolchain locks, SBOM,
  licence inventory, provenance and binary digests, then complete the
  `CTR-013` release-transparency gate before distribution;
- use the same public/internal contracts and audit policy as automated callers;
- never read wallet credential contents or create an operator issuance/signing
  bypass.

`APP-SELFCARE` is a user-facing portal, not an administrative back door.
In `SYNTHETIC_E2E_V1`, workforce consoles or GitOps controllers are logical control-plane elements
owned by `OPS-PLATFORM`/`OPS-IAM`. `SYNTHETIC_FULL_V1` adds the separate `APP-OPERATOR` component under WP-80 for its five isolated incident/audit/RP-registrar/provider-registrar/privileged-approval modules.
It shares only OPS-IAM authentication, with per-module identities/sessions/data and exact role/approval bindings; no shared business store, superadmin or store console is admitted. Real registrar/authority promotion remains separate.

The `OPS-PLATFORM` release controller orchestrates, but does not collapse, the
build runner, `OPS-KEYS`, `OPS-EVIDENCE`, `SVC-TLOG`/`SVC-WIT`, artefact
repository and external distribution trust boundaries. A CI success or stored
binary alone is not a releasable candidate.

## Availability, scaling and disaster recovery

Production profiles MUST define, per component:

1. availability class and failure-domain placement;
2. horizontal/vertical scaling signal and safe maximum concurrency;
3. overload, rate-limit and dependency-outage behavior;
4. state store replication, backup class, RPO/RTO and restore ordering;
5. key replication/recovery method and prohibited plaintext recovery paths;
6. queue/outbox recovery, replay window and idempotency horizon;
7. maintenance, schema migration, compatible rollback and blocked-version rule;
8. degraded-mode behavior with an accurate user/operator indication.

Stateless read services such as trust/status validation may be replicated and
cached only within their freshness contract. Stateful authorities use a single
logical write owner per aggregate and quorum/leader behavior documented in the
component deployment profile. Multi-region active/active is not assumed: it is
permitted only after conflict, key, ordering, status-freshness and legal data
location semantics are proven.

Recovery order is dependency-driven:

```mermaid
flowchart LR
    IAM["IAM, keys and trust roots"] --> Data["Authoritative component stores"]
    Data --> Core["Core write services"]
    Core --> Read["Active signed status/trust artefacts"]
    Core --> Validate["Transient authenticated validation API/result"]
    Read --> Edge["Public APIs and user applications"]
    Validate --> Edge
    Core --> Async["Queues, notifications and incident workflows"]
    Async --> Evidence["Audit and evidence reconciliation"]
```

Active validation policy is exact unsigned compiled/embedded release input and
its digest is bound by the signed release manifest. `SVC-VAL` returns only a
transient authenticated, request-bound `CTR-011` report; there is no signed
validation-policy/report projection, cache or policy signer. `SVC-CATALOG`
runtime/projection is absent from SYNTHETIC_E2E_V1 recovery ordering. FULL restores/rebuilds its synthetic catalogue/provider projection only from exact release-bound snapshots and authoritative synthetic owners before dependent reads; no application-domain backup or stale/withdrawn-state resurrection is admitted.

Restore does not silently declare interrupted issuance, QES, notification or
incident workflows successful. Reconciliation follows the owning aggregate and
canonical contract state machine; exact event/data rules are in
[Data and events](data-and-events.md).

## Stateful platform elements

Точните product families са избрани в [implementation technology
baseline-а](implementation-technology-stack.md). Тази страница описва
deployment границите и не превръща общата платформа в shared
business owner. Adopted allocation-ът е:

- one authoritative database/schema boundary per stateful component;
- recomputable cache с explicit TTL/freshness остава in-process, HTTP или
  PostgreSQL-backed; отделен Redis/Valkey product не е в baseline-а;
- PostgreSQL-backed durable job tables и transactional outbox/inbox за
  cross-component workflows; отделен broker/workflow runtime изисква ADR;
- append-only security audit store owned by `OPS-OBS`;
- immutable, digest-addressed evidence/object store owned by `OPS-EVIDENCE`;
- immutable, digest-addressed signed artefact and release-manifest repository
  owned by the `OPS-PLATFORM` release controller;
- append-only transparency/checkpoint stores for `SVC-TLOG`/`SVC-WIT`;
- backup vault and clean-room restore environment;
- schema migration runner bound to the exact release and component identity.

A database, job table or cache is not a cross-service integration API.
Consumers use reviewed contracts; direct DB reads and shared tables are
forbidden.

## Device and application distribution

Android/iOS release channels are external trust dependencies even when the
source and build pipeline are project-controlled. A production release profile
must bind:

- exact source, dependency lock, SBOM, provenance and binary digest;
- Android/iOS code-signing identity, provisioning/profile binding, App Store
  submission/review/delivery receipts and protected approval path;
- supported/minimum/blocked versions and schema/key compatibility;
- staged rollout, emergency stop, rollback and user-visible remediation;
- wallet-side verification of server trust/configuration and release policy;
- independent evidence for Android and the bounded iOS reproducibility claim;
- verifier application/SDK compatibility and deprecation window.

The mandatory route is reviewed source and pinned dependencies/toolchain →
isolated build runner → `OPS-PLATFORM` release controller → approved signing in
`OPS-KEYS` → immutable evidence plus `SVC-TLOG`/`SVC-WIT` verification → signed
artefact repository → external distribution channel. Promotion stops on any
digest, provenance, signing, inclusion/checkpoint, witness or channel mismatch.

Push delivery is supplementary. Revocation, status and recovery semantics never
depend exclusively on an unavailable or revoked Wallet Unit.

## Network, identity and key controls

- Public ingress is explicit and least-privileged; internal service endpoints
  are not internet-routable by default.
- East/west traffic uses workload identity and the protocol controls selected
  by the conformance profile; a network location is not authorization.
- Each adapter has an independent egress policy, provider credential set,
  circuit breaker and audit scope.
- Real-authority promotion alone admits external `SVC-TRUST`/`SVC-CATALOG` sources;
  their external-ingestion workers are absent from both synthetic profiles. FULL DEC-022/DEC-030 deploys only an isolated internal-fixture catalogue worker,
  with exact allowlisted `.test` source/digest and authenticated provider projection. Validator, archive, admin and read workloads
  have no direct authoritative-source route or source credentials.
- Administrative access uses a separate identity/approval plane and controlled
  session recording without business payload.
- Service, issuer, CA, trust, release, transparency and TLS keys have distinct
  policies, identities and rotation/revocation evidence.
- DNS, time, certificate, container/package registry and mobile-store
  dependencies are declared in component manifests and failure models.

The exact cryptographic profile and HTTP/event rules are not repeated here; see
[conformance profile](../../baseline/conformance-profile.md),
[interfaces](interfaces.md) and [key management](security-and-privacy.md#управление-на-ключове).

## Observability, incident and evidence paths

Runtime telemetry flows to `OPS-OBS` under a per-component field allowlist.
Security-relevant actions also produce a protected audit record; an operational
log is not a substitute. `SVC-INCIDENT` consumes only the alert/evidence
references required for triage and orchestration, then uses the dedicated
notification adapter. Immutable test/release/recovery evidence is written to
`OPS-EVIDENCE` with digest, environment, build and timestamp provenance.

The following separations are mandatory:

- telemetry versus local wallet transaction history;
- runtime operator versus security-audit/evidence reviewer;
- incident business decision versus notification transport;
- release evidence versus mutable CI dashboard;
- public transparency proof versus protected incident/evidence content.

Retention and payload prohibitions remain canonical in
[security/privacy](security-and-privacy.md) and
[operations](../delivery/operations.md).

## Required component deployment specification

`SYNTHETIC_E2E_V1` machine profile-ът фиксира exact 38 component ID/path/activation rows; `SYNTHETIC_FULL_V1` delta-ът фиксира 39 total / 35 active / 4 inactive. Всеки
избран path има exactly one tracked regular `COMPONENT.yaml`: в `SYNTHETIC_E2E_V1` 29 active manifest-а
декларират exact `SYNTHETIC_E2E_V1` overlay и поне един native lock, а 9
inactive manifest-а имат празни overlay/lock списъци и не създават executable unit. В FULL всичките 39 manifests имат `profile_id=synthetic-full-v1`: 35 active с exact `[SYNTHETIC_FULL_V1]` и поне един native lock, 4 inactive с празни overlay/lock списъци.
Всеки файл е exact RFC 8785 JCS JSON в YAML 1.2 JSON subset и се валидира
от общия tracked Draft 2020-12 schema; schema + всичките 38 `SYNTHETIC_E2E_V1` manifest-а са
release-index rows. FULL компонентният набор е 39 по [delta profile](../../baseline/test-profiles/synthetic-full-v1.yaml), независимо от UI/final evidence-index exemption. `APP-OPERATOR` is added active; `ADP-MATCH`, `ADP-PROVIDER-NOTIF`, `ADP-SCA`, `SVC-CATALOG` and `SVC-PREG` change to active; `ADP-RP-REGCERT-CA`, `ADP-QTSP`, `ADP-NOTIF` and `SVC-WUS` stay inactive. Unknown/missing/duplicate/non-JCS/mixed-profile manifest, schema или
activation drift reject-ва. Всеки active component repository dossier и
deployment profile декларира:

| Area | Required content |
|---|---|
| Activation | exact registry component ID/path, profile ID, execution overlay and active/inactive equality |
| Identity | component ID, accountable owner, runtime/service account, privileged roles and approval group |
| Artefact | immutable image/binary/chart/module digest, source/provenance/SBOM, supported compatibility range and exact `implementation_locks` path/kind rows for every consumed native lock |
| Network | public/internal ports, callers, consumers, ingress/egress allowlists, DNS and certificate dependencies |
| Compute | resource requests/limits, concurrency, scaling signal, disruption budget and availability class |
| State | authoritative stores, schemas, queues/outboxes, caches, migrations, backup and restore order |
| Keys/secrets | key/secret references, custody, rotation/revocation, ceremony and failure behavior |
| Resilience | health/readiness/startup semantics, dependency timeout, retry/circuit breaker, degraded mode, RTO/RPO |
| Telemetry | metric/log/trace/audit allowlists, classification, sampling prohibition and alert owner |
| Security/privacy | network policies, sandbox/hardening, data location, retention, DPIA/threat references |
| Verification | bootstrap/deploy/rollback/restore/security commands and immutable evidence outputs |

Exact numeric targets live in the approved operational/deployment profile, not
in this architecture page. Pilot targets in
[operations](../delivery/operations.md) must not be promoted implicitly to
production commitments.
