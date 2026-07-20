# Full target capability map

[← Архитектура](README.md) · [Requirements](../requirements/README.md) ·
[Journeys](journeys.md) · [Interfaces and contracts](interfaces.md) ·
[Components](../components/README.md) ·
[Security and privacy](security-and-privacy.md) ·
[Decision register](../governance/decision-register.md) ·
[Delivery](../delivery/README.md) · [Evidence](../evidence/README.md) ·
[Controlled baseline](../../baseline/README.md)

Тази страница описва **пълната целева EUDI Wallet екосистема**, а не само
текущия pilot release profile. Capability в този каталог не е твърдение, че
функцията е имплементирана, разрешена за production или правно приложима към
конкретен actor. Exact source, requirement wording, protocol profile, contract
semantics, acceptance oracle и evidence status остават единствено в
[controlled requirements](../requirements/README.md),
[baseline](../../baseline/README.md), [contracts](interfaces.md),
[acceptance catalog](../requirements/acceptance-criteria.md) и
[traceability registry](../evidence/README.md).

## Scope profiles

| Profile | Значение |
|---|---|
| `CORE` | Част от пълната target architecture и задължителна за съответния full-solution actor. Release profile може временно да я държи disabled само чрез видим gate. |
| `CONDITIONAL` | Архитектурно поддържана capability, която се активира само при одобрен sector, actor, rulebook, contract или applicability decision. |
| `FUTURE` | Запазена и изолирана extension boundary; не е dependency на core flows и няма implicit implementation commitment. |

Първият ID в `Owner / collaborators` е accountable design owner. Следващите
ID са задължителни collaborators, а не втори source of truth. `OPEN` означава,
че липсва atomic controlled requirement, contract или acceptance mapping; то
не разрешава implementation по предположение.

## Capability landscape

```mermaid
flowchart TB
    Device["Wallet clients and secure device"] --> Identity["Identity, PID and attestations"]
    Device --> Use["Presentation, verifier, privacy and signing"]
    Identity --> Trust["Registration, catalogues, trust and status"]
    Use --> Trust
    Identity --> Operations["Lifecycle, notifications and incidents"]
    Use --> Operations
    Platform["Platform, IAM, keys and observability"] --> Identity
    Platform --> Use
    Platform --> Trust
    Platform --> Operations
    Assurance["Contracts, conformance and evidence"] --> Platform
```

## Controlled capability catalog

| ID | Capability | Profile | Owner / collaborators | Existing controlled references or required decomposition |
|---|---|---|---|---|
| <a id="cap-001"></a>`CAP-001` | Signed wallet distribution, installation, integrity, update, blocked-version and compatible rollback | `CORE` | `APP-AND`; `APP-IOS`; `OPS-PLATFORM`; `OPS-KEYS`; `OPS-EVIDENCE` | `SUP-001`, `OPS-001`, `J-10`, `ACC-014`, `ACC-043`, `CTR-021`; OPEN: distribution-channel and mobile-store child controls. |
| <a id="cap-002"></a>`CAP-002` | Wallet Instance installation, Wallet Unit activation and WIA/KA issuance | `CORE` | `SVC-WP`; `SVC-WUS`; `APP-AND`; `APP-IOS` | `WAL-001`, `WAL-002`, `SRV-004`, `SRV-020`, `SRV-023`, `J-01`, `ACC-001`, `ACC-056`, `CTR-001`, `CTR-025`; `SVC-WP` remains authoritative and optional WUS/degraded delegation remains gated. |
| <a id="cap-003"></a>`CAP-003` | Wallet-user account, alias, independent authentication, self-service, lost-unit hold/revocation, status, independent notice and recovery | `CORE` | `SVC-WP`; `APP-SELFCARE`; `SVC-STATUS`; `ADP-NOTIF`; optional `SVC-WUS` executor | `WAL-010`, `SRV-005`, `SRV-017`, `SRV-029`, `J-07`, `J-21`, `ACC-008`, `ACC-044`, `ACC-055`, `CTR-010`, `CTR-015`, `CTR-024`; the core lost-unit path does not depend on enabling multiple simultaneous units or `SVC-WUS`. Wallet-user identity is separate from `OPS-IAM`; preferences may change the lawful independent notice route but cannot suppress the revoked-unit notice. |
| <a id="cap-004"></a>`CAP-004` | Device secure area, keystore abstraction, key generation, binding and non-export | `CORE` | `APP-AND`; `APP-IOS`; `SVC-WP`; `SVC-WUS` | `WAL-001`, `WAL-002`, `ACC-001`, `ACC-038`, `CTR-001`; backend `OPS-KEYS` is not evidence for the wallet WSCD boundary. |
| <a id="cap-005"></a>`CAP-005` | Multiple Wallet Unit entitlement, complete unit inventory, cross-unit independence and replacement relations | `CORE` | `SVC-WP`; `SVC-WUS`; `APP-SELFCARE` | Conditional multi-unit slices of `WAL-010`, `SRV-029`, `J-07`, `J-09`, `J-21`, `ACC-008`, `ACC-055`, `CTR-024`, `CTR-025`; Q-13 gates simultaneous valid units, entitlement and replacement. Core lost-unit hold/revocation, status and independent notice remain enabled in `CAP-003`. |
| <a id="cap-006"></a>`CAP-006` | LoA High identity proofing, identification, delivery and remediation route | `CORE` | `SVC-PID`; `ADP-IDPROOF`; `APP-AND`; `APP-IOS` | `WAL-017`, `SRV-001`, `SRV-026`, `J-02`, `ACC-002`, `ACC-016`, `ACC-059`, `CTR-004`, `CTR-029`; route-specific negative and assisted-remediation matrix remains profile-gated. |
| <a id="cap-007"></a>`CAP-007` | National and cross-border identity matching with ambiguity handling | `CONDITIONAL` | `ADP-MATCH`; `SVC-PID`; `ADP-REG` | `SRV-027`, `J-19`, `ACC-054`, `CTR-032`; Q-05/Law-EU-008 applicability and source/evidence mapping remain OPEN. |
| <a id="cap-008"></a>`CAP-008` | Canonical PID mapping, issuance in required formats and idempotent delivery | `CORE` | `SVC-PID`; `ADP-REG`; `APP-AND`; `APP-IOS` | `WAL-003`, `SRV-001`–`SRV-003`, `J-02`, `ACC-002`, `CTR-002`–`CTR-004`. |
| <a id="cap-009"></a>`CAP-009` | PID activation, validity, revocation, ordinary reissuance and status chaining | `CORE` | `SVC-PID`; `SVC-STATUS`; `APP-AND`; `APP-IOS` | `WAL-017`, `SRV-003`, `SRV-016`, `SRV-020`, `J-02`, `ACC-002`, `ACC-016`, `ACC-030`, `ACC-039`, `CTR-010`; ordinary reissuance reuses the full issuance gates, while migration remains `CAP-030`. |
| <a id="cap-010"></a>`CAP-010` | Receive, validate, store, display and manage EAA/QEAA/PuB-EAA credentials | `CORE` | `APP-AND`; `APP-IOS`; `SVC-CATALOG`; `SVC-TRUST`; `SVC-STATUS` | `WAL-003`, `WAL-016`, `WAL-025`, `WAL-034`, `J-14`, `ACC-024`, `ACC-030`, `ACC-032`, `ACC-046`, `CTR-026`, `CTR-039`; internal and external issuer profiles remain type-separated. |
| <a id="cap-011"></a>`CAP-011` | Operate rulebook-driven non-qualified, public-source and qualified Attestation Provider roles | `CONDITIONAL` | `SVC-ATTEST`; `ADP-REG`; `SVC-STATUS` | `WAL-034`, `SRV-021`, `J-14`, `ACC-046`, `CTR-026`; actor/applicability, qualification and evidence mappings remain OPEN. No generic-attestation transparency event is implied. |
| <a id="cap-012"></a>`CAP-012` | Generic credential offer, authorization, issuance, deferred delivery and wallet notification modes | `CORE` | `SVC-PID`; `SVC-ATTEST`; `APP-AND`; `APP-IOS`; `PKG-CONTRACTS` | `SRV-003`, `SRV-021`, `WAL-034`, `J-02`, `J-14`, `ACC-002`, `ACC-046`, `CTR-026`, `CTR-039`; project-operated and external issuer contracts are distinct and profile-specific. |
| <a id="cap-013"></a>`CAP-013` | Non-PID attestation user-triggered, issuer-triggered, batch and policy-triggered reissuance | `CONDITIONAL` | `SVC-ATTEST`; `SVC-CATALOG`; `APP-AND`; `APP-IOS` | `WAL-034`, `SRV-021`, `J-14`, `ACC-046`, `CTR-026`; generic-attestation reissuance is distinct from core PID `CAP-009` and migration-driven `CAP-030`, and remains gated by the selected domain rulebook/trigger policy. |
| <a id="cap-014"></a>`CAP-014` | Local PID/attestation deletion and deletion history without false issuer revocation | `CORE` | `APP-AND`; `APP-IOS` | `WAL-034`, `ACC-046` plus local-history/credential-lifecycle model; OPEN: dedicated journey and device-local deletion oracle. |
| <a id="cap-015"></a>`CAP-015` | Generic credential revocation, suspension where defined, status publication and checking | `CORE` | `SVC-STATUS`; `SVC-PID`; `SVC-ATTEST`; `APP-AND`; `APP-IOS` | `WAL-034`, `SRV-010`, `SRV-016`, `SRV-020`, `SRV-021`, `ACC-030`, `ACC-032`, `ACC-039`, `ACC-046`, `CTR-010`, `CTR-026`; OPEN: issuer-specific child controls. |
| <a id="cap-016"></a>`CAP-016` | Remote presentation through pinned OpenID4VP/ISO profile | `CORE` | `APP-AND`; `APP-IOS`; `SVC-VERIFIER`; `PKG-RP-SDK` | `WAL-004`–`WAL-008`, `J-03`, `ACC-003`–`ACC-005`, `ACC-036`, `CTR-008`. |
| <a id="cap-017"></a>`CAP-017` | Browser Digital Credentials API mediation and cross-device hand-off | `CORE` | `APP-AND`; `APP-IOS`; `SVC-VERIFIER`; `PKG-RP-SDK` | `WAL-029`, `J-15`, `ACC-048`, `CTR-008`, `CTR-027`; immutable DC API profile and negative external suite remain OPEN. |
| <a id="cap-018"></a>`CAP-018` | Proximity/offline presentation, reader authentication and freshness policy | `CORE` | `APP-AND`; `APP-IOS`; `APP-VERIFIER`; `SVC-VERIFIER`; `PKG-RP-SDK` | `WAL-004`, `SRV-022`, `J-04`, `J-16`, `ACC-006`, `ACC-007`, `ACC-036`, `ACC-047`, `CTR-008`, `CTR-027`, `CTR-028`; OPEN: device/reader profile. |
| <a id="cap-019"></a>`CAP-019` | Reference verifier backend, RP application and reusable RP SDK | `CORE` | `SVC-VERIFIER`; `APP-VERIFIER`; `PKG-RP-SDK` | `SRV-022`, `J-16`, `ACC-003`–`ACC-007`, `ACC-032`, `ACC-036`, `ACC-047`, `CTR-008`, `CTR-027`, `CTR-028`; OPEN: production deployment evidence. |
| <a id="cap-020"></a>`CAP-020` | RP registration, intended-use governance, access/registration certificates, lifecycle and registered alternative-access route | `CORE` | `SVC-RPREG`; `ADP-RP-ACCESS-CA`; `ADP-RP-REGCERT-CA` | `WAL-005`, `WAL-008`, `WAL-026`, `SRV-007`, `SRV-008`, `ACC-003`–`ACC-005`, `ACC-020`, `ACC-025`, `ACC-040`, `CTR-005`–`CTR-007`; TS7 erasure remains solely in `CAP-027`, while ecosystem-provider registration in `SVC-PREG` remains a separate `CAP-039` boundary. |
| <a id="cap-021"></a>`CAP-021` | Relying-party intermediary identification, authorization and presentation routing | `CORE` | `SVC-VERIFIER`; `APP-VERIFIER`; `PKG-RP-SDK`; `SVC-RPREG` | `WAL-030`, `J-15`, `ACC-048`, `CTR-008`, `CTR-027`; suspicious/unlawful RP reporting remains solely in `CAP-028`; OPEN: intermediary-chain profile pin. |
| <a id="cap-022"></a>`CAP-022` | Combined presentation across multiple PIDs/attestations and issuers | `CORE` | `APP-AND`; `APP-IOS`; `SVC-VERIFIER`; `PKG-RP-SDK` | `WAL-030`, `J-15`, `ACC-048`, `CTR-008`, `CTR-027`; OPEN: exact combined-presentation profile pin. |
| <a id="cap-023"></a>`CAP-023` | RP authentication, intended-use enforcement, minimisation, consent and anti-overasking | `CORE` | `APP-AND`; `APP-IOS`; `SVC-VERIFIER`; `SVC-RPREG`; `PKG-POLICY` | `WAL-005`, `WAL-006`, `WAL-008`, `J-03`, `ACC-003`–`ACC-005`, `CTR-008`. |
| <a id="cap-024"></a>`CAP-024` | RP-specific pseudonym generation, selection, presentation and deletion | `CORE` | `APP-AND`; `APP-IOS`; `SVC-VERIFIER`; `PKG-RP-SDK` | `WAL-007`, `J-05`, `ACC-027`, `CTR-008`; OPEN: deletion child control and RP SDK oracle. |
| <a id="cap-025"></a>`CAP-025` | Embedded disclosure-policy acquisition, evaluation and user decision | `CORE` | `APP-AND`; `APP-IOS`; `SVC-CATALOG`; `SVC-VERIFIER`; `PKG-POLICY` | `WAL-025`, `ACC-024`, `CTR-008`; OPEN: catalogue-to-wallet policy contract. |
| <a id="cap-026"></a>`CAP-026` | Local transaction dashboard, integrity, export, user deletion and recovery | `CORE` | `APP-AND`; `APP-IOS` | `WAL-009`, `WAL-019`, `ACC-018`, `ACC-028`; exact record semantics stay in security/privacy and TS10 profile. |
| <a id="cap-027"></a>`CAP-027` | TS7 RP data-erasure request and evidence-bounded external hand-off | `CORE` | `APP-AND`; `APP-IOS`; `SVC-RPREG` | `WAL-028`, `J-08`, `ACC-045`, `CTR-023`. |
| <a id="cap-028"></a>`CAP-028` | TS8 suspicious/unlawful RP report to competent DPA | `CORE` | `APP-AND`; `APP-IOS`; `SVC-RPREG` | `WAL-020`, `J-13`, `ACC-023`, `CTR-017`. |
| <a id="cap-029"></a>`CAP-029` | Wallet-to-wallet holder/verifier interaction | `CONDITIONAL` | `APP-AND`; `APP-IOS`; `SVC-VERIFIER`; `SVC-STATUS`; `SVC-TRUST` | `WAL-018`, `J-11`, `ACC-017`; OPEN: dedicated contract and genuine verifier-unit behavior after Q-26/DEC-026. Generic `SVC-WUS` retry/migration and `APP-VERIFIER` fixture capabilities are not W2W implementations. |
| <a id="cap-030"></a>`CAP-030` | Data portability, download, migration, import and policy-driven reissuance | `CORE` | `APP-AND`; `APP-IOS`; `SVC-WP`; `SVC-WUS`; `SVC-PID`; `SVC-ATTEST` | `WAL-023`, `J-12`, `ACC-022`; OPEN: dedicated import/export contract after Q-27/DEC-027. |
| <a id="cap-031"></a>`CAP-031` | Zero-knowledge proof generation, presentation and verification | `CONDITIONAL` | `APP-AND`; `APP-IOS`; `SVC-VERIFIER`; `SVC-ATTEST`; `PKG-TESTKIT` | `WAL-031`, `J-24`, `ACC-049`; OPEN: approved TS4/TS13/TS14 or successor profile, dedicated contract, threat/privacy review and external conformance suite. |
| <a id="cap-032"></a>`CAP-032` | Natural-person representation and conditional legal-entity mandate presentation | `CONDITIONAL` | `APP-AND`; `APP-IOS`; `SVC-ATTEST`; `SVC-VERIFIER`; `SVC-CATALOG` | `WAL-033`, `J-23`, `ACC-051`; observed ARF coverage is limited to natural-person representation. Legal-entity mandates need a national/rulebook gate; a legal-person Wallet Unit/business wallet is outside this personal-wallet target and requires a separate future baseline. |
| <a id="cap-033"></a>`CAP-033` | TS12 SCA Attestation issuance integration, OID4VP Strong Customer Authentication and transaction binding | `CONDITIONAL` | `ADP-SCA`; `APP-AND`; `APP-IOS`; `SVC-VERIFIER`; `PKG-RP-SDK`; `PKG-CONTRACTS` | `WAL-032`, `SRV-031`, `J-17`, `ACC-050`, `CTR-008`, `CTR-027`, `CTR-033`, `CTR-039`; an external ASPSP/PSP Attestation Provider issues the SCA Attestation and the wallet presents it through OID4VP/HAIP. The specific SCA Attestation Rulebook/provider/legal actors remain OPEN; neither `SVC-ATTEST` nor `ADP-SCA` is inferred to be that issuer. |
| <a id="cap-034"></a>`CAP-034` | QES provider discovery, neutral explicit selection, enrollment, certificate/credential lifecycle and free-use entitlement | `CORE` | `ADP-QTSP`; `APP-AND`; `APP-IOS`; `SVC-WP` | Active V1 keeps the capability disabled. Future V1-B requires at least two independently accepted external providers under equal admission criteria, no privileged/preselected provider and provider-specific enrollment; `WAL-011`, `WAL-021`, `J-06`, `ACC-009`, `ACC-034`, `CTR-012`; governing Q-11/Q-13/Q-18 decisions remain authoritative. |
| <a id="cap-035"></a>`CAP-035` | Transaction-bound qualified signature or seal authorisation, WYSIWYS, creation and result confirmation | `CORE` | `ADP-QTSP`; `APP-AND`; `APP-IOS`; `SVC-VAL` | Natural-person QES: `WAL-011`, `WAL-012`, `WAL-027`, `J-06`, `ACC-009`, `ACC-010`, `ACC-037`, `ACC-038`; separate conditional legal-entity seal: `WAL-035`, `J-25`, `ACC-060`; shared typed boundary `CTR-012`. Signature and seal credentials/keys/legal effects are never conflated; optional typed transparency is owned by `CAP-050`. |
| <a id="cap-036"></a>`CAP-036` | Machine-readable PID, attestation, wallet-evidence and signature validation | `CORE` | `SVC-VAL`; `SVC-TRUST`; `SVC-STATUS`; `SVC-WP` | `SRV-006`, `SRV-011`, `ACC-009`, `ACC-032`, `CTR-011`; OPEN: separate policy child controls for every validation scope. |
| <a id="cap-037"></a>`CAP-037` | Trusted time and qualified timestamp acquisition/validation | `CORE` | `SVC-VAL`; `ADP-QTSP`; `OPS-PLATFORM`; `OPS-EVIDENCE` | Partial: `SRV-011`, `ACC-009`, `ACC-043`, `CTR-011`, `CTR-012`; OPEN: source/profile, failure behavior and qualified-timestamp contract. |
| <a id="cap-038"></a>`CAP-038` | Long-term qualified signature/seal preservation through an external qualified service | `CONDITIONAL` | `SVC-VAL`; `ADP-QTSP`; `OPS-EVIDENCE` | `SRV-032`, `J-26`, `ACC-061`, `CTR-041`; provider qualification, lawful retention, exact standards profile and independent validation remain gated. `OPS-EVIDENCE` is not itself a qualified preservation service. |
| <a id="cap-039"></a>`CAP-039` | TS2 allowlisted provider registration notification, publication and lifecycle synchronisation | `CORE` | `SVC-PREG`; `ADP-PROVIDER-NOTIF`; `SVC-TRUST` | `SRV-024`, `J-18`, `ACC-052`, `CTR-030`, `CTR-040`; PubEAA is gated by 2025/1569 Article 5/Annex III, while QTSP/QEAA/non-qualified-EAA trust/supervision routes remain explicitly outside TS2. Actor allocation, TS2 pin and authority evidence remain OPEN. |
| <a id="cap-040"></a>`CAP-040` | TS11 attribute and attestation-rulebook catalogue ingestion, validation and publication/cache | `CORE` | `SVC-CATALOG`; `SVC-PREG`; `ADP-REG`; `SVC-TRUST` | `SRV-025`, `J-18`, `ACC-053`, `CTR-031`; TS11/OOTS/ETSI profile and authoritative-owner mapping remain OPEN. |
| <a id="cap-041"></a>`CAP-041` | Trust-list, provider, certificate and scheme trust ingestion/publication | `CORE` | `SVC-TRUST`; `SVC-PREG`; `SVC-CATALOG` | `SRV-009`, `ACC-032`, `CTR-009`, `CTR-040`; provider discovery and trust-list/qualification semantics remain separate, without assuming Commission duties. |
| <a id="cap-042"></a>`CAP-042` | Privacy-preserving PID, attestation, Wallet Unit and provider status | `CORE` | `SVC-STATUS`; `SVC-PID`; `SVC-ATTEST`; `SVC-WP`; `SVC-WUS`; `SVC-PREG` | `SRV-010`, `SRV-016`, `SRV-020`, `SRV-024`, `ACC-030`, `ACC-032`, `ACC-039`, `ACC-052`, `CTR-010`, `CTR-040`; `SVC-WP` owns Wallet Unit lifecycle and `SVC-PREG` owns provider lifecycle, while `SVC-STATUS` publishes type-separated privacy-preserving projections. Core release enables only Wallet Unit and PID status; generic attestation and provider-status child profiles remain conditional until their actor/type contracts are approved. |
| <a id="cap-043"></a>`CAP-043` | Wallet Trust Mark and bounded certification-status presentation | `CORE` | `APP-AND`; `APP-IOS`; `SVC-TRUST`; `OPS-EVIDENCE` | `WAL-022`, `ACC-021`; OPEN: exact TS1/status contract and certification-source integration. |
| <a id="cap-044"></a>`CAP-044` | Mandatory lifecycle/security notice, optional consented QES channel, retry and delivery evidence | `CORE` | `ADP-NOTIF`; `SVC-WP`; `APP-AND`; `APP-IOS` | `WAL-015`, `SRV-017`, `ACC-031`, `ACC-044`, `CTR-015`; the revoked-unit notice retains at least one lawful independent route and cannot be opted out, while the post-validation QES channel is wallet-originated, separately consented and fully revocable. Regulated incident packages remain in `CAP-046`/`CTR-022`. |
| <a id="cap-045"></a>`CAP-045` | Technical support, vulnerability disclosure and user security reporting | `CORE` | `ADP-SUPPORT`; `APP-SELFCARE`; `APP-AND`; `APP-IOS`; `SVC-INCIDENT` | `WAL-024`, `J-13`, `ACC-023`, `CTR-016`; DPA route remains separate under `CAP-028`. |
| <a id="cap-046"></a>`CAP-046` | Security-incident orchestration, containment, authority decision support and regulatory notification | `CORE` | `SVC-INCIDENT`; `ADP-INCIDENT-NOTIF`; `OPS-OBS`; `OPS-EVIDENCE`; `SVC-WP` | `INC-001`–`INC-007`, `SRV-028`, `J-20`, `ACC-019`, `ACC-057`, `CTR-022`, `CTR-034`; exercised authority route/evidence remains OPEN. |
| <a id="cap-047"></a>`CAP-047` | Workforce IAM, workload identity, PAM, four-eyes and administrative control plane | `CORE` | `OPS-IAM`; `OPS-PLATFORM`; `PKG-POLICY` | `GOV-002`, `SRV-013`, `SRV-030`, `J-22`, `ACC-033`, `ACC-040`, `ACC-058`, `CTR-021`, `CTR-035`; institutional role matrix remains OPEN, and holder self-care identity remains outside `OPS-IAM`. |
| <a id="cap-048"></a>`CAP-048` | Key, secret, certificate and trust-root lifecycle with ceremonies | `CORE` | `OPS-KEYS`; `OPS-IAM`; `OPS-PLATFORM` | `SRV-014`, `SRV-030`, `SEC-001`, `J-22`, `ACC-038`, `ACC-043`, `ACC-058`, `CTR-021`, `CTR-036`; OPEN: per-key inventory/ceremony controls. |
| <a id="cap-049"></a>`CAP-049` | Privacy-safe observability, immutable security audit, detection and SIEM hand-off | `CORE` | `OPS-OBS`; `OPS-IAM`; `OPS-EVIDENCE` | `DAT-001`, `SRV-012`, `SRV-013`, `SRV-030`, `J-22`, `ACC-013`, `ACC-033`, `ACC-042`, `ACC-058`, `CTR-037`; OPEN: telemetry allowlists per component. |
| <a id="cap-050"></a>`CAP-050` | Privacy-gated issuance/signing commitments, extended witness/gossip and split-view evidence | `CONDITIONAL` | `SVC-WP`; `SVC-WUS`; `SVC-PID`; `ADP-QTSP`; `SVC-TLOG`; `SVC-WIT`; `OPS-EVIDENCE` | Identity-adjacent branches of `SRV-018`, `SRV-019`, `ACC-011`, `ACC-012`, `CTR-013`, `CTR-014`; Q-08/Q-17 privacy/governance gates remain authoritative. Core binary release-manifest transparency is allocated separately to `CAP-052` through `SUP-001`/`ACC-014`. |
| <a id="cap-051"></a>`CAP-051` | Immutable assurance evidence, component manifests, findings and independent review pack | `CORE` | `OPS-EVIDENCE`; `PKG-TESTKIT`; `OPS-OBS` | `GOV-003`, `SEC-001`, `SRV-030`, `ACC-035`, `ACC-041`, `ACC-042`, `ACC-058`, `CTR-020`, `CTR-038`; exact status rules remain in evidence workspace. |
| <a id="cap-052"></a>`CAP-052` | Open-source publication, reproducible build, SBOM, provenance, release signing, binary transparency and supply-chain response | `CORE` | `OPS-PLATFORM`; `OPS-KEYS`; `OPS-EVIDENCE`; `SVC-TLOG`; `SVC-WIT` | `GOV-001`, `SUP-001`, `OPS-001`, `SRV-018`, `SRV-019`, `SRV-030`, `J-10`, `ACC-012`, `ACC-014`, `ACC-026`, `ACC-043`, `ACC-058`, `CTR-013`, `CTR-014`, `CTR-021`, `CTR-036`, `CTR-038`; only the `release` event type is allocated here. |
| <a id="cap-053"></a>`CAP-053` | Production runtime, scaling, availability, backup, restore and disaster recovery | `CORE` | `OPS-PLATFORM`; `OPS-IAM`; `OPS-KEYS`; `OPS-OBS`; `OPS-EVIDENCE` | `OPS-001`, `SRV-030`, `J-22`, `ACC-015`, `ACC-043`, `ACC-058`, `CTR-021`, `CTR-035`–`CTR-038`; exact production SLO/RTO/RPO remain Q-16/Q-25 decisions. |
| <a id="cap-054"></a>`CAP-054` | Bulgarian/English localization, accessible critical flows and non-discriminatory alternative access | `CORE` | `APP-AND`; `APP-IOS`; `APP-SELFCARE`; `APP-VERIFIER`; `SVC-RPREG` | `WAL-014`, `WAL-026`, `ACC-025`, `ACC-029`; client applications implement accessible flows, while `SVC-RPREG` publishes the registered alternative-access route; OPEN: applicable accessibility-law and national alternative-access child mappings. |
| <a id="cap-055"></a>`CAP-055` | Protocol, format, cross-border and consumer/provider interoperability conformance | `CORE` | `PKG-TESTKIT`; `PKG-RP-SDK`; `PKG-CONTRACTS`; `OPS-EVIDENCE` | `GOV-004`, `ACC-002`, `ACC-017`, `ACC-032`, `ACC-036`, `ACC-039`, `ACC-050`, `CTR-020`; exact approved external suite/version and conformance-authority pins remain OPEN per enabled profile, while disabled profiles require executable gate evidence. |
| <a id="cap-056"></a>`CAP-056` | Shared API/event/data contracts and versioned policy models | `CORE` | `PKG-CONTRACTS`; `PKG-POLICY`; `PKG-TESTKIT` | `SRV-015`, `GOV-003`, `ACC-033`, `ACC-041`, `CTR-018`, `CTR-019`, `CTR-020`. |
| <a id="cap-057"></a>`CAP-057` | Data governance, lawful-basis/retention policy, DPIA gate and prohibited-correlation enforcement | `CORE` | `PKG-POLICY`; `OPS-EVIDENCE`; `OPS-OBS` | `DAT-001`, `WAL-009`, `WAL-013`, `SRV-012`, `SRV-030`, `ACC-013`, `ACC-028`, `ACC-042`, `ACC-058`, `CTR-037`, `CTR-038`; Q-14 and the data/security pages remain canonical. |

## Completion rule

Capability е архитектурно complete само когато има:

1. atomic controlled requirements и applicable source mappings;
2. един accountable component и изрични collaborators;
3. journey/use-case и positive, negative, privacy и failure acceptance oracles;
4. reviewed interface/data/event contracts, когато пресича component boundary;
5. deployment, threat, data, operations и evidence projections;
6. release-profile state (`enabled`, `disabled`, `conditional`) с governing
   decision, без промяна на full target scope.

Work-package ownership и редът за изпълнение остават в
[implementation work packages](../delivery/work-packages.md); тази страница не
създава втори delivery backlog.
