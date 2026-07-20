# Интерфейси и договори

[← Архитектура](README.md) · [Wiki начало](../README.md) ·
[Външни системи](../integrations/README.md) · [Потоци →](journeys.md)

Тази страница е единственият каноничен каталог на външните протоколи и
вътрешните service contracts. Конкретните версии и cryptographic options се
активират само чрез одобрения
[conformance profile](../../baseline/conformance-profile.md).

```mermaid
flowchart LR
    Wallet[Wallet] -->|OpenID4VCI| PID[PID Provider]
    Wallet -->|OpenID4VP / ISO 18013-7| RP[Relying Party]
    Wallet -->|ISO 18013-5| Reader[Proximity reader]
    Wallet -->|CSC API v2| QTSP[QTSP adapter]
    Producer[Project service A] -->|OpenAPI 3.1 + mTLS| Consumer[Project service B]
    Producer -->|CloudEvents schemas| Events[Event consumers]
```

## Contract register

Това е удобен за преглед control plane за project-controlled runtime, adapter,
shared-package и platform границите. `Artifact`
стойност с префикс `planned:` е целеви path, не твърдение, че schema/API вече
съществува. Exact versions и algorithms идват само от
[conformance profile](../../baseline/conformance-profile.md); `BLOCKED` contract
не се имплементира по предположение. Data class-овете са дефинирани в
[security модела](security-and-privacy.md#класификация); location правилата са в
[съседния contract](security-and-privacy.md#data-location-contract).

Contract readiness е отделна от evidence status:

- `PLANNED` — boundary е идентифицирана, но няма reviewed artifact;
- `PENDING PIN` / `PENDING AUTHORITY` — липсва exact profile или competent
  external owner/route;
- `BLOCKED` — посочен governing decision не е приет;
- `READY` — owner, reviewed artifact, exact profile и contract tests са налични.

Преминаване към `READY` изисква всички изброени gates, не само schema файл.
Всички implementation/evidence rows остават `NOT_ASSESSED`, докато нямат
реални artefacts и резултати. `CTR-###` са design boundary IDs, не нормативни
requirements. В `WP-00` те се свързват към child requirements/ACC чрез
`contract_ids` в agent task и `control_id` в traceability; до тогава
`control_id=PENDING` остава честният state.

| ID | Посока | Owning component | Contract / artifact | Version/profile gate | Data | Errors / events | Status |
|---|---|---|---|---|---|---|---|
| <a id="ctr-001"></a>CTR-001 | `APP-AND/APP-IOS ↔ SVC-WP` | `SVC-WP` | Wallet Unit activation/lifecycle plus pseudonymous account and independent-recovery enrollment confirmation; `planned: packages/contracts/wallet-provider/v1/` | TS3 + [Q-04](../governance/decision-register.md#q-04) + [Q-07](../governance/decision-register.md#q-07) + [Q-29](../governance/decision-register.md#q-29) | D2–D3 opaque account/unit/recovery and bounded device evidence; D4 private keys never cross | stable `WUA_*`; duplicate/replay/cancel/abandon reconciliation; `wallet_attestation` commitment | `BLOCKED` |
| <a id="ctr-002"></a>CTR-002 | `APP-AND/APP-IOS ↔ SVC-PID` | `SVC-PID` | OpenID4VCI + PID initial/ordinary-reissuance schemas and predecessor/provenance linkage; includes request-/credential-/wallet-key-bound activation request/result only if Q-06 assigns that operation to `SVC-PID`; `planned: packages/contracts/pid-issuance/v1/` | ARF/PID Rulebook + [Q-06](../governance/decision-register.md#q-06) trigger/activation allocation + [Q-29](../governance/decision-register.md#q-29) when account confirmation is selected | D2–D3 minimised issuance/reissuance/activation metadata; no Wallet Provider PID attributes or reusable person ID | `PID_*`; unapproved trigger, wrong binding, replay, timeout/pending, predecessor or idempotency conflict; `pid_issuance_commit` | `BLOCKED` |
| <a id="ctr-003"></a>CTR-003 | `SVC-PID/SVC-ATTEST ↔ ADP-REG ↔ EXT-AUTH-SOURCE` | `ADP-REG` | issuer-domain canonical authentic-source lookup; `planned: packages/contracts/authentic-source/v1/`; [adapter model](#authentic-source-adapter) | source- and attestation-type-specific authority/profile + [Q-05](../governance/decision-register.md#q-05) + [Q-22](../governance/decision-register.md#q-22) | D3 minimised and transient; opaque issuance-transaction binding; no generic source dump | match/provenance/authority/freshness/transaction-binding errors; no public event and no credential issuance on partial source result | `BLOCKED` |
| <a id="ctr-004"></a>CTR-004 | `SVC-PID/SVC-ATTEST ↔ ADP-IDPROOF` | `ADP-IDPROOF` | issuer-to-proofing request and normalized purpose-/audience-/state-/nonce-/expiry-/transaction-bound result; `planned: packages/contracts/identity-proofing-result/v1/` | national profile + [Q-06](../governance/decision-register.md#q-06) | D3 minimised request/result and opaque subject/evidence reference; raw ceremony artefacts and reusable cross-system subject IDs prohibited | cancelled/failed/ambiguous/downgraded/expired/wrong-binding/replay; no issuer success | `BLOCKED` |
| <a id="ctr-005"></a>CTR-005 | `EXT-RP/registrar clients ↔ SVC-RPREG; signed/versioned registry projection → APP-AND/APP-IOS/APP-VERIFIER/SVC-VERIFIER` | `SVC-RPREG` | registration/admin API plus privacy-preserving signed/cacheable discovery view; `planned: packages/contracts/rp-registry/v1/` | 2025/848 + [Q-10](../governance/decision-register.md#q-10) | D2–D3 protected registrar records; D1–D2 least-data read projection | `RPREG_*`; lifecycle/read freshness errors and audit, with no per-presentation lookup or usage event | `BLOCKED` |
| <a id="ctr-006"></a>CTR-006 | `SVC-RPREG ↔ ADP-RP-ACCESS-CA ↔ EXT-RP-ACCESS-CA; signed/status artefacts → APP-AND/APP-IOS/APP-VERIFIER/SVC-VERIFIER` | `ADP-RP-ACCESS-CA` | certificate lifecycle/status ingestion and privacy-preserving signed/cacheable validation artefacts; `planned: packages/contracts/rp-access-ca/v1/` | provider profile + [Q-10](../governance/decision-register.md#q-10) | D2 certificate/status refs; no per-presentation subject or RP usage signal | invalid/revoked/unknown/stale/timeout; wallet/verifier validate locally and fail closed | `BLOCKED` |
| <a id="ctr-007"></a>CTR-007 | `SVC-RPREG ↔ ADP-RP-REGCERT-CA ↔ EXT-RP-REGCERT-CA; signed/status artefacts → APP-AND/APP-IOS/APP-VERIFIER/SVC-VERIFIER` | `ADP-RP-REGCERT-CA` | optional registration-certificate lifecycle/status ingestion and signed/cacheable validation artefacts; `planned: packages/contracts/rp-registration-ca/v1/` | national mandate + [Q-10](../governance/decision-register.md#q-10) | D2 certificate/policy refs; no transaction lookup | absent/invalid/mismatch/revoked/stale/timeout | `BLOCKED` |
| <a id="ctr-008"></a>CTR-008 | `SVC-VERIFIER/APP-VERIFIER/EXT-RP ↔ APP-AND/APP-IOS` | `PKG-CONTRACTS` | OpenID4VP + ISO 18013-7 remote/browser; ISO 18013-5 proximity; RP bindings exposed through `PKG-RP-SDK` | exact HAIP/DC API/ISO pins plus format-specific observer/collusion profile in baseline | D3 device-local disclosure; D4 never crosses; no stable wallet/device/session metadata beyond explicit disclosure | signed-request, holder-binding, trust/status, transport, wallet-disclosure-authorization and collusion/linkability failures; local history; intermediary zero-persistence | `PENDING PIN` |
| <a id="ctr-009"></a>CTR-009 | `EXT-EU-TRUST/national sources → SVC-TRUST → consumers` | `SVC-TRUST` | signed/versioned trust artefacts + read API; `planned: packages/contracts/trust/v1/` | actor scope + [Q-01](../governance/decision-register.md#q-01) + [Q-02](../governance/decision-register.md#q-02) | D1–D2 | signature/version/staleness errors; trust publication audit | `BLOCKED` |
| <a id="ctr-010"></a>CTR-010 | `SVC-WP/SVC-PID/SVC-ATTEST/SVC-PREG → SVC-STATUS → consumers` | `SVC-STATUS` | privacy-preserving unit, PID, attestation and provider-status publish plus signed cacheable/bulk read artefacts; `planned: packages/contracts/status/v1/` | type-specific lifecycle/status, anonymity-set, refresh and observer profile | D2–D3; no stable subject/credential lookup, enumeration or use-triggered client event | unknown/stale/revoked/suspended/profile-mismatch; uniform bounded errors; no presentation/use event or caller correlation | `PENDING PIN` |
| <a id="ctr-011"></a>CTR-011 | `APP-AND/APP-IOS/SVC-VERIFIER/APP-VERIFIER/authorised RP client → SVC-VAL` | `SVC-VAL` | machine-readable validation report; `planned: packages/contracts/validation/v1/` | ETSI/EUDI policies + [Q-21](../governance/decision-register.md#q-21) | D3 request/report transiently; D4 never crosses and is prohibited | stable validation findings; report evidence | `BLOCKED` |
| <a id="ctr-012"></a>CTR-012 | `APP-AND/APP-IOS → ADP-QTSP → EXT-QTSP` | `ADP-QTSP` | CSC API v2/ETSI + [Signature / Seal Provider](#signature-и-seal-provider-plug-in) | Active V1-A is disabled; future V1-B requires at least two independently accepted external provider profiles under equal admission criteria and explicit neutral user choice; [Q-11](../governance/decision-register.md#q-11), [Q-18](../governance/decision-register.md#q-18), [Q-20](../governance/decision-register.md#q-20); separate natural-person QES and legal-entity seal credentials/profiles | D3 DTBS/R, represented-entity/capacity context and authorization evidence; keys stay in provider D4 boundary | typed `QES_*` or `QSEAL_*`; transaction evidence; reject missing/ambiguous/preselected provider, automatic switch/downgrade and credential-role substitution | `BLOCKED` |
| <a id="ctr-013"></a>CTR-013 | `OPS-PLATFORM release controller/CI; future conditional (SVC-WP or exclusively delegated SVC-WUS), SVC-PID or ADP-QTSP → SVC-TLOG` | `SVC-TLOG` | CloudEvents/JSON Schema commitment API; `planned: packages/contracts/transparency/v1/` | [Transparency](transparency.md) + Q-17 for the core `release` type; identity-adjacent producer routes are executable-disabled in the release profile and require Q-08/Q-14, selected domain gate, DPIA, retention, hiding/batching design and independent membership/linkability/observer tests before a future profile change | D0 public release commitment after integrity review; no identity-adjacent release data or precomputed identity commitment | exact-hash release finalization states; `release` enabled independently; identity-adjacent call, wait, queue, retry, event substitution and cross-profile correlation are rejected while disabled | `BLOCKED` |
| <a id="ctr-014"></a>CTR-014 | `SVC-TLOG ↔ SVC-WIT/peer witnesses → OPS-PLATFORM release verifier/auditors/public verifiers; findings → OPS-EVIDENCE/SVC-INCIDENT` | `SVC-WIT` | signed checkpoints, inclusion/consistency proofs, witness cosignature/gossip and split-view finding references; `planned: packages/contracts/witness/v1/` | [Q-17](../governance/decision-register.md#q-17) plus witness/auditor trust and exposure profile | D0 public checkpoints/proofs; D1 protected witness operational journal and finding refs | inconsistent/split-view/timeout/untrusted-witness; independently verifiable witness/finding evidence | `BLOCKED` |
| <a id="ctr-015"></a>CTR-015 | `SVC-WP/APP-AND/APP-IOS → ADP-NOTIF ↔ EXT-NOTIFY` | `ADP-NOTIF` | payload- and metadata-minimised notification API with provider-scoped one-time handle; `planned: packages/contracts/notification/v1/` | mandatory lifecycle/security notice retains at least one lawful independent route; optional QES channel only under [Q-11](../governance/decision-register.md#q-11)/`DEC-011` and separate consent; processor/region/retention gate | D3 destination/preference; generic template variables only; no wallet, credential, RP, activity or stable origin identifier | queued/delivered/failed/expired/deleted; route preference cannot suppress mandatory revoked-unit notice; provider state cannot be joined to wallet activity | `PLANNED` |
| <a id="ctr-016"></a>CTR-016 | `APP-AND/APP-IOS/APP-SELFCARE → ADP-SUPPORT ↔ EXT-SUPPORT` | `ADP-SUPPORT` | support/vulnerability/security-case API with local preview/redaction and one-time case handle; `planned: packages/contracts/support/v1/` | Q-14/Q-16 + support runbook + processor/retention profile | D3 deliberately supplied minimum; D4 secrets, automatic logs and unrelated history prohibited | accepted/case-ref/rejected/deleted; queued is not accepted; no credential payload or cross-case wallet activity graph | `PLANNED` |
| <a id="ctr-017"></a>CTR-017 | `APP-AND/APP-IOS → SVC-RPREG and external browser/e-mail/phone → EXT-DPA` | `APP-AND/APP-IOS` | pinned TS8 recipient/contact resolution and external hand-off; not an ADP-SUPPORT API | pinned TS8/TS5 + competent-authority publication | D3 RP/intermediary/request metadata without claim values; attachments by user choice | cancelled/no-contact/lookup-failed/handed-off; local initiation/failure/response evidence without a false delivery/action claim | `PENDING AUTHORITY` |
| <a id="ctr-018"></a>CTR-018 | `PKG-CONTRACTS → all components` | `PKG-CONTRACTS` | versioned OpenAPI/AsyncAPI/JSON Schema release | reviewed baseline commit | no runtime data | compatibility/breaking-change result | `PLANNED` |
| <a id="ctr-019"></a>CTR-019 | `PKG-POLICY → consuming components` | `PKG-POLICY` | intended-use, classification, lawful-purpose/basis, identifier/observer scope, retention, backup/deletion, rights, risk and lifecycle schemas | governing DEC/policy version | no runtime data in package | unknown field owner/basis/retention/identifier scope, unsafe default or schema/policy-version rejection | `PLANNED` |
| <a id="ctr-020"></a>CTR-020 | `PKG-TESTKIT ↔ components` | `PKG-TESTKIT` | synthetic fixtures, simulators and conformance result schema | pinned test artifacts | synthetic only | immutable pass/fail result + evidence URI | `PLANNED` |
| <a id="ctr-021"></a>CTR-021 | `OPS-PLATFORM ↔ deployed components` | `OPS-PLATFORM` | desired deployment/runtime configuration and workload-identity bootstrap outbound; health, dependency and applied-state reconciliation inbound; `planned: packages/contracts/platform/v1/` | [Q-25](../governance/decision-register.md#q-25) + reviewed production topology | D1 configuration/health metadata; no business payload | admission/configuration/health/dependency/drift states; no telemetry body | `BLOCKED` |
| <a id="ctr-022"></a>CTR-022 | `SVC-INCIDENT/SVC-WP → ADP-INCIDENT-NOTIF ↔ EXT-CIRAS-SPOC/EXT-NOTIFY/EXT-RP channels` | `ADP-INCIDENT-NOTIF` | deadline-aware regulatory incident package and dispatch evidence; `planned: packages/contracts/regulatory-incident-notification/v1/` | 2025/847 + national authority route + [Q-01](../governance/decision-register.md#q-01) + [Q-16](../governance/decision-register.md#q-16) | D2–D3 protected incident/recipient data; minimised public notice | accepted/rejected/queued/delivered/failed/expired, recipient-specific retries and 24h/72h deadline evidence; adapter never decides suspension/revocation | `BLOCKED` |
| <a id="ctr-023"></a>CTR-023 | `APP-AND/APP-IOS → SVC-RPREG and external browser/e-mail/phone → EXT-RP` | `APP-AND/APP-IOS` | TS7 data-erasure hand-off + TS5 `supportURI` resolution; `planned: packages/contracts/data-erasure/v1/` | pinned TS7/TS5 + 2024/2982 Article 6 + [Q-10](../governance/decision-register.md#q-10) | D3 local RP/claim identifiers and dispatch state; no attribute values | cancelled/no-channel/registry-denied/lookup-failed/handed-off; hand-off is not delivery, RP authentication or completed erasure | `BLOCKED` |
| <a id="ctr-024"></a>CTR-024 | `APP-SELFCARE ↔ SVC-WP` | `SVC-WP` | independent holder authentication, recovery-method lifecycle, unit inventory, lost-device hold/revocation and recovery initiation; `planned: packages/contracts/holder-selfcare/v1/` | [Q-29](../governance/decision-register.md#q-29) core account/recovery profile; [Q-13](../governance/decision-register.md#q-13) only for the multiple-unit/replacement extension | D2–D3 opaque unit/account/recovery state and one-time challenge/receipt; no credential/history/key data | unauthenticated/replay/rate-limited/wrong-account/factor-unavailable/held/revoked/recovery-pending; terminal revocation cannot be reversed | `BLOCKED` |
| <a id="ctr-025"></a>CTR-025 | `APP-AND/APP-IOS ↔ optional SVC-WUS ↔ SVC-WP` | `SVC-WP` | optional delegated Wallet Unit backend transaction/result contract; `planned: packages/contracts/wallet-unit-service/v1/` | reviewed WUS privacy/certification/degraded-mode decision | D2–D3 opaque device-bound transaction/projection only; D4 and credential vault prohibited | disabled/unavailable/stale/device-binding-failed/authority-mismatch; only WP advances authoritative lifecycle state | `BLOCKED` |
| <a id="ctr-026"></a>CTR-026 | `APP-AND/APP-IOS ↔ SVC-ATTEST` | `SVC-ATTEST` | OpenID4VCI generic EAA/PuB-EAA/QEAA issuance, deferred/batch/reissuance and lifecycle; `planned: packages/contracts/attestation-issuance/v1/` | approved rulebook, issuer qualification and catalogue snapshot | D3 issuance/session/provenance metadata; credentials delivered end-to-end | unsupported-rulebook/unknown-qualification/proofing/status/deferred/partial-batch failures | `BLOCKED` |
| <a id="ctr-027"></a>CTR-027 | `RP/APP-VERIFIER ↔ embedded PKG-RP-SDK ↔ SVC-VERIFIER` | `SVC-VERIFIER` | RP session/request/result API and policy binding; `planned: packages/contracts/verifier/v1/`; online application calls cannot bypass SDK guards | approved remote/browser/RP policy plus tenant separation, one-time raw-response, collusion and intermediary zero-persistence profile | D2–D3 minimised request/result; encrypted raw response is one-time/short-TTL/no-backup; no cross-RP stable identifier | policy-invalid/session-expired/partial/validation-failed/replayed/linkable/persistence-detected; intermediary forward/failure erases payload and result | `PENDING PIN` |
| <a id="ctr-028"></a>CTR-028 | `SVC-VERIFIER online or APP-VERIFIER local proximity → SVC-TRUST/SVC-STATUS/SVC-VAL projections` | `SVC-VERIFIER` | verifier dependency orchestration and versioned validation-policy snapshot; consumers use exact-version signed cached/bulk artefacts; `planned: packages/contracts/verifier-validation/v1/` | exact trust/status/validation profiles plus approved cache freshness/risk/no-phone-home policy | D2–D3 artefact/status/report refs; no stable subject query, presentation-triggered fetch or mandatory offline telemetry | unknown/stale/unavailable/inconsistent-policy; fail closed or explicitly risk-gated offline without online/use-event claim | `BLOCKED` |
| <a id="ctr-029"></a>CTR-029 | `ADP-IDPROOF ↔ EXT-IDPROOF` | `ADP-IDPROOF` | provider-specific proofing session/callback and assisted-remediation boundary; `planned: packages/contracts/identity-proofing-provider/v1/` | [Q-06](../governance/decision-register.md#q-06) + route-specific LoA profile | D3 minimised provider ceremony/result; raw provider secrets and unnecessary artefacts prohibited | cancelled/expired/replay/downgraded/ambiguous/remediation-required | `BLOCKED` |
| <a id="ctr-030"></a>CTR-030 | `SVC-PREG ↔ ADP-PROVIDER-NOTIF ↔ EXT-TS2` | `ADP-PROVIDER-NOTIF` | TS2 provider package submission, version and receipt evidence; `planned: packages/contracts/provider-notification/v1/` | 2024/2980 + pinned TS2 + 2025/1569 Article 5/Annex III for PubEAA + [Q-01](../governance/decision-register.md#q-01) | D2 provider/certification/contact data | rejected/queued/accepted/superseded/withdrawn; adapter cannot approve provider | `BLOCKED` |
| <a id="ctr-031"></a>CTR-031 | `EXT-TS11/EXT-EU-TRUST/national catalogues ↔ SVC-CATALOG → APP-AND/APP-IOS/SVC-PID/SVC-ATTEST/SVC-VERIFIER/SVC-RPREG/SVC-PREG/SVC-TRUST/SVC-VAL` | `SVC-CATALOG` | TS11 attribute/attestation/schema/rulebook snapshots and read API; `planned: packages/contracts/catalogue/v1/` | pinned TS11 + approved publisher/trust roots | D1–D2 catalogue metadata and signatures | invalid-signature/rollback/conflict/stale/unknown-schema; exact-snapshot pin | `PENDING PIN` |
| <a id="ctr-032"></a>CTR-032 | `SVC-PID/SVC-ATTEST ↔ ADP-MATCH ↔ EXT-AUTH-SOURCE` | `ADP-MATCH` | cross-border matching decision/provenance and remediation referral; `planned: packages/contracts/identity-matching/v1/` | 2025/846 actor/profile and national procedure | D3 minimised matching attributes; stable IDs restricted | match/no-match/ambiguous/unauthorised/expired-source; no silent merge | `BLOCKED` |
| <a id="ctr-033"></a>CTR-033 | `EXT-PAYMENT ASPSP/payment RP ↔ ADP-SCA/PKG-RP-SDK/SVC-VERIFIER ↔ APP-AND/APP-IOS` | `ADP-SCA` | TS12 SCA Attestation metadata, JAR-capable encrypted/signed OID4VP request and HAIP SD-JWT VC response with KB-JWT; four built-in transaction schemas; `planned: packages/contracts/payment-sca/v1/` | pinned TS12 + SCA Attestation Rulebook + ASPSP Attestation Provider/payment-RP actor, trust/status and conformance review; external attestation issuance uses `CTR-039` | D3 minimised SCA Attestation/presentation and transaction payload; no account credential, factor secret or account/payment history | wrong category/type/schema/disclosure policy/request signature or encryption; altered/replayed/expired/wrong `aud`/`nonce`; duplicate `jti`, missing/distinct-factor `amr`, provider downgrade or unbound response | `BLOCKED` |
| <a id="ctr-034"></a>CTR-034 | `project services/OPS-OBS ↔ SVC-INCIDENT → SVC-WP/ADP-INCIDENT-NOTIF` | `SVC-INCIDENT` | incident finding, assessment, authority-decision intake, action/deadline and immutable timeline; `planned: packages/contracts/incident-orchestration/v1/` | 2025/847 + Q-01/Q-16 authority/RACI | D2–D3 protected findings, scope and decision refs | duplicate/out-of-order/authority-missing/deadline-breach/action-failed; no inferred decision; authoritative unit status is subsequently published by `SVC-WP` through `CTR-010` | `BLOCKED` |
| <a id="ctr-035"></a>CTR-035 | `human/admin surfaces and workloads ↔ OPS-IAM` | `OPS-IAM` | OIDC/workload identity, RBAC/ABAC, PAM, four-eyes and break-glass claims; `planned: packages/contracts/iam/v1/` | approved institutional role/RACI and separation matrix | D2 identity/role/session/approval metadata | denied/step-up-required/approval-pending/break-glass-expired; immutable audit ref | `BLOCKED` |
| <a id="ctr-036"></a>CTR-036 | `key-bearing components ↔ OPS-KEYS ↔ EXT-HSM-KMS` | `OPS-KEYS` | key lifecycle, signing/unwrap, secret lease and ceremony evidence; `planned: packages/contracts/key-management/v1/` | guarantee-specific HSM/KMS/TEE/QSCD profile | D4 keys never exported; D2 key/ceremony metadata | denied/non-exportable/rotation-pending/revoked/provider-unavailable; no plaintext fallback | `BLOCKED` |
| <a id="ctr-037"></a>CTR-037 | `all components → OPS-OBS` | `OPS-OBS` | field-allowlisted OpenTelemetry, security-audit/WORM ingestion and SIEM alert contract; `planned: packages/contracts/observability/v1/` | Q-14 per-field purpose/retention plus observer/join and incident policy | D1–D2 bounded metadata; body sampling, caller ID propagation and IP/UA/TLS/path/time graph prohibited | dropped/redacted/coarsened/quarantined/alerted/pipeline-unavailable; hop-local IDs expire and application truth is never inferred | `PLANNED` |
| <a id="ctr-038"></a>CTR-038 | `CI/test/components/reviewers → OPS-EVIDENCE` | `OPS-EVIDENCE` | content-addressed evidence submission, provenance, privacy classification, review and bounded lifecycle contract; `planned: packages/contracts/evidence/v1/` | evidence schema, reviewer roles, Q-14 purpose/access/retention and personal-data exception decision | D1–D3 bounded artefacts; synthetic/minimised by default; no wallet private data or identity-search index | digest/provenance/schema/reviewer/privacy/retention failures; immutable supersession plus policy-controlled deletion/crypto-erasure, no overwrite | `PLANNED` |
| <a id="ctr-039"></a>CTR-039 | `APP-AND/APP-IOS ↔ EXT-ATTEST-ISSUER` | `PKG-CONTRACTS` | external OpenID4VCI EAA/PuB-EAA/QEAA offer, authorization, issuance, deferred/batch delivery, notification and lifecycle profile; `planned: packages/contracts/external-attestation-issuer/v1/` | approved issuer authority/qualification, rulebook, trust/status and immutable issuance profile | D2–D3 minimised issuance/session/provenance data; credential is end-to-end to wallet; D4 never crosses | unsupported issuer/rulebook/qualification, invalid proof, stale status, deferred expiry, duplicate or partial-batch result; no usable credential | `BLOCKED` |
| <a id="ctr-040"></a>CTR-040 | `authorised provider/admin clients ↔ SVC-PREG → authorised consumers` | `SVC-PREG` | provider application/admin lifecycle and constrained discovery API; `planned: packages/contracts/provider-registry/v1/` | competent registrar, actor/type allowlist, role model, retention and publication decision | D2–D3 protected application/evidence refs; D1–D2 signed least-data discovery projection | unauthorised/duplicate/conflicting-role/stale/version-mismatch/withdrawn; no local qualification or certification inference | `BLOCKED` |
| <a id="ctr-041"></a>CTR-041 | `SVC-VAL/OPS-EVIDENCE ↔ ADP-QTSP ↔ EXT-QTSP qualified preservation service` | `ADP-QTSP` | qualified-preservation submission, renewal, proof/status retrieval, independent validation hand-off and export; `planned: packages/contracts/qualified-preservation/v1/` | preservation scope decision, qualified-service/trust entry, retention/lawful-basis policy and exact standards profile | D2–D3 document/signature or seal package, validation material and evidence refs; provider keys remain D4 | not-qualified/stale-trust/unsupported-format/policy-expired/renewal-failed/export-incomplete; never report preserved success without independently verifiable proof | `BLOCKED` |
| <a id="ctr-042"></a>CTR-042 | `APP-AND/APP-IOS/APP-SELFCARE or controller-published alternative ↔ each accountable controller/service → its stores/processors` | `PKG-POLICY` for the shared vocabulary; each controller owns its endpoint and outcome | controller-scoped data-right intake, verification challenge, disposition/receipt and deletion-propagation model; `planned: packages/policy-model/data-rights/v1/` | Q-01 controller/processor map + Q-14 purpose/basis/rights/retention/backup profile + controller-specific risk-proportionate verification and independent intake route | D2–D3 minimum request scope and purpose-bound one-time handles; extra identity data only on recorded reasonable doubt; returned data stays end-to-end to user; no central rights, identity or activity graph | intake-accepted/verification-required/verification-failed/out-of-scope/rejected/accepted/partial/processor-pending/backup-erasure-pending/retained-with-basis-and-expiry/completed; intake, hand-off or active-row deletion alone is never completion | `BLOCKED` |
| <a id="ctr-043"></a>CTR-043 | `APP-AND/APP-IOS/APP-VERIFIER ↔ EXT-DEVICE` | `PKG-CONTRACTS` | approved client↔OS/WSCA/WSCD/secure-keystore and verifier-reader operations, evidence and failure vocabulary; `planned: packages/contracts/device-evidence/v1/` | wallet branch: exact platform API/certified-device/root/status/freshness under [Q-04](../governance/decision-register.md#q-04) and iOS-specific [Q-23](../governance/decision-register.md#q-23); verifier-reader branch: RP certificate/key binding under [Q-10](../governance/decision-register.md#q-10) plus an approved reader device/key profile | D2–D3 bounded capability/key/platform attestation and reader-key binding; D4 wallet/reader private keys never cross; hardware identifiers minimised | unsupported/revoked/stale/wrong-key-or-app-binding/user-control-failed/operation-denied; no software, demo or test-key fallback | `BLOCKED` |

### External device contract

`CTR-043` now registers the previously missing client↔device boundary, but it
remains `BLOCKED`: registration is not a reviewed artefact, selected platform
profile or assurance evidence. `CTR-001` and `CTR-025` still stop at the Wallet
Provider/WUS boundary and cannot be reused as proof for mobile OS, WSCA/WSCD,
platform attestation or verifier reader-device behavior. Before implementation,
the `CTR-043` artefact pins exact operations, API versions and negative
behavior. Its wallet branch takes the certified-device/root/status/freshness
profile from Q-04 and the iOS-specific evidence from Q-23; its verifier-reader
branch takes RP certificate/key binding from Q-10 and a separately approved
reader device/key profile. D4 wallet/reader private keys remain non-exportable; only bounded,
minimised attestation/capability evidence may cross.

## Вътрешни API правила

За всички project-owned HTTP API:

- OpenAPI 3.1 е source of truth;
- TLS 1.3 е предпочитан; вътрешните привилегировани връзки използват mTLS и workload identity;
- OAuth access token не е доказателство за user intent или signature authorization;
- write operations изискват `Idempotency-Key` и връщат стабилен transaction resource;
- optimistic concurrency използва `ETag`/version field;
- clock-sensitive операции включват server time, max skew и nonce;
- external identifiers са random/opaque; ЕГН и natural keys не са URL/resource IDs;
- pagination е cursor-based;
- dynamic responses имат server-generated hop-local `request_id`,
  `policy_version` и `schema_version`; caller/edge ID не се приема или
  препредава, hop ID не става business/event/evidence key и изтича с краткия
  diagnostic window; cacheable public artefact не получава per-client unique ID
  в payload само за observability;
- няма shared database между services;
- breaking change изисква нов major API version и migration window.

## Унифициран error model

Следващият payload е само илюстративен. Реалният `type` base URI и policy ID
са versioned полета на съответния contract и не се извеждат от примера.

```json
{
  "type": "https://errors.example.org/rp/requested-attribute-not-allowed",
  "title": "Requested attribute is not permitted",
  "status": 403,
  "code": "RP_ATTRIBUTE_NOT_ALLOWED",
  "request_id": "01J...",
  "retryable": false,
  "policy_version": "example-rp-policy-v1",
  "details": []
}
```

Кодовете са стабилни и машинно четими. Human-readable текстът не съдържа
секрети, subject identifiers или stack traces.

## Събития

Събитията използват CloudEvents-compatible envelope и versioned schema.
Минимални полета:

- `event_id`, `event_type`, `occurred_at`;
- `producer`, `schema_version`, `policy_version`;
- `transaction_id` или opaque correlation handle;
- `artifact_hash`, когато е приложимо;
- `classification` и `retention_class`.

Забранени в събитията: credential payload, EGN/LNCh, full name, date of birth,
document content, requested/released attributes и stable cross-service subject
identifier.

## Signature и Seal Provider plug-in

Active `V1-A UEP_ONLY` не експонира този plug-in към user flow.
Бъдещото V1-B provider registry публикува поне два independently
accepted provider profiles, минали еднакви admission criteria. Wallet-ът
изисква изричен неутрален user choice преди provider-specific
enrollment и не допуска preselection или automatic switching.

Всеки допуснат QTSP adapter имплементира еднаквия логически
договор:

1. `discoverCapabilities()` — algorithms, explicitly typed signature/seal credential roles, CSC/SCAL profile, formats, TSA, preservation and evidence support;
2. `startEnrollment()` / `completeEnrollment()` — отделен, user-initiated lifecycle;
3. `createAuthorizationChallenge(dtbsr, keyRef, context)`;
4. `sign(authorizationEvidence, dtbsr, formatProfile)` или `seal(entityMandate, authorizationEvidence, dtbsr, formatProfile)`; входовете, credentials и legal effects са type-separated;
5. `getTransactionEvidence(transactionRef)`;
6. `getCredentialStatus()` / `suspend()` / `revoke()` когато договорът го позволява;
7. `health()` без user-specific probes.

Wallet UI не съдържа provider-specific logic извън branded transaction authorization и
capability-driven fields. Natural-person QES credential/key никога не се
преименува или reuse-ва като legal-entity seal credential. Seal flow изисква
отделно проверими represented-entity, representative-capacity, mandate,
certificate/service qualification и validation резултати.

## Authentic Source Adapter

Adapter-ът връща versioned canonical PID model, provenance и freshness:

```text
CanonicalPidRecord
- source_id
- source_record_version
- retrieved_at
- attributes[] {name, value, provenance, valid_from, valid_until}
- match_result
- legal_basis_reference
```

`SVC-PID` не приема „best effort“ partial match за mandatory PID fields.
Ambiguous match е hard failure и се насочва към assisted remediation.
