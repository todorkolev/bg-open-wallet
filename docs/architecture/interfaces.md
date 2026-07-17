# Интерфейси и договори

[← Архитектура](README.md) · [Wiki начало](../README.md) · [Потоци →](journeys.md)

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
| <a id="ctr-001"></a>CTR-001 | `APP-AND/APP-IOS ↔ SVC-WP` | `SVC-WP` | Wallet Unit activation/lifecycle; `planned: packages/contracts/wallet-provider/v1/` | TS3 + [Q-04](../governance/decision-register.md#q-04) + [Q-07](../governance/decision-register.md#q-07) | D2–D3; D4 private keys never cross | stable `WUA_*`; `wallet_attestation` commitment | `BLOCKED` |
| <a id="ctr-002"></a>CTR-002 | `APP-AND/APP-IOS ↔ SVC-PID` | `SVC-PID` | OpenID4VCI + PID schemas; `planned: packages/contracts/pid-issuance/v1/` | ARF/PID Rulebook + [Q-06](../governance/decision-register.md#q-06) | D2–D3; minimised issuance metadata | `PID_*`; `pid_issuance_commit` | `BLOCKED` |
| <a id="ctr-003"></a>CTR-003 | `SVC-PID ↔ ADP-REG ↔ authentic source` | `ADP-REG` | canonical source lookup; [adapter model](#authentic-source-adapter) | source-specific pin + [Q-05](../governance/decision-register.md#q-05) | D3 transient | match/provenance errors; no public event | `BLOCKED` |
| <a id="ctr-004"></a>CTR-004 | `SVC-PID ↔ LoA High route` | `SVC-PID` | identification/delivery result; `planned: packages/contracts/pid-proofing/v1/` | national profile + [Q-06](../governance/decision-register.md#q-06) | D3 | cancelled/failed/ambiguous; security audit only | `BLOCKED` |
| <a id="ctr-005"></a>CTR-005 | `RP ↔ SVC-RPREG` | `SVC-RPREG` | OpenAPI 3.1 + policy schemas; `planned: packages/contracts/rp-registry/v1/` | 2025/848 + [Q-10](../governance/decision-register.md#q-10) | D2–D3; ten-year registrar records | `RPREG_*`; lifecycle audit, no transparency event | `BLOCKED` |
| <a id="ctr-006"></a>CTR-006 | `APP-*/SVC-RPREG → ADP-RP-ACCESS-CA ↔ access-CA provider` | `ADP-RP-ACCESS-CA` | access-certificate validation; `planned: packages/contracts/rp-access-ca/v1/` | provider profile + [Q-10](../governance/decision-register.md#q-10) | D2–D3 certificate refs | invalid/revoked/unknown/timeout | `BLOCKED` |
| <a id="ctr-007"></a>CTR-007 | `APP-*/SVC-RPREG → ADP-RP-REGCERT-CA ↔ registration-CA provider` | `ADP-RP-REGCERT-CA` | optional registration-certificate validation; `planned: packages/contracts/rp-registration-ca/v1/` | national mandate + [Q-10](../governance/decision-register.md#q-10) | D2–D3 certificate/policy refs | absent/invalid/mismatch/timeout | `BLOCKED` |
| <a id="ctr-008"></a>CTR-008 | `RP ↔ APP-AND/APP-IOS` | `PKG-CONTRACTS` | OpenID4VP + ISO 18013-7 remote; ISO 18013-5 proximity | exact HAIP/ISO pins in baseline | D3 device-local disclosure; D4 never crosses | signed-request, holder-binding, trust/status and consent failures; local history | `PENDING PIN` |
| <a id="ctr-009"></a>CTR-009 | `EU/national sources → SVC-TRUST → consumers` | `SVC-TRUST` | signed/versioned trust artefacts + read API; `planned: packages/contracts/trust/v1/` | actor scope + [Q-01](../governance/decision-register.md#q-01) + [Q-02](../governance/decision-register.md#q-02) | D1–D2 | signature/version/staleness errors; trust publication audit | `BLOCKED` |
| <a id="ctr-010"></a>CTR-010 | `SVC-WP/SVC-PID → SVC-STATUS → consumers` | `SVC-STATUS` | privacy-preserving status publish/read; `planned: packages/contracts/status/v1/` | credential/unit-specific profile | D2–D3; no stable subject lookup | unknown/stale/revoked; no usage event | `PENDING PIN` |
| <a id="ctr-011"></a>CTR-011 | `APP-*/RP → SVC-VAL` | `SVC-VAL` | machine-readable validation report; `planned: packages/contracts/validation/v1/` | ETSI/EUDI policies + [Q-21](../governance/decision-register.md#q-21) | D3 request/report; D4 never crosses | stable validation findings; report evidence | `BLOCKED` |
| <a id="ctr-012"></a>CTR-012 | `APP-* → ADP-QTSP → QTSP` | `ADP-QTSP` | CSC API v2/ETSI + [Signature Provider](#signature-provider-plug-in) | [Q-11](../governance/decision-register.md#q-11), [Q-18](../governance/decision-register.md#q-18), [Q-20](../governance/decision-register.md#q-20) | D3 DTBS/R and authorization evidence; keys stay in D4 boundary | `QES_*`; `qes_event_commit`; transaction evidence | `BLOCKED` |
| <a id="ctr-013"></a>CTR-013 | `SVC-WP/SVC-PID/ADP-QTSP/CI → SVC-TLOG` | `SVC-TLOG` | CloudEvents/JSON Schema commitment API; `planned: packages/contracts/transparency/v1/` | [Transparency](transparency.md) + Q-08/Q-14/Q-17 | D1–D3 minimised; no identity hash/payload | accepted/aborted/aborted-after-commit/finalization-pending/finalized/security-incident states; four allowlisted event types | `BLOCKED` |
| <a id="ctr-014"></a>CTR-014 | `SVC-TLOG → SVC-WIT` | `SVC-WIT` | checkpoint, inclusion and consistency proofs; `planned: packages/contracts/witness/v1/` | [Q-17](../governance/decision-register.md#q-17) | D1 public proofs | inconsistent/split-view/timeout; witness evidence | `BLOCKED` |
| <a id="ctr-015"></a>CTR-015 | `SVC-WP/APP-* → ADP-NOTIF ↔ independent notification provider` | `ADP-NOTIF` | payload-minimised notification API; `planned: packages/contracts/notification/v1/` | mandatory revocation channel; optional QES channel only under [Q-11](../governance/decision-register.md#q-11)/`DEC-011` | D3 destination/consent; no document payload | queued/delivered/failed/expired; security audit; QES notice is emitted by the wallet only after final validation | `PLANNED` |
| <a id="ctr-016"></a>CTR-016 | `APP-* → ADP-SUPPORT ↔ support/incident system` | `ADP-SUPPORT` | support/vulnerability/security-case API; `planned: packages/contracts/support/v1/` | Q-14/Q-16 + support runbook | D3 minimised and consented; D4 secrets prohibited | accepted/case-ref/rejected; no credential payload by default | `PLANNED` |
| <a id="ctr-017"></a>CTR-017 | `APP-* → SVC-RPREG and external browser/e-mail/phone → competent DPA` | `APP-AND/APP-IOS` | pinned TS8 recipient/contact resolution and external hand-off; not an ADP-SUPPORT API | pinned TS8/TS5 + competent-authority publication | D3 RP/intermediary/request metadata without claim values; attachments by user choice | cancelled/no-contact/lookup-failed/handed-off; local initiation/failure/response evidence without a false delivery/action claim | `PENDING AUTHORITY` |
| <a id="ctr-018"></a>CTR-018 | `PKG-CONTRACTS → all components` | `PKG-CONTRACTS` | versioned OpenAPI/AsyncAPI/JSON Schema release | reviewed baseline commit | no runtime data | compatibility/breaking-change result | `PLANNED` |
| <a id="ctr-019"></a>CTR-019 | `PKG-POLICY → consuming components` | `PKG-POLICY` | intended-use, retention, risk and lifecycle schemas | governing DEC/policy version | no runtime data in package | schema/policy-version rejection | `PLANNED` |
| <a id="ctr-020"></a>CTR-020 | `PKG-TESTKIT ↔ components` | `PKG-TESTKIT` | synthetic fixtures, simulators and conformance result schema | pinned test artifacts | synthetic only | immutable pass/fail result + evidence URI | `PLANNED` |
| <a id="ctr-021"></a>CTR-021 | `components → OPS-PLATFORM` | `OPS-PLATFORM` | deployment config + OpenTelemetry allowlist | [Q-14](../governance/decision-register.md#q-14) + [Q-25](../governance/decision-register.md#q-25) | D1–D2 only; no business payload | health/metric/audit events; body sampling forbidden | `BLOCKED` |
| <a id="ctr-022"></a>CTR-022 | `OPS-PLATFORM/SVC-WP → ADP-INCIDENT-NOTIF ↔ CIRAS/Commission/national SPOC/affected-user/registered-RP channels` | `ADP-INCIDENT-NOTIF` | deadline-aware regulatory incident package and dispatch evidence; `planned: packages/contracts/regulatory-incident-notification/v1/` | 2025/847 + national authority route + [Q-01](../governance/decision-register.md#q-01) + [Q-16](../governance/decision-register.md#q-16) | D2–D3 protected incident/recipient data; minimised public notice | accepted/rejected/queued/delivered/failed/expired, recipient-specific retries and 24h/72h deadline evidence; adapter never decides suspension/revocation | `BLOCKED` |
| <a id="ctr-023"></a>CTR-023 | `APP-* → SVC-RPREG and external browser/e-mail/phone → RP` | `APP-AND/APP-IOS` | TS7 data-erasure hand-off + TS5 `supportURI` resolution; `planned: packages/contracts/data-erasure/v1/` | pinned TS7/TS5 + 2024/2982 Article 6 + [Q-10](../governance/decision-register.md#q-10) | D3 local RP/claim identifiers and dispatch state; no attribute values | cancelled/no-channel/registry-denied/lookup-failed/handed-off; hand-off is not delivery, RP authentication or completed erasure | `BLOCKED` |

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
- всички responses имат `request_id`, `policy_version` и `schema_version`;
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

## Signature Provider plug-in

Всеки QTSP adapter имплементира логическия договор:

1. `discoverCapabilities()` — algorithms, credential types, CSC/SCAL profile, formats, TSA, status and evidence support;
2. `startEnrollment()` / `completeEnrollment()` — отделен, user-initiated lifecycle;
3. `createAuthorizationChallenge(dtbsr, keyRef, context)`;
4. `sign(authorizationEvidence, dtbsr, formatProfile)`;
5. `getTransactionEvidence(transactionRef)`;
6. `getCredentialStatus()` / `suspend()` / `revoke()` когато договорът го позволява;
7. `health()` без user-specific probes.

Wallet UI не съдържа provider-specific logic извън branded consent и
capability-driven fields.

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
