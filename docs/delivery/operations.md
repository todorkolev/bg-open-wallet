# Operations и resilience

[← Delivery и assurance](README.md) · [Wiki начало](../README.md) · [Рискове →](../governance/risks.md)

Тази страница е каноничният operational profile за пилота. Стойностите са
engineering targets, не production SLO или правно одобрени retention срокове.

## Pilot capacity profile

- cohort size и use cases: текущият временен default е само в
  [Q-03](../governance/decision-register.md#q-03);
- 1 000 едновременни активни сесии;
- burst 100 API requests/s на public services;
- 1 000 000 identity-transaction transparency entries само ако `CAP-050` е
  избран; binary release-manifest commitments по `CAP-052` остават enabled,
  а неизбраните PID/QES event types имат disabled/gate evidence;
- поне 20 регистрирани RPs;
- поне 2 PID credential formats;
- поне 2 independently admitted external-QTSP integrations само ако бъдещ
  `V1-B` избере `CAP-034`/`CAP-035`; иначе QES adapter-ът и
  enrollment/signing routes остават доказано изключени.

Това е тестова цел, не production forecast.

## Real-data и privacy authority gate

Докато [Q-14](../governance/decision-register.md#q-14) е `OPEN`, всички
identity-bearing development, tests, support, observability и statistics flows
използват isolated synthetic identities и synthetic source records. Забранени
са production-like personal fixtures, real authoritative-source connectors,
real RP presentation data и imported production log/trace/crash samples.

Real-data flag или connector може да бъде активиран само за exact environment,
use case, data classes и срок след immutable evidence за:

- Q-01 per-processing actor/controller allocation и rights/breach owners;
- Q-03 approved cohort/use cases и notices;
- Q-10 RP purpose, identity necessity, allowed attributes, retention/recipient
  and alternative-path review;
- Q-14 inventory, Articles 6/9 bases, RoPA, approved DPIA, recorded independent
  DPO opinion,
  residual-risk/Article 36 disposition, retention/deletion, recipients/transfers
  and signed authority;
- Q-25 hosting, subprocessor, location, remote-support, egress, backup and exit
  boundary;
- green privacy negative tests and an exercised kill switch.

Approval-ът има owner, issued/expiry timestamps, environment, allowed
data/purposes, rollback owner и immutable evidence URI. Scope или source change
затваря flag-а, докато currentness, DPIA и regression review се повторят.

## SLO, latency и recovery

| Показател | Pilot target |
|---|---|
| Monthly availability на core online APIs | 99.5% без предварително обявени maintenance windows |
| Status/trust read endpoints | 99.9% target |
| p95 internal API latency | < 500 ms без външна dependency |
| p95 PID issuance | < 10 s след наличен authoritative response |
| p95 online presentation wallet processing | < 2 s без user think time |
| p95 QES transaction, когато `CAP-034`/`CAP-035` са избрани | < 30 s без user think time и външен outage |
| RTO | 4 часа |
| RPO | 15 минути за registry/state data; 0 загубени finalized security-audit records |

Production SLO, penalties и operator model са Q-16.

## Observability

- RED/USE service metrics;
- distributed traces само с opaque request/transaction IDs, третирани като D3 до DPIA/empirical unlinkability review;
- structured logs с allowlist на полета;
- security audit отделно от operational logs;
- synthetic transactions със synthetic identities;
- source/SDK/destination allowlist и runtime egress test; third-party analytics,
  advertising identifiers и unapproved crash/telemetry endpoints са забранени;
- purpose, owner, data classes, legal basis, labels/dimensions, aggregation,
  access and retention review за всяка нова метрика;
- dashboards за issuance failure, status freshness, RP certificate failures и
  core release-log consistency; QTSP и identity-event dashboards само когато
  съответните conditional profiles са избрани.

Забранено е trace/log sampling на request/response body за credential,
presentation, onboarding и QES операции.

### Privacy statistics gate

Operational metric не се нарича anonymous само защото няма име или PID. До
Q-14 approval statistics са synthetic и не съдържат stable user/device/
credential identifier, RP↔user dimension, attribute value, presentation pair
или рядка комбинация от labels.

Всеки proposed non-synthetic aggregate изисква versioned specification с
purpose, exact source fields, population/window, minimum aggregation and
small-cell suppression thresholds, repeated-query/query-budget controls,
access, retention/deletion and re-identification/singling-out test. Exact
thresholds остават `PENDING`; implementation agent не ги измисля. Differential
privacy или друга PET може да се използва само след approved mechanism,
parameters, utility/privacy analysis and independent review; самото ѝ име не е
anonymisation evidence. Raw events не се пазят само за да се преизчисли
статистика, освен ако Q-14 одобри отделен purpose/retention control.

## Retention profile

Точните временни стойности за operational logs, security audit и validation
reports се поддържат само в [Q-14](../governance/decision-register.md#q-14). След `DEC-014` те се
заменят с одобрен retention schedule; тук остават само domain-specific
изключенията и ограниченията, които не произтичат от този временен default.

Q-14 candidate-ите 30 дни за operational logs и 180 дни за security audit са
само synthetic capacity-modelling inputs. Те не разрешават data-bearing
runtime, не са minimum periods и не се наследяват от production. Преди
`DEC-014` съответният real-data retention profile е `PENDING`/disabled.

| Данни | Operational rule |
|---|---|
| RP registration, certificate issuance и последващи промени | 10 години по 2025/848, чл. 10, в приложимия temporal scope от 24.12.2026; не се заменя от общите pilot defaults |
| operational logs/traces/metrics | real-data fields and duration `PENDING`; body/payload and cross-RP/user graph prohibited; synthetic-only до Q-14 |
| security audit | отделен purpose/access path; duration `PENDING`; audit need не разрешава credential/presentation/disclosure-authorization payload |
| validation reports | no retention by default; exact approved purpose/basis/scope/duration is required before storage |
| privacy statistics | synthetic-only until approved purpose, aggregation/query/access and retention profile; aggregate output не наследява raw-event retention |
| local wallet transaction history | device-local and user-controlled; no default central sync/provider access; registrar/audit periods do not apply |
| transient issuance cache | максимум 15 минути или до transaction completion |
| binary release-manifest transparency по `CAP-052` | безсрочно само за allowlisted public build data; identity/issuance/signing commitments не наследяват този срок |
| conditional issuance/QES commitments | retention не се фиксира преди DPIA; pilot environment може да се reset-ва с архивиран test evidence |

Всеки approved schedule посочва purpose/source, start event, duration, access,
automatic deletion, backup/archive propagation, restore behavior, legal hold,
disposal evidence и owner. Legal hold е отделно authorised exception с scope,
review и expiry; не е безсрочен default. Restore не може да възстанови expired
data в active processing. Нито едно pilot правило не се пренася автоматично в
production, а qualified preservation и registrar records не разширяват друг
dataset по аналогия.

## Data location, processors и transfers

Q-25 hosting decision не се счита за privacy approval само защото region-ът е
в ЕС. Преди data-bearing deployment има versioned inventory за provider,
processor/subprocessor, controller establishment, storage/replica/backup
location, remote administration/support, telemetry/crash destination,
encryption/key access and every external egress path.

- Unknown subprocessor, support country, vendor control plane, backup replica
  или telemetry destination blocks production.
- Article 28 terms, subprocessor change/objection and deletion/return duties are
  mapped to Q-01/Q-14 roles.
- Chapter V mechanism and transfer assessment are recorded where applicable;
  encryption is a safeguard, not automatic proof that no transfer occurs.
- Network egress is default-deny and exercised against the approved inventory;
  emergency support uses PAM, purpose/time bounds and immutable audit.
- Exit exercise exports required state/evidence, rotates or revokes keys,
  verifies successor restore and obtains/verifies deletion evidence for active,
  replica and backup data according to the approved schedule.

## Backup и disaster recovery

- encrypted, immutable backups за registry/state/configuration;
- private wallet keys не се backup-ват centrally;
- HSM keys следват сертифицирана backup/replication процедура;
- restore test минимум веднъж на milestone след M1;
- disaster exercise преди M5;
- separate credentials и accounts за backup operator;
- backup restore не заобикаля audit, key version или revocation state.

## Upgrade и rollback

- release има approved provenance и policy compatibility;
- wallet валидира минимална допустима версия и blocked versions;
- data migration е versioned, transactional и tested;
- non-exportable key остава в secure hardware; при невъзможна migration credential се reissue-ва;
- rollback е разрешен само към неподправена и неподлежаща на security block версия;
- backend key/state migration използва HSM/TEE-supported secure transfer или documented re-key; операторът не получава plaintext keys.

## Incident response

Атомарните `INC-001`–`INC-007` задължения са в
[controlled incident requirements](../requirements/incidents.md). Вътрешният
процес, който осигурява данните и действията за тях, е:

| Internal severity | Triage meaning |
|---|---|
| `SEV-1` | Потвърден или вероятен systemic compromise, unauthorized signature/issuance, mass privacy impact, trust-root/release compromise или критична недостъпност. |
| `SEV-2` | High-impact, но ограничен incident или сериозна деградация без потвърден systemic compromise. |
| `SEV-3` | Contained defect/incident с workaround и без известен compromise на ключове, trust или personal-data boundary. |
| `SEV-4` | Minor operational defect или low-risk event за стандартния backlog. |

Тази severity скала управлява вътрешната реакция; тя не заменя legal breach
assessment, supervisory decision или приложимите notification срокове.

Една immutable incident timeline поддържа отделни applicability/risk решения;
тя не слива следните режими в един generic SLA:

| Regime | Controlled decision/evidence |
|---|---|
| GDPR Article 33 | Controller notification to competent DPA without undue delay and, where feasible, within 72 hours when required; processor-to-controller notice, risk assessment, documented non-notification or late explanation |
| GDPR Article 34 | Separate likely-high-risk decision and communication to affected data subjects without undue delay, including separately reviewed exceptions and mitigation |
| Regulation 2025/847 | Competent-actor suspension/re-establishment/withdrawal decisions, applicable 24-hour/72-hour/three-month clocks, Commission/SPOC/CIRAS/users/RP packages and dispatch evidence |
| NIS2/national incident law | `PENDING` exact Bulgarian actor/entity/transposition review; not inferred from wallet or GDPR classification |

Recipient packages are minimised per regime. A support ticket, browser/e-mail/
phone hand-off or local `Completed` transaction does not prove regulatory
delivery, DPA action or completed erasure.

1. detect и preserve evidence;
2. freeze affected release/key/profile;
3. freeze-ни affected project services/releases като internal containment и приложи `PROJECT_LOCAL_HOLD` само като reversible project gate; formal `SOLUTION_SUSPENDED`, provision/activation stop и terminal Wallet Unit/credential revocation се прилагат само след отделното competent-actor decision и приложимата issuer policy;
4. publish signed incident marker и status update;
5. run each applicable GDPR/wallet/national decision tree and notify only the
   required recipients with its own clock, approval, minimised package and
   dispatch/receipt evidence;
6. rotate/rebuild/re-attest;
7. independently verify recovery;
8. publish post-incident report с личните/защитените данни премахнати;
9. add regression tests.

SEV-1 runbooks покриват компрометиран issuer key, compromised release, RP CA
compromise, log equivocation, mass device vulnerability и QTSP
unauthorized-signing evidence.

## Currentness и release preflight

Преди privacy/profile freeze, first real-data activation, всеки release
candidate и CAB handoff Legal baseline owner записва immutable OJ/ELI/source
IDs, publication/application dates, guidance/TS pins, detected time and
`change-watch` dispositions. C1/C2 trigger freezes impacted capability, прави
clause/profile diff, връща affected trace controls поне до `PLANNED` и изисква
legal/technical/privacy regression review. Draft/national consultation или
moving guidance никога не се прилага като binding hotfix.

## Accessibility и localization

- Bulgarian е primary language; English е задължителен interoperability/support language;
- terminology е централизирана и versioned;
- critical screens минават screen-reader, dynamic text, contrast, keyboard/switch и cognitive clarity tests;
- legal/purpose text има short и full variant;
- user-facing errors избягват protocol jargon и съдържат actionable next step;
- accessibility regression е release gate.

## Задължителни runbooks

- compromised signing/release key;
- Wallet Solution suspension и отделна mass project-service-freeze/Wallet Unit revocation-decision procedure;
- RP CA or registry incident;
- authoritative-source outage;
- status/trust outage;
- QTSP outage/unauthorized transaction report, ако QES capability е избрана;
- binary release-transparency inconsistency; допълнителни identity-transaction
  event types само ако `CAP-050` е избран;
- 2025/847 Commission/SPOC/CIRAS and affected-user/RP notification deadlines, retry and dispatch evidence;
- failed deployment/rollback;
- data-subject request;
- GDPR Articles 33–34 breach assessment/notification, отделно от 2025/847;
- real-data authority expiry/kill switch и source/currentness-triggered freeze;
- privacy-statistics small-cell/repeated-query or telemetry-egress leakage;
- processor/subprocessor/remote-support transfer and provider exit/deletion;
- security vulnerability disclosure;
- certificate/key rotation;
- disaster restore.
