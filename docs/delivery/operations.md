# Operations и resilience

[← Delivery и assurance](README.md) · [Wiki начало](../README.md) · [Рискове →](../governance/risks.md)

Тази страница е operational engineering profile-ът за
`SYNTHETIC_E2E_V1`. Стойностите са isolated test targets, не
production SLO, official-pilot capacity или правно одобрени real-data retention срокове.

## Pilot capacity profile

- 100 deterministic synthetic personas и capacity model до 10 000 Wallet
  Units по `DEC-003` и
  [machine profile](../../baseline/test-profiles/onboarding-synthetic-v1.yaml);
- два functional RP records/use cases: online synthetic e-government login и
  proximity synthetic age-over-18 check;
- 1 000 едновременни активни сесии;
- burst 100 API requests/s на public services;
- binary release-manifest commitments по `CAP-052`; няма PID/QES/
  identity-event call, queue, precomputation или capacity target по `DEC-008`;
- поне 2 PID credential formats;
- поне 2 independently admitted external-QTSP integrations само ако бъдещ
  `V1-B` избере `CAP-034`/`CAP-035`; иначе QES adapter-ът и
  enrollment/signing routes остават доказано изключени.

Това е тестова цел, не production forecast.

## Synthetic transport runbook boundary

Run bootstrap-ът създава и заключва exact
`synthetic-run-transport-v1` преди traffic: CoreDNS 1.14.6 zone digest,
24 exact lowercase authorities, един edge address, `TRANSPORT_TLS` root/
leaf digests, SAN set, Nginx/OpenSSL3 provider/token/key и run-start/
teardown+31d horizon. Root-ът и edge leaf-ът са maximum61d. Manager-ът
доставя `transport-root.der` out of band с bootstrap JWS; operator-ът не
публикува discovery URL и не променя system/global trust store.
Client lane-ът първо верифицира bootstrap с external SPKI pin,
после exact DER/SPKI/validity/logical-key/purpose/trust-row и scoped
hostname policy.

Preflight и acceptance доказват TLS-only 1.3, двете exact suites,
ALPN `h2,http/1.1`, PoA `h2`, disabled zero-RTT/resumption, fresh
`CertificateVerify`, exact SAN/SNI/authority/Host, authoritative NXDOMAIN за
unknown name и нула public fallback. Edge process-ът може само read/sign с
opaque TLS edge key; application process не може да load-не PKCS#11,
да прочете PIN или да получи private key. Всеки mismatch затваря
connection-а без plaintext/file-key/user-bypass fallback.

At exact teardown runbook-ът атомарно премахва dynamic routes и
потвърждава, че само read-only GET/HEAD на exact final
status/trust/time/certification/release/history objects остава; all other
requests са fixed `GONE`. Monitor-ът държи DNS, listener и edge-key
custody до exact teardown+31d, след което спира listener/resolver
scope, унищожава key/PIN/token custody и доказва, че няма нова
connection/private operation. Early operational shutdown не скъсява
вече автентикирания static publication horizon.

## Real-data и privacy authority gate

Съгласно [`DEC-014`](../governance/decisions/DEC-014.md) всички
application-domain development, tests, support, observability и statistics flows
използват isolated generated synthetic identities и source records. Забранени
са production-like personal fixtures, real authoritative-source connectors,
real RP presentation data и imported production log/trace/crash samples. Workforce,
repository и access-audit identifiers не се обявяват за synthetic и следват
отделно applicable privacy/security governance.

`DEC-014` не съдържа real-data flag. Такъв flag или connector може да
бъде създаден само след ново Q-14 decision за exact environment, use
case, data classes и срок с immutable evidence за:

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
| RPO | application-domain synthetic state няма backup/RPO и се пресъздава от deterministic fixtures; 0 загубени finalized security-audit records в рамките на 180-дневния audit window |

Production SLO, penalties и operator model са Q-16.

## Observability

- RED/USE service metrics;
- distributed traces само с opaque request/transaction IDs, третирани като D3 до DPIA/empirical unlinkability review;
- structured logs с allowlist на полета;
- security audit отделно от operational logs;
- synthetic transactions със synthetic identities;
- source/SDK/destination allowlist и runtime egress test; third-party analytics,
  advertising identifiers и unapproved crash/telemetry endpoints са забранени;
- active mobile profile е `synthetic-local-diagnostics-v1`: diagnostic/crash
  state е само локален и ephemeral за максимум 24 часа или до края на test-а
  (което настъпи първо), без raw message/payload; има точно нула network
  endpoints, uploads, manual/user export, remote support, analytics/crash или
  third-party SDK и stable installation correlation;
- purpose, owner, data classes, legal basis, labels/dimensions, aggregation,
  access and retention review за всяка нова метрика;
- dashboards за issuance failure, status freshness, RP certificate failures и
  core release-log consistency; QTSP и identity-event dashboards само когато
  съответните conditional profiles са избрани.

Забранено е trace/log sampling на request/response body за credential,
presentation, onboarding и QES операции.

### Privacy statistics gate

Оперативна метрика не се нарича anonymous само защото няма име или PID.
По `DEC-014` application-domain statistics са synthetic и не съдържат stable user/device/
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

`DEC-014` и machine profile-ът приемат следния complete test-enforcement
schedule за `SYNTHETIC_E2E_V1`. Той е задължителен за synthetic tests, но не
разрешава real-data runtime, не задава legal minimum periods и не се наследява
от production. Real-data retention profile остава disabled до ново Q-14
decision.

| Данни | Operational rule |
|---|---|
| synthetic environment | teardown най-късно 30 дни след създаването |
| durable account/Wallet Unit, PID issuance/lifecycle и signed projections | само до environment teardown (максимум 30 дни); active stores, caches, queues и indexes се purge-ват до 24 часа; application-domain backup/archive/snapshot е забранен |
| transient issuance state | максимум 15 минути или до transaction completion; без backup |
| verifier raw response/decryption key и минимизиран result | максимум 15 минути; one-time consume/delivery и delete след parse/committed delivery; без backup/archive/snapshot |
| operational logs/traces/metrics | synthetic allowlisted fields, 30 дни; body/payload and cross-RP/user graph prohibited; real-data fields/duration disabled |
| security audit | synthetic security fields, separate purpose/access path, 180 дни; audit need не разрешава credential/presentation/disclosure-authorization payload |
| bounded synthetic test evidence | 180 дни и само run-scoped opaque/minimised evidence, от което account/person mapping не може да се възстанови |
| validation reports | не се пазят по default; digest и typed outcome могат да влязат само в bounded test evidence |
| privacy statistics | synthetic-only under `DEC-014`; any non-synthetic use needs approved purpose, aggregation/query/access and retention profile; aggregate output не наследява raw-event retention |
| local wallet transaction history | device-local and user-controlled; no default central sync/provider access; registrar/audit periods do not apply |
| binary release-manifest transparency по `CAP-052` | allowlisted public non-identity records — безсрочно; operational/finalization journal — 30 дни; security/conflict journal — 180 дни; identity/issuance/signing commitments не наследяват тези срокове и са disabled |
| synthetic lifecycle notification | `PKG-TESTKIT` `synthetic-notification-sink-v1`: payload/queue content — до 24 часа; minimum delivery receipt metadata — 30 дни; без backup; само isolated `.test` mailbox, без `EXT-NOTIFY`/human delivery/fallback |
| production RP registrar records | отделен inactive production schedule, включително приложимия 10-годишен срок по 2025/848, чл. 10 от 24.12.2026; никога не се разпространява към synthetic application data |
| conditional issuance/QES commitments | retention не се фиксира преди DPIA и promotion decision; synthetic environment не архивира identity commitments |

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

- за `SYNTHETIC_E2E_V1` application-domain records, включително account/unit,
  PID, signed projection, verifier и notification state, нямат backup,
  archive или snapshot; teardown deletion завършва до 24 часа;
- encrypted, immutable backups за production registry/state се проектират едва
  след отделните Q-14/Q-25 schedule и admission; non-identity configuration и
  release evidence следват собствените си exact retention правила;
- private wallet keys не се backup-ват centrally;
- HSM keys следват сертифицирана backup/replication процедура само в profile,
  който я допуска; active synthetic application/signing keys не получават
  централен backup по подразбиране;
- restore test минимум веднъж на milestone след M1 за store, за който exact
  schedule разрешава backup; synthetic application-domain test-ът доказва
  non-resurrection след purge;
- disaster exercise преди M5;
- separate credentials и accounts за backup operator, когато такъв scope е
  admission-нат;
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
