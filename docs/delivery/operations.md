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
- 1 QTSP integration само ако `CAP-034`/`CAP-035` са избрани; иначе QES
  adapter-ът и enrollment/signing routes остават доказано изключени.

Това е тестова цел, не production forecast.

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
- privacy budget/review за всяка нова метрика;
- dashboards за issuance failure, status freshness, RP certificate failures и
  core release-log consistency; QTSP и identity-event dashboards само когато
  съответните conditional profiles са избрани.

Забранено е trace/log sampling на request/response body за credential,
presentation, onboarding и QES операции.

## Retention profile

Точните временни стойности за operational logs, security audit и validation
reports се поддържат само в [Q-14](../governance/decision-register.md#q-14). След `DEC-014` те се
заменят с одобрен retention schedule; тук остават само domain-specific
изключенията и ограниченията, които не произтичат от този временен default.

| Данни | Operational rule |
|---|---|
| RP registration, certificate issuance и последващи промени | 10 години по 2025/848, чл. 10; не се заменя от общите pilot defaults |
| transient issuance cache | максимум 15 минути или до transaction completion |
| binary release-manifest transparency по `CAP-052` | безсрочно само за allowlisted public build data; identity/issuance/signing commitments не наследяват този срок |
| conditional issuance/QES commitments | retention не се фиксира преди DPIA; pilot environment може да се reset-ва с архивиран test evidence |

Нито едно pilot правило не се пренася автоматично в production.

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

1. detect и preserve evidence;
2. freeze affected release/key/profile;
3. freeze-ни affected project services/releases като internal containment и приложи `PROJECT_LOCAL_HOLD` само като reversible project gate; formal `SOLUTION_SUSPENDED`, provision/activation stop и terminal Wallet Unit/credential revocation се прилагат само след отделното competent-actor decision и приложимата issuer policy;
4. publish signed incident marker и status update;
5. notify competent institutional actors и засегнатите потребители по приложимата процедура;
6. rotate/rebuild/re-attest;
7. independently verify recovery;
8. publish post-incident report с личните/защитените данни премахнати;
9. add regression tests.

SEV-1 runbooks покриват компрометиран issuer key, compromised release, RP CA
compromise, log equivocation, mass device vulnerability и QTSP
unauthorized-signing evidence.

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
- security vulnerability disclosure;
- certificate/key rotation;
- disaster restore.
