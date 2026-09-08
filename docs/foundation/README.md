# Обхват и цел

[← Wiki начало](../README.md) · [Следва: правна и техническа база →](baseline.md)

**В тази секция:** [Правна и техническа база](baseline.md) · [Речник](glossary.md)

## Цел

Да се специфицира и изгради пълна българска EUDI Wallet екосистема чрез една
канонична target architecture и контролирани release profiles. Target моделът
включва всички необходими systems, components, external boundaries,
requirements, contracts, journeys, tests и evidence paths. Пилотът е първият
ограничен release profile и не представлява production или certification
claim.

```mermaid
mindmap
  root((Full target architecture))
    Wallet
      Android
      iOS
      PID и EAA
      Presentation
      Local history
    Държавни услуги
      PID Provider
      Attestation Provider
      Wallet Provider
      Verifier и registrars
      Provider notification и catalogues
      Trust и Status
      Validation API
    КЕП
      QTSP adapter
      Device authorization
      Signature validation
      Future own-QTSP target
    Assurance
      IAM, keys и control plane
      Observability и incident orchestration
      Tests
      SBOM и provenance
      Threat models
      Compliance traceability
      Evidence pack
```

## Активен технически implementation profile

`SYNTHETIC_E2E_V1` е приетият execution/data overlay върху
непроменения `V1-A_SYNTHETIC_SIGNING_ONLY`. Той разрешава production-shaped
source code за пълния onboarding→PID→presentation→validation→recovery
поток, но само с generated synthetic identities, test roots и заменяеми
external-role adapters. Профилът изрично забранява real/
production-like personal data, production use и regulatory, LoA High,
certification и qualified-service claims.

Точните стойности са в
[`baseline/test-profiles/onboarding-synthetic-v1.yaml`](../../baseline/test-profiles/onboarding-synthetic-v1.yaml),
а редът G1→G2→G3 и promotion gates са в
[onboarding implementation plan](../delivery/onboarding-implementation-plan.md).
Нерешените институционални въпроси блокират G4–G6, не G1–G3.

## Pilot release profile

Functional и assurance резултатите са обобщени чрез `SUC-001`–`SUC-012`
по-долу и се извеждат от каноничните requirements/ACC. Всеки rollup се оценява
според каноничната [pilot capability matrix](../architecture/release-profiles.md):
`ENABLED` изисква пълния applicable functional evidence, неизбрано
`CONDITIONAL` и `DISABLED` изискват зелен disabled/gate test, а избрано
`CONDITIONAL` изисква посочения decision/profile и пълния applicable evidence.
Тези scope/gate решения ограничават първия SYNTHETIC_E2E_V1 pilot release, но не премахват
capability records или component boundaries от target архитектурата:

- един PID issuer, един canonical PID attribute set и поне два RP use cases;
- една wallet-initiated OpenID4VCI authorization transaction за PID с точно две
  отделни ordered single-format requests — `PID_MDOC`, после
  `PID_SD_JWT_VC`; mixed-format PID batch и partial-success reuse са забранени;
- `SVC-ATTEST` издава exact synthetic proof-of-age batch: 30 single-use,
  30-дневни `eu.europa.ec.av.1` mdocs, всеки с fresh P-256 key и единствено
  issuer-signed boolean `age_over_18`; AV snapshot `3a213e8f…` е bounded
  data-model/batch input, не production или proximity profile;
- online presentation по OpenID4VP 1.0 Final + HAIP 1.0 Final и SD-JWT VC
  draft-13; proximity presentation е project synthetic ISO/IEC 18013-5
  forward-engagement `mdoc:` QR + BLE GATT profile с mandatory ES256 ReaderAuth,
  device signature, един `age_over_18` request, нула runtime network calls и
  fail-closed downgrade; remote mdoc/ISO 18013-7 не е част от active use case;
- wallet-to-wallet (`CAP-029`) и TS10 migration (`CAP-030`) са `DISABLED` за
  SYNTHETIC_E2E_V1; FULL DEC-026/DEC-027 admits scoped W2W/migration, while real authentication/interop remains promotion-gated. Parent M5 passes if
  disabled/gate evidence е зелен;
- SYNTHETIC_E2E_V1 multiple-unit/replacement е `CONDITIONAL`; FULL DEC-013 admits at most two independent units without cloning/primary/WUS; external QES е `DISABLED` в
  active `V1-A_SYNTHETIC_SIGNING_ONLY` и може да стане conditional само чрез бъдещ `V1-B`
  profile след Q-11/Q-18 и provider-admission gates; identity-transaction
  transparency е `CONDITIONAL`, но executable-disabled от `DEC-008` за
  active profile. Binary release-manifest transparency остава enabled
  supply-chain control по `CAP-052`/`SUP-001` с `DEC-017` 2-of-3 witness
  policy;
- signing delivery следва отделния
  [release-profile overlay](../architecture/release-profiles.md#signing-release-profile-overlay):
  V1 не зависи от собствен QTSP, а бъдещите own-QTSP candidate/production
  профили не са текущ qualified-status, certification или readiness claim;
- един generic validation API;
- всички останали `DISABLED`/`CONDITIONAL` способности следват точно
  release-profile матрицата, без мълчаливо scope разширение.

> [!IMPORTANT]
> `DEC-014` фиксира `real_data=NO` за текущата техническа
> имплементация. Official pilot с реални лица/данни изисква ново
> изрично решение, actor/controller allocation, notices, access
> controls, incident/support process и одобрена DPIA. Работещият
> synthetic flow не отменя тази граница.

## Какво target architecture не твърди като готово

- издаване на сертификат за съответствие, нотификация към Европейската комисия
  или създаване на национална certification scheme;
- окончателно правно определяне на Wallet Provider, supervisory body,
  controllers/processors и budget/production operator model;
- готов или qualified собствен QTSP/HSM/rQSCD: това е бъдещ target plan след
  V1, а не V1 dependency или текущ readiness claim; проектът не изгражда
  собствена криптографска реализация на OpenID4VC, mdoc, SD-JWT, QSCD или
  SCAL2;
- нова национална eID схема или production rollout за цялото население;
- migration на всички държавни услуги и всички частни relying parties;
- SIM/PKI-SIM, threshold-signing или blockchain-anchoring инфраструктура;
- NFC подписване преди доказване на условията по Q-19;
- всички sector QEAA attestations в pilot implementation; target архитектурата
  съдържа generic provider/catalogue boundaries, а първият domain изисква Q-22;
- централизирана история на използванията;
- identity-wide detection на всяко паралелно издаване; `DEC-008` го
  изключва от active profile по privacy причини.

## Критерий за готовност

Pilot release profile се счита за готов само ако едновременно са изпълнени
следните условия **съгласно applicability правилата по-горе**. Това не е
Definition of Done за цялата target architecture и неизбрана capability не се
превръща в задължителна само защото има target requirement:

`SUC-###` са non-normative readiness rollups, не нови requirements. Статусът им
се извежда от посочените controlled groups, acceptance scenarios и evidence;
не се поддържа отделно.

| ID | Критерий | Канонични verification източници |
|---|---|---|
| <a id="suc-001"></a>SUC-001 | Android и iOS портфейлите завършват активация, двуформатното PID issuance, отделното 30-item single-use proof-of-age issuance, online presentation и exact QR/BLE proximity presentation в поддържания synthetic профил. | [WAL-001](../requirements/wallet.md#wal-001), [WAL-003](../requirements/wallet.md#wal-003), [WAL-004](../requirements/wallet.md#wal-004), [WAL-017](../requirements/wallet.md#wal-017); [ACC-001](../requirements/acceptance-criteria.md#acc-001), [ACC-002](../requirements/acceptance-criteria.md#acc-002), [ACC-036](../requirements/acceptance-criteria.md#acc-036) |
| <a id="suc-002"></a>SUC-002 | PID mdoc и SD-JWT VC се издават от един immutable `CanonicalPidRecord` в една authorization transaction, но с две отделни single-format requests и fresh key/proof/nonce за всяка. Профилът използва отделно пинованите ARF и PID Rulebook sources; traceability записът мапва втория формат към правната референция към W3C VCDM 1.1, без production-conformance claim преди clause-level mapping и independent review. | [WAL-003](../requirements/wallet.md#wal-003), [SRV-002](../requirements/services.md#srv-002), [ACC-002](../requirements/acceptance-criteria.md#acc-002), [traceability](../evidence/traceability.csv) |
| <a id="suc-003"></a>SUC-003 | Регистрирана RP може да заяви само предварително деклариран набор атрибути; нерегистрирана или несъответстваща заявка се блокира. | [WAL-005](../requirements/wallet.md#wal-005), [WAL-008](../requirements/wallet.md#wal-008), [SRV-007](../requirements/services.md#srv-007), [SRV-008](../requirements/services.md#srv-008); [ACC-003](../requirements/acceptance-criteria.md#acc-003)–[ACC-005](../requirements/acceptance-criteria.md#acc-005), [ACC-020](../requirements/acceptance-criteria.md#acc-020) |
| <a id="suc-004"></a>SUC-004 | **Conditional (`CAP-034`/`CAP-035`):** приложимият [signing overlay](../architecture/release-profiles.md#signing-release-profile-overlay) е избран изрично; преди V1-B activation поне два реални external QTSP providers независимо минават еднакви admission/qualification/contract/conformance gates, а user-selected provider изпълнява одобрения end-to-end authorization flow. При V1-A QES adapter/feature path е доказано disabled. Нито един pilot резултат не е own-QTSP или production qualified claim. | [Release profile](../architecture/release-profiles.md#pilot-capability-matrix); [WAL-011](../requirements/wallet.md#wal-011), [WAL-012](../requirements/wallet.md#wal-012), [WAL-027](../requirements/wallet.md#wal-027), [SRV-011](../requirements/services.md#srv-011); [ACC-009](../requirements/acceptance-criteria.md#acc-009), [ACC-010](../requirements/acceptance-criteria.md#acc-010), [ACC-037](../requirements/acceptance-criteria.md#acc-037) |
| <a id="suc-005"></a>SUC-005 | Без достъп до изгубеното устройство регистрираният holder може да се автентикира през независим канал, да приложи safety hold и да поиска terminal Wallet Unit revocation без пренасяне на wallet private keys. Multiple-unit entitlement и replacement relation са задължителни само ако conditional `CAP-005` е избран; иначе extension path-ът има зелен disabled/gate test. | [Release profile](../architecture/release-profiles.md#pilot-capability-matrix); [WAL-010](../requirements/wallet.md#wal-010), [SRV-005](../requirements/services.md#srv-005), [SRV-017](../requirements/services.md#srv-017), [SRV-029](../requirements/services.md#srv-029); [ACC-008](../requirements/acceptance-criteria.md#acc-008), [ACC-044](../requirements/acceptance-criteria.md#acc-044), [ACC-055](../requirements/acceptance-criteria.md#acc-055) |
| <a id="suc-006"></a>SUC-006 | Credential/PID/Wallet Unit validity и revocation, както и приложимите Wallet Solution/RP registration suspension states, се проверяват по отделните им online profiles; offline flow използва ES256 signed-time chain, `signed UTC + monotonic delta`, 24h/1h LOW/ELEVATED bounds и hard fail при reboot-state loss, rollback или chain break. | [WAL-016](../requirements/wallet.md#wal-016), [SRV-010](../requirements/services.md#srv-010), [SRV-016](../requirements/services.md#srv-016), [SRV-020](../requirements/services.md#srv-020); [ACC-006](../requirements/acceptance-criteria.md#acc-006), [ACC-007](../requirements/acceptance-criteria.md#acc-007), [ACC-030](../requirements/acceptance-criteria.md#acc-030), [ACC-039](../requirements/acceptance-criteria.md#acc-039) |
| <a id="suc-007"></a>SUC-007 | Няма централизирана история на представянията, issuer/provider phone-home или joinable payload/network metadata в operational logs, traces, crash, edge или support systems. | [WAL-009](../requirements/wallet.md#wal-009), [WAL-013](../requirements/wallet.md#wal-013), [DAT-001](../requirements/cross-cutting.md#dat-001), [DAT-002](../requirements/cross-cutting.md#dat-002), [DAT-003](../requirements/cross-cutting.md#dat-003), [SRV-012](../requirements/services.md#srv-012); [ACC-013](../requirements/acceptance-criteria.md#acc-013), [ACC-018](../requirements/acceptance-criteria.md#acc-018), [ACC-028](../requirements/acceptance-criteria.md#acc-028), [ACC-063](../requirements/acceptance-criteria.md#acc-063)–[ACC-065](../requirements/acceptance-criteria.md#acc-065) |
| <a id="suc-008"></a>SUC-008 | Всеки component, който е enabled, deployed или използван като dependency в избрания pilot profile, има SBOM, provenance, threat model, data inventory, тестове и възпроизводима процедура за build; неизбраните target dossiers не се представят като изградени. | [GOV-003](../requirements/cross-cutting.md#gov-003), [SEC-001](../requirements/cross-cutting.md#sec-001), [SUP-001](../requirements/cross-cutting.md#sup-001); [ACC-014](../requirements/acceptance-criteria.md#acc-014), [ACC-026](../requirements/acceptance-criteria.md#acc-026), [ACC-035](../requirements/acceptance-criteria.md#acc-035), [ACC-041](../requirements/acceptance-criteria.md#acc-041) |
| <a id="suc-009"></a>SUC-009 | Всички `ACC-001`–`ACC-070`, приложими към избрания release profile, са зелени; conditional/future capability има зелен disabled/gate test, докато не бъде включена. | [Acceptance catalog](../requirements/acceptance-criteria.md), [verification levels](../delivery/README.md#нива-на-проверка), immutable result URIs in [evidence](../evidence/README.md) |
| <a id="suc-010"></a>SUC-010 | Evidence pack съдържа traceability от правно/ARF изискване до компонент, тест и резултат. | [Traceability schema](../evidence/README.md), [traceability.csv](../evidence/traceability.csv), [evidence pack](../delivery/README.md#evidence-pack) |
| <a id="suc-011"></a>SUC-011 | Независим security review не съдържа нерешен Critical/High проблем. | [SEC-001](../requirements/cross-cutting.md#sec-001), [ACC-035](../requirements/acceptance-criteria.md#acc-035), [security exit gate](../architecture/security-and-privacy.md#security-exit-gate) |
| <a id="suc-012"></a>SUC-012 | Институционалните блокери са ясно отделени от техническите резултати; не се твърди получена сертификация или нотификация. | [Decision register](../governance/decision-register.md), [risk register](../governance/risks.md), [compliance gap assessment](../compliance/gap-assessment.md) |

Real-data pilot не е готов преди изричното DPIA/institutional gate по-горе,
дори всички технически критерии да са зелени.

## Водещи принципи

| Принцип | Практическо следствие |
|---|---|
| Reuse before rewrite | EUDI RI и зрели OpenID/ETSI библиотеки се адаптират; не се пише собствена криптография. |
| Минимално security-critical ядро; изрична граница на оценка | Security-critical кодът е малък, изолиран и с по-бавен release cadence. Това подпомага оценимостта, но приложимата national scheme/CAB определя целия TOE, включително засегнатите software, hardware, services, settings, configurations и operational processes. |
| Privacy by construction | Няма централен usage graph или hidden analytics; лични атрибути са забранени в logs, traces, crash reports и transparency entries, а останалите identifiers, commitments и retention се класифицират по Q-14/DPIA. |
| Explicit trust | Всеки trust root, operator capability и external dependency е записан; „zero trust“ не заменя анализа. |
| Fail closed for trust; fail usable for UX | Неясен issuer, RP, status или attestation блокира чувствителната операция, но local dashboard и несекретните функции остават достъпни. |
| Сменяемост | QTSP, registry adapters, log engine, notification channel и hosting platform са зад стабилни interfaces. |
| Evidence as code | Изискване без тест или описано manual evidence не е завършено. |
| No hidden operator path | Admin операциите използват същите policies, audit и four-eyes controls; няма support override за издаване или подписване от името на user. |
| Open-source licensing като release gate | Приложимият application software има explicit open-source license и published source; допустимите third-party ограничения са видими в SBOM/license register и не се прикриват с общ open-source claim. |
| Interoperability over novelty | Нестандартно extension не се активира в production profile без negotiation, versioning и fallback. |

## Основни роли

```mermaid
flowchart TB
    User[Wallet user] --> Wallet[Wallet unit]
    WP[Wallet Provider] --> Wallet
    PID[PID Provider] --> Wallet
    Wallet --> RP[Relying Party]
    Registrar[RP Registrar] --> RP
    AccessCA[RP Access-Certificate Provider] --> RP
    RegistrationCA[Optional RP Registration-Certificate Provider] --> RP
    Trust[Trust-list operator] --> Wallet
    Status[Status operator] --> Wallet
    Wallet --> QTSP[QTSP / rQES provider]
    CAB[CAB] -. оценява .-> WP
    Supervisor[Supervisory body] -. надзирава .-> WP
    Witness[Independent witness] -. проверява checkpoints .-> TLOG[Transparency Service]
```

| Роля | Отговорност | Забранено/ограничено |
|---|---|---|
| Wallet Provider | Издава и управлява wallet units и приложението; издава WIA/KA по пинования TS3 profile; recovery и validation mechanisms. | Няма достъп до presentation history и не подписва вместо user. |
| PID Provider | Извлича attributes от authentic sources и издава PID. | Не пази RP transaction history и не издава извън registered wallet/session policy. |
| RP Registrar | Регистрира RP, intended use и допустими attributes; поддържа national register и десетгодишните records. | Не се слива автоматично с certificate providers или с органа, който оценява legal basis. |
| RP Access-Certificate Provider | Издава и отнема RP authentication/validation certificate. | Access certificate не е автоматично пълен носител на intended-use/attribute policy. |
| RP Registration-Certificate Provider | При national mandate издава optional certificate за registered intended use и attributes. | Не заменя access certificate и не разширява registered intended use. |
| Trust-list operator | Публикува national trust anchors и notification data. | Не одобрява еднолично application releases. |
| Status operator | Публикува minimally linkable validity/revocation status по конкретния profile. | Не създава generic suspension state и не приема stable subject ID в public endpoint. |
| QTSP/rQES provider | QES identification/certificate, rQSCD, evaluated SAD/SAM signing path и timestamping; във V1-B е external boundary, а own-QTSP ownership е само future target. | Няма hidden enrollment или production signing без валиден evaluated authorization path. Legacy/project AER не заменя SAD/SAM enforcement, а simulator и V2 candidate evidence не се представят като production или qualified status. |
| Relying Party | Заявява предварително регистрирани attributes за конкретна purpose. | Няма overasking или reuse извън declared purpose. |
| Wallet user | Контролира activation, disclosure, pseudonyms и signature authorization. | Не делегира device-bound key чрез export. |
| CAB / certification body | Оценява съответствието в приложимите scope и scheme. | Остава външен за implementation team. |
| Supervisory body | Упражнява надзор и incident measures. | Остава външен за implementation team. |
| Independent witnesses/auditors | Наблюдават checkpoints, releases и evidence. | Не получават personal data или wallet secrets. |

Дори една институция да изпълнява няколко роли, ключовете, policies,
deployment identities, approval groups и audit scopes остават разделени.
