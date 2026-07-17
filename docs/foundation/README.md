# Обхват и цел

[← Wiki начало](../README.md) · [Следва: правна и техническа база →](baseline.md)

**В тази секция:** [Правна и техническа база](baseline.md) · [Речник](glossary.md)

## Цел

Да се изгради работещ технически пилот на българска EUDI Wallet екосистема.
Обхватът, success criteria и институционалните граници по-долу са канонични за
пилота и не представляват production или certification claim.

```mermaid
mindmap
  root((Технически пилот))
    Wallet
      Android
      iOS
      PID и EAA
      Presentation
      Local history
    Държавни услуги
      PID Provider
      Wallet Provider
      RP Registry
      Trust и Status
      Validation API
    КЕП
      QTSP adapter
      Device authorization
      Signature validation
    Assurance
      Tests
      SBOM и provenance
      Threat models
      Compliance traceability
      Evidence pack
```

## Допълнителни MVP boundaries

Задължителните functional и assurance резултати са обобщени чрез
`SUC-001`–`SUC-012` по-долу и се извеждат от каноничните requirements/ACC.
Допълнителните scope/gate решения са:

- един PID issuer, един canonical PID attribute set и поне два RP use cases;
- online presentation по OpenID4VP + пинован ISO/IEC 18013-7 profile и
  proximity presentation по ISO/IEC 18013-5;
- wallet-to-wallet presentation по approved immutable TS9 profile; Q-26 блокира
  M5, а capability остава disabled преди решението;
- TS10 migration/export, disabled до Q-27/DEC-027; final ACC-022 pass изисква
  approved immutable profile, който reconcile-ва ARF Mig_03a с exact TS10
  schema;
- Q-13/DEC-013-gated multiple-unit model, project hold и replacement relation;
- един generic validation API;
- binary transparency и request-correlated issuance/signing commitments.

> [!IMPORTANT]
> MVP използва synthetic identities и synthetic authentic-source data, докато
> няма изрично институционално разрешение за реални данни, определени
> controller/processor роли, notices, access controls, incident/support процес
> и одобрена DPIA. Наличието на работещ flow не отменя тази граница.

## Какво не е обещано

- издаване на сертификат за съответствие, нотификация към Европейската комисия
  или създаване на национална certification scheme;
- окончателно правно определяне на Wallet Provider, supervisory body,
  controllers/processors и budget/production operator model;
- изграждане на собствен HSM/rQSCD, собствен QTSP или собствена
  криптографска реализация на OpenID4VC, mdoc, SD-JWT, QSCD или SCAL2;
- нова национална eID схема или production rollout за цялото население;
- migration на всички държавни услуги и всички частни relying parties;
- SIM/PKI-SIM, threshold-signing или blockchain-anchoring инфраструктура;
- NFC подписване преди доказване на условията по Q-19;
- всички sector QEAA attestations в MVP; опционален домейн изисква Q-22;
- централизирана история на използванията;
- identity-wide detection на всяко паралелно издаване, докато Q-08 не е решен.

## Критерий за готовност

Пилотът се счита за готов само ако едновременно са изпълнени следните условия:

`SUC-###` са non-normative readiness rollups, не нови requirements. Статусът им
се извежда от посочените controlled groups, acceptance scenarios и evidence;
не се поддържа отделно.

| ID | Критерий | Канонични verification източници |
|---|---|---|
| <a id="suc-001"></a>SUC-001 | Android и iOS портфейлите завършват активация, PID issuance, online presentation и proximity presentation в поддържан тестов профил. | [WAL-001](../requirements/wallet.md#wal-001), [WAL-003](../requirements/wallet.md#wal-003), [WAL-004](../requirements/wallet.md#wal-004), [WAL-017](../requirements/wallet.md#wal-017); [ACC-001](../requirements/acceptance-criteria.md#acc-001), [ACC-002](../requirements/acceptance-criteria.md#acc-002), [ACC-036](../requirements/acceptance-criteria.md#acc-036) |
| <a id="suc-002"></a>SUC-002 | PID се издава в ISO/IEC 18013-5 mdoc и в SD-JWT VC профила на отделно пинованите ARF и PID Rulebook sources; traceability записът отделно мапва втория профил към правната референция към W3C VCDM 1.1, но съответствието не се счита за установено преди пинован clause-level mapping и independent review. | [WAL-003](../requirements/wallet.md#wal-003), [SRV-002](../requirements/services.md#srv-002), [ACC-002](../requirements/acceptance-criteria.md#acc-002), [traceability](../evidence/traceability.csv) |
| <a id="suc-003"></a>SUC-003 | Регистрирана RP може да заяви само предварително деклариран набор атрибути; нерегистрирана или несъответстваща заявка се блокира. | [WAL-005](../requirements/wallet.md#wal-005), [WAL-008](../requirements/wallet.md#wal-008), [SRV-007](../requirements/services.md#srv-007), [SRV-008](../requirements/services.md#srv-008); [ACC-003](../requirements/acceptance-criteria.md#acc-003)–[ACC-005](../requirements/acceptance-criteria.md#acc-005), [ACC-020](../requirements/acceptance-criteria.md#acc-020) |
| <a id="suc-004"></a>SUC-004 | Един end-to-end rQES поток работи с реален или квалифициран pre-production QTSP endpoint и device-bound authorization evidence. | [WAL-011](../requirements/wallet.md#wal-011), [WAL-012](../requirements/wallet.md#wal-012), [WAL-027](../requirements/wallet.md#wal-027), [SRV-011](../requirements/services.md#srv-011); [ACC-009](../requirements/acceptance-criteria.md#acc-009), [ACC-010](../requirements/acceptance-criteria.md#acc-010), [ACC-037](../requirements/acceptance-criteria.md#acc-037) |
| <a id="suc-005"></a>SUC-005 | Загубено устройство може да бъде отнето и заменено без пренасяне на wallet private keys. | [WAL-010](../requirements/wallet.md#wal-010), [SRV-005](../requirements/services.md#srv-005), [SRV-017](../requirements/services.md#srv-017); [ACC-008](../requirements/acceptance-criteria.md#acc-008), [ACC-044](../requirements/acceptance-criteria.md#acc-044) |
| <a id="suc-006"></a>SUC-006 | Credential/PID/Wallet Unit validity и revocation, както и приложимите Wallet Solution/RP registration suspension states, се проверяват по отделните им online profiles; офлайн представянето прилага документирана freshness политика. | [WAL-016](../requirements/wallet.md#wal-016), [SRV-010](../requirements/services.md#srv-010), [SRV-016](../requirements/services.md#srv-016), [SRV-020](../requirements/services.md#srv-020); [ACC-006](../requirements/acceptance-criteria.md#acc-006), [ACC-007](../requirements/acceptance-criteria.md#acc-007), [ACC-030](../requirements/acceptance-criteria.md#acc-030), [ACC-039](../requirements/acceptance-criteria.md#acc-039) |
| <a id="suc-007"></a>SUC-007 | Няма централизирана история на представянията и няма payload/атрибути в operational logs. | [WAL-009](../requirements/wallet.md#wal-009), [WAL-013](../requirements/wallet.md#wal-013), [DAT-001](../requirements/cross-cutting.md#dat-001), [SRV-012](../requirements/services.md#srv-012); [ACC-013](../requirements/acceptance-criteria.md#acc-013), [ACC-018](../requirements/acceptance-criteria.md#acc-018), [ACC-028](../requirements/acceptance-criteria.md#acc-028) |
| <a id="suc-008"></a>SUC-008 | Всеки компонент има SBOM, provenance, threat model, data inventory, тестове и възпроизводима процедура за build. | [GOV-003](../requirements/cross-cutting.md#gov-003), [SEC-001](../requirements/cross-cutting.md#sec-001), [SUP-001](../requirements/cross-cutting.md#sup-001); [ACC-014](../requirements/acceptance-criteria.md#acc-014), [ACC-026](../requirements/acceptance-criteria.md#acc-026), [ACC-035](../requirements/acceptance-criteria.md#acc-035), [ACC-041](../requirements/acceptance-criteria.md#acc-041) |
| <a id="suc-009"></a>SUC-009 | Всички `ACC-001`–`ACC-045` са зелени в приложимите CI и отделни staging проверки. | [Acceptance catalog](../requirements/acceptance-criteria.md), [verification levels](../delivery/README.md#нива-на-проверка), immutable result URIs in [evidence](../evidence/README.md) |
| <a id="suc-010"></a>SUC-010 | Evidence pack съдържа traceability от правно/ARF изискване до компонент, тест и резултат. | [Traceability schema](../evidence/README.md), [traceability.csv](../evidence/traceability.csv), [evidence pack](../delivery/README.md#evidence-pack) |
| <a id="suc-011"></a>SUC-011 | Независим security review не съдържа нерешен Critical/High проблем. | [SEC-001](../requirements/cross-cutting.md#sec-001), [ACC-035](../requirements/acceptance-criteria.md#acc-035), [security exit gate](../architecture/security-and-privacy.md#security-exit-gate) |
| <a id="suc-012"></a>SUC-012 | Институционалните блокери са ясно отделени от техническите резултати; не се твърди получена сертификация или нотификация. | [Decision register](../governance/decision-register.md), [risk register](../governance/risks.md), [compliance gap assessment](../compliance/gap-assessment-2026-07-17.md) |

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
| QTSP/rQES provider | QES identification/certificate, rQSCD, SAM/HSM signing и timestamping. | Няма hidden enrollment или production signing без валиден SAD и approved testable AER-to-SAM mapping; simulator evidence не се представя като production enforcement. |
| Relying Party | Заявява предварително регистрирани attributes за конкретна purpose. | Няма overasking или reuse извън declared purpose. |
| Wallet user | Контролира activation, disclosure, pseudonyms и signature authorization. | Не делегира device-bound key чрез export. |
| CAB / certification body | Оценява съответствието в приложимите scope и scheme. | Остава външен за implementation team. |
| Supervisory body | Упражнява надзор и incident measures. | Остава външен за implementation team. |
| Independent witnesses/auditors | Наблюдават checkpoints, releases и evidence. | Не получават personal data или wallet secrets. |

Дори една институция да изпълнява няколко роли, ключовете, policies,
deployment identities, approval groups и audit scopes остават разделени.
