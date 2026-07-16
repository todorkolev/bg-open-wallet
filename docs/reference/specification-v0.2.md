# Спецификация: Българска отворена eID екосистема (EUDI Wallet)

> **Каноничен документ:** това е пълната работна спецификация. За визуална
> навигация по теми започнете от [началната страница на документацията](../README.md).
>
> **Версия:** 0.2 — работна архитектурна база  
> **Дата на проверка:** 16.07.2026 г.  
> **Статус:** изпълнима пилотна спецификация с отделен регистър на решенията  
> **Предназначение:** проектиране и имплементация от екип хора и автономни ИИ агенти  
> **Граница:** технически пилот и пакет от доказателства за предварителна оценка; не представлява сертифициран и нотифициран национален портфейл и не е правно становище

---

## 0. Как се чете документът

### 0.1 Маркировки на решенията

| Маркер | Значение |
|---|---|
| ✅ **Фиксирано** | Решението е част от базовия дизайн и агентите го изпълняват. |
| 🟦 **Предложена стойност по подразбиране** | Изпълнението започва с тази стойност, освен ако не бъде прието друго решение. |
| 🔶 **Отворено решение** | Изисква институционално, регулаторно, договорно или високорисково архитектурно решение. |
| ⚠️ **Външна зависимост** | Не може да бъде гарантирано само чрез код в проекта. |

Нормативните думи **ТРЯБВА**, **НЕ ТРЯБВА**, **СЛЕДВА** и **МОЖЕ** се използват в смисъла на задължително изискване, препоръка и разрешена опция. При конфликт правото на ЕС, приложимата национална правна рамка и пинованите стандарти имат предимство пред тази спецификация.

### 0.2 Какво е добавено спрямо предходната версия

В тази версия са попълнени следните липсващи части:

1. нормативна база с правила за пиноване и управление на промени;
2. актьори, отговорности и разделение на ролите;
3. атомарни функционални и нефункционални изисквания с идентификатори;
4. компонентен каталог, репо структура и технологични стойности по подразбиране;
5. интерфейсни договори, грешки, идемпотентност и събития;
6. модел на данните, забранени данни и правила за съхранение;
7. точен обхват и реална гаранция на TEE, transparency журналите и log-gating;
8. жизнени цикли, възстановяване, отнемане и множество wallet instances;
9. модел за изпълнение и самопроверка от автономни агенти;
10. критерии за пилота, тестова стратегия, evidence pack и пътна карта;
11. приоритизиран регистър на оставащите въпроси.

### 0.3 Коригирани прекалено силни твърдения

✅ Следните формулировки са заменени с по-точни гаранции:

- **Remote attestation не се проверява преди всяка HTTP заявка.** Проверява се при установяване на защитена сесия и се кешира за кратък, конфигурируем TTL; за привилегировани операции се изисква прясно доказателство.
- **Log-gating не прави всяко паралелно издаване „конструктивно невъзможно“.** То не позволява на одобрения и атестиран кодов път да завърши издаване без журнален ангажимент. Не покрива алтернативен ключ, алтернативна инфраструктура, неправомерна правна регистрация или компрометиран корен на доверие.
- **TEE плюс автономно публикуване не правят split-view атака невъзможна.** Те намаляват риска, а witnesses, gossip и независимо архивиране правят разминаването откриваемо при записаните допускания.
- **Поверителен hash на ЕГН не е достатъчна защита.** Нискоентропийни идентификатори не се публикуват дори хеширани или със server-known salt.
- **Device authorization evidence не се вгражда безусловно като нестандартен signed attribute.** Вгражда се само при пинован и интероперабилен профил; иначе се използва отделен, подписан и hash-bound evidence object.
- **Reference Implementation не е production baseline.** Тя е изходен код за преизползване, който ТРЯБВА да премине hardening, threat modeling, conformance и независима оценка.

---

## 1. Цел, граници и критерий за успех

### 1.1 Цел

Да се изгради работеща българска пилотна EUDI Wallet екосистема, включваща:

- мобилен портфейл за Android и iOS;
- доставчик на PID;
- Wallet Provider услуги за wallet unit lifecycle и атестации;
- регистър на wallet-relying parties и достъпни удостоверения;
- trust и status инфраструктура;
- интеграция с поне един квалифициран доставчик за отдалечен КЕП;
- валидираща услуга за администрации;
- напречна инфраструктура за build provenance, evidence и ограничена transparency функционалност;
- автоматизирани тестове, документация и пакет за предварителна сертификационна оценка.

### 1.2 Критерий „пилотът е готов“

Пилотът се счита за готов само ако едновременно са изпълнени следните условия:

| ID | Критерий |
|---|---|
| SUC-001 | Android и iOS портфейлите завършват активация, PID issuance, online presentation и proximity presentation в поддържан тестов профил. |
| SUC-002 | PID се издава поне в mdoc и SD-JWT VC профилите, пиновани за пилота. |
| SUC-003 | Регистрирана RP може да заяви само предварително деклариран набор атрибути; нерегистрирана или несъответстваща заявка се блокира. |
| SUC-004 | Един end-to-end rQES поток работи с реален или квалифициран pre-production QTSP endpoint и device-bound authorization evidence. |
| SUC-005 | Загубено устройство може да бъде отнето и заменено без пренасяне на wallet private keys. |
| SUC-006 | Status, suspension и revocation се проверяват онлайн; офлайн представянето прилага документирана freshness политика. |
| SUC-007 | Няма централизирана история на представянията и няма payload/атрибути в operational logs. |
| SUC-008 | Всеки компонент има SBOM, provenance, threat model, data inventory, тестове и възпроизводима процедура за build. |
| SUC-009 | Пълният набор P0 acceptance сценарии е зелен в CI и в отделна staging среда. |
| SUC-010 | Evidence pack съдържа traceability от правно/ARF изискване до компонент, тест и резултат. |
| SUC-011 | Независим security review не съдържа нерешен Critical/High проблем. |
| SUC-012 | Институционалните блокери са ясно отделени от техническите резултати; не се твърди получена сертификация или нотификация. |

### 1.3 Извън обхват

✅ Извън техническия пилот остават:

- издаване на сертификат за съответствие и нотификация към Европейската комисия;
- създаване на национална схема за сертификация;
- правно определяне на Wallet Provider, надзорен орган и бюджетен модел;
- изграждане на собствен HSM/rQSCD или собствен QTSP;
- нова национална eID схема;
- production rollout за цялото население;
- migration на всички държавни услуги и всички частни relying parties;
- собствена криптографска реализация на OpenID4VC, mdoc, SD-JWT, QSCD или SCAL2;
- SIM/PKI-SIM инфраструктура;
- NFC подписване с личната карта, докато не бъдат доказани условията по Q-19;
- секторни атестации извън избрания пилотен QEAA домейн.

---

## 2. Нормативна и техническа база

### 2.1 Правна котва

✅ Основата е Регламент (ЕС) № 910/2014, изменен с Регламент (ЕС) 2024/1183. Работният краен срок за предоставяне на поне един EUDI Wallet е **24.12.2026 г.** Този срок е институционален; настоящият проект доставя технически пилот и evidence pack преди него.

### 2.2 Приети актове за изпълнение

| Източник | Роля в проекта | Бележка |
|---|---|---|
| 2024/2977 | PID/EAA issuance, verification, suspension и revocation | Нормативна база за credential lifecycle. |
| 2024/2979 | Integrity и core wallet functionality | База за wallet unit, WUA, WSCD/WSCA и pseudonyms. |
| 2024/2980 | Trust framework и нотификационни механизми | База за trust инфраструктурата. |
| 2024/2981 | Certification framework | Определя посоката на evidence pack; националната схема остава външна зависимост. |
| 2024/2982 | Protocols и interfaces | База за OpenID и ISO интерфейсите. |
| 2025/846 | Cross-border identity matching | Включва се в test plan, но production access до източници е външна зависимост. |
| 2025/847 | Security breaches и suspension | База за incident и emergency suspension процесите. |
| 2025/848 | RP registration | База за B3 и RP access certificates. |
| 2025/849 | Certified-wallet information | Външен notification процес. |
| 2025/1567 | Remote QSCD management | Следи се и се имплементира съвместим профил, но приложимостта му започва на 19.08.2027 г.; не се представя като единствената правна база за пилота през 2026 г. |
| 2025/1569 | QEAAs и electronic attestations | База за status/privacy профила и бъдещите QEAA пилоти. |
| 2026/798 | Remote onboarding | База за дистанционно доказване на самоличност на LoA High. |

### 2.3 Пинована работна база към 16.07.2026 г.

🟦 До решение по Q-02 се използва следната база:

| Артефакт | Работна версия | Правило |
|---|---|---|
| Architecture and Reference Framework | ARF 2.9.0 | Информативен дизайн baseline; не отменя правните актове. |
| Android Reference Wallet | release `2026.06.38-Demo` | Пинова се точен commit SHA и dependency lockfile при kickoff. |
| iOS Reference Wallet | съответстващ release `2026.06.38-Demo` | Пинова се точен commit SHA и dependency resolution. |
| EUDI server/reference libraries | последните взаимно съвместими версии към kickoff | Версиите се записват в `baseline/versions.lock`; не се използва плаващ `main`. |
| OpenID4VCI / OpenID4VP / HAIP | версиите, декларирани от пинования EUDI RI и приложимите актове | Всяко отклонение изисква ADR. |
| WIA | feature flag | Активира се нормативно в production profile само след приемане и пиноване на съответното изменение; може да се тества в pilot profile. |
| Transparency технология | интерфейсът се фиксира, engine-ът остава заменяем до Q-08 | Няма vendor-specific API в wallet и issuer домейните. |

⚠️ EUDI RI се третира като prototype/reference source. Нито един `Demo` endpoint, test trust anchor, sample credential, default secret или debug telemetry не влиза в release profile.

### 2.4 Национална рамка

⚠️ Публичната консултация по проект на Закон за Европейски портфейл за цифрова самоличност приключи през април 2026 г. Работният проект сочи министъра на електронното управление като оператор на българския портфейл и предвижда интеграция с национални регистри и всички КДУУ, но до приемане и обнародване това е **планиращо допускане, не действаща правна котва**.

🟦 За техническия пилот се приема:

- **sponsor/candidate Wallet Provider:** Министерство на електронното управление;
- **оператор на средата:** определена държавна структура или възложен оператор под контрола на Wallet Provider;
- **разделение на отговорностите:** registration, trust-list publication, wallet lifecycle и supervision се моделират като отделни роли, дори когато временно се изпълняват от една институция.

Финалното разпределение е Q-01.

### 2.5 Управление на промени

✅ Създава се `baseline/` директория с:

- `legal-sources.md` — CELEX/официален източник, дата на проверка, приложимост;
- `versions.lock` — точни tags, commit SHA, checksums и dependency locks;
- `conformance-profile.md` — активни формати, протоколи, cipher suites и feature flags;
- `change-watch.md` — висящи изменения и оценка на въздействието;
- `exceptions.md` — одобрени отклонения с owner, срок и компенсаторна мярка.

Промените се класифицират:

| Клас | Пример | Реакция |
|---|---|---|
| C1 — нормативен blocker | промяна в задължителен credential/profile или certification requirement | Незабавен impact analysis; milestone може да бъде спрян. |
| C2 — интероперабилност | нова RI версия, протоколна корекция | Приема се само след regression и cross-version tests. |
| C3 — поддръжка | dependency/security update без protocol change | Преминава нормален release процес. |

След milestone M3 не се сменя protocol baseline, освен за C1 или Critical security fix.

---

## 3. Архитектурни принципи

1. ✅ **Преизползване пред пренаписване.** Форкват се EUDI RI и зрелите ETSI/OpenID библиотеки; не се имплементира собствена криптография.
2. ✅ **Минимално сертифицирано ядро.** Security-critical кодът е малък, изолиран и с по-бавен release cadence; UX, адаптери и демо инструменти са периферия.
3. ✅ **Privacy by construction.** Няма централен граф на използванията, няма hidden analytics и няма лични атрибути в журнали, traces, crash reports или transparency entries.
4. ✅ **Explicit trust.** Всеки trust root, операторска способност и външна зависимост е записан; „zero trust“ не се използва като маркетингов заместител на анализ.
5. ✅ **Fail closed за доверие; fail usable за UX.** Неясен issuer/RP/status/attestation резултат блокира чувствителната операция. Локалният dashboard и несекретни функции остават достъпни.
6. ✅ **Сменяемост.** QTSP, registry adapters, log engine, notification channel и hosting platform са зад стабилни интерфейси.
7. ✅ **Evidence as code.** Изискване без автоматичен тест или изрично описано manual evidence не е завършено.
8. ✅ **No hidden operator path.** Административните операции използват същите политики, audit и four-eyes controls; няма „support override“, който издава или подписва от името на потребител.
9. ✅ **Open source за нашия код.** Изключения има само за чужди SDK/HSM/QTSP компоненти и се описват в SBOM и лицензния регистър.
10. ✅ **Interoperability over novelty.** Нестандартно разширение не се активира в production profile без negotiation, versioning и fallback.

---

## 4. Актьори и отговорности

| Роля | Отговорност | Забранено/ограничено |
|---|---|---|
| Wallet Provider | издава/управлява wallet units и приложението; WUA/WIA профили; recovery; validation mechanisms | няма достъп до историята на представянията; не може да подписва вместо потребителя |
| PID Provider | извлича атрибути от автентични източници и издава PID | не съхранява RP transaction history; не издава извън регистриран wallet/session policy |
| RP Registrar | регистрира RP, purpose и допустими атрибути; издава/управлява RP access certificates | не валидира бизнес целта извън законовия си мандат без записана правна основа |
| Trust-list operator | публикува националните trust anchors и notification data | няма право еднолично да одобрява application releases |
| Status operator | публикува suspension/revocation status с минимална linkability | не приема stable subject identifier в публичен status endpoint |
| QTSP/rQES provider | идентификация/издаване на QES certificate, rQSCD, SAM/HSM signing, timestamping | няма device authorization без валиден SAD/AER; няма скрито enrollment |
| Relying Party | заявява предварително регистрирани атрибути за определена цел | няма overasking; няма повторна употреба извън декларираната цел |
| Wallet user | контролира активация, disclosure, pseudonyms и signature authorization | не може да делегира device-bound ключ чрез export |
| CAB / certification body | оценява съответствието | външен за имплементацията |
| Supervisory body | надзор и incident measures | външен за имплементацията |
| Independent witnesses/auditors | наблюдават checkpoints, releases и evidence | не получават лични данни или wallet secrets |

✅ Когато една институция изпълнява няколко роли, системата ТРЯБВА да запази отделни ключове, политики, audit scopes, deployment identities и approval groups.

---

## 5. Функционален обхват и изисквания

### 5.1 Потребителски сценарии

| ID | Сценарий | Приемлив резултат |
|---|---|---|
| J-01 | Първоначална активация | Доказана самоличност LoA High, device-bound keys, ACTIVE wallet unit и издадена валидна wallet attestation. |
| J-02 | Получаване на PID | Потребителят вижда issuer, тип, атрибути и срок; credential се съхранява локално и е status-checkable. |
| J-03 | Online presentation | RP е валидирана; заявката е в регистрирания purpose/attribute set; потребителят потвърждава disclosure. |
| J-04 | Proximity/offline presentation | Представянето работи без wallet network; verifier прилага freshness и risk policy. |
| J-05 | Pseudonymous access | За същата RP се използва стабилен RP-specific pseudonym; различни RP не могат да го свържат. |
| J-06 | Qualified signature | Потребителят вижда DTBS/R контекст, потвърждава, device създава authorization evidence и QTSP връща валидируем QES. |
| J-07 | Загубено устройство | Старият wallet unit се suspend/revoke-ва; новият минава нов onboarding; private keys не се възстановяват от backup. |
| J-08 | RP complaint/erasure request | Wallet генерира адресирана заявка и следи статуса ѝ локално; не твърди, че изтриването е изпълнено без доказателство от RP. |
| J-09 | Второ устройство | Всеки wallet unit има отделни keys/attestations и се управлява/отнема независимо. |
| J-10 | Upgrade | Нов build има одобрена provenance/measurement; няма downgrade; credential data се мигрира без export на non-exportable keys. |

### 5.2 Изисквания към портфейла

| ID | Ниво | Изискване |
|---|---|---|
| WAL-001 | ТРЯБВА | Активацията използва пинован LoA High onboarding profile и device/key attestation. |
| WAL-002 | ТРЯБВА | Всеки wallet unit използва отделни non-exportable keys в наличния WSCD/secure hardware profile. |
| WAL-003 | ТРЯБВА | Поддържа PID в mdoc и SD-JWT VC и валидира issuer, status, schema и trust chain преди съхранение. |
| WAL-004 | ТРЯБВА | Поддържа OpenID4VP online и ISO 18013-5 proximity/offline presentation в пинования профил. |
| WAL-005 | ТРЯБВА | Показва RP identity, purpose, retention declaration и точните атрибути преди consent. |
| WAL-006 | ТРЯБВА | Прилага data minimisation и позволява избор само в границите на заявката; derived attributes се предпочитат пред raw values. |
| WAL-007 | ТРЯБВА | Генерира RP-specific pseudonyms без cross-RP linkability. |
| WAL-008 | ТРЯБВА | Блокира нерегистрирана RP, невалиден RP access certificate, неразрешена purpose/attribute комбинация или downgrade. |
| WAL-009 | ТРЯБВА | Съхранява transaction history локално, криптирано, с user-controlled deletion/export; не я синхронизира по подразбиране. |
| WAL-010 | ТРЯБВА | Поддържа lost-device suspension/revocation и показва всички активни wallet units на потребителя. |
| WAL-011 | ТРЯБВА | Поддържа rQES чрез сменяем Signature Provider интерфейс; QES enrollment е отделен, изрично иницииран процес. |
| WAL-012 | ТРЯБВА | Показва WYSIWYS контекст за подписване: документ/тип, human-readable summary, hash/identifier, QTSP и правен ефект. |
| WAL-013 | ТРЯБВА | Не изпраща credential payload, presentation history или subject identifiers към analytics/crash systems. |
| WAL-014 | ТРЯБВА | Поддържа Bulgarian и English UX и приложимите accessibility изисквания; critical flows са достъпни без color-only cues. |
| WAL-015 | СЛЕДВА | Позволява втори канал за signing notification, управляван отделно от wallet push channel. |
| WAL-016 | СЛЕДВА | Показва trust/status freshness и разбираемо обяснение при блокирана операция. |

### 5.3 Изисквания към сървърната екосистема

| ID | Компонент | Изискване |
|---|---|---|
| SRV-001 | B1 PID Provider | Издава PID само след валидна wallet/request proof, successful authoritative-source lookup и policy decision. |
| SRV-002 | B1 | Поддържа mdoc и SD-JWT VC профилите без divergent subject data; mapping-ът е versioned и tested. |
| SRV-003 | B1 | Използва idempotent issuance transaction; повторение със същия key не създава второ credential събитие. |
| SRV-004 | B2 Wallet Provider | Управлява wallet unit states, WUA и pilot WIA feature flag; ключовете на wallet unit не се генерират на сървъра. |
| SRV-005 | B2 | Осигурява незабавен user-initiated suspension и документиран revocation flow за loss/theft/incident. |
| SRV-006 | B2 | Предоставя публични, безплатни validation artefacts/endpoints без user tracking. |
| SRV-007 | B3 RP Registry | Регистрира legal identity, purpose, legal basis, allowed attributes, retention declaration, endpoints и certificates. |
| SRV-008 | B3 | Публикува human- и machine-readable view; управлява ACTIVE/SUSPENDED/REVOKED lifecycle. |
| SRV-009 | B4 Trust | Публикува подписани, versioned trust lists и notification artefacts; старите версии са архивирани за доказване. |
| SRV-010 | B5 Status | Отговаря без stable subject identifier и без response variation, позволяваща масово проследяване. |
| SRV-011 | B6 Validator | Валидира QES, credential и wallet evidence по versioned policy и връща машинно четим report, не само boolean. |
| SRV-012 | всички | Не записват credential payloads, user consent contents или presentation pairs в operational logs. |
| SRV-013 | всички write paths | Използват request ID, idempotency key, append-only security audit и four-eyes за privileged admin actions. |
| SRV-014 | key-bearing services | Използват HSM/KMS/TEE профила, приложим за конкретната гаранция; няма plaintext export на private keys. |
| SRV-015 | всички | Публикуват OpenAPI/AsyncAPI contracts и backward-compatibility policy. |

### 5.4 Anti-overasking политика

✅ Wallet не решава дали всяка цел е законосъобразна; той проверява криптографски и регистърно заявеното. Алгоритъмът е:

1. валидира RP certificate и registry status;
2. извлича регистрираните `purpose`, `requested_attribute_set`, `retention`, `controller` и `policy_version`;
3. сравнява ги с подписаната presentation request;
4. пресмята минималното сечение между допустими, налични и user-selected атрибути;
5. блокира неизвестен атрибут, по-широка цел, по-дълъг retention или несъответстващ endpoint;
6. показва на потребителя несъответствието и локална възможност за report.

Derived claim като `age_over_18=true` ТРЯБВА да се предпочита пред пълна дата на раждане, когато RP profile го допуска.

### 5.5 Опционално ниво C

| Компонент | Условие за активиране |
|---|---|
| NFC подписване с лична карта | доказан QSCD статус, публичен сертификационен материал, мобилен NFC достъп и поне един QTSP enrollment/signing profile |
| Split-key/threshold provider | съществуваща сертифицирана, interop-tested имплементация; без собствен криптографски протокол |
| Public-ledger anchoring | DPIA, cost/governance decision и доказано отсъствие на лични или linkable данни |
| QEAA issuer | избран домейн, authoritative source, legal owner и test relying parties |

---

## 6. Компонентен каталог

### 6.1 Логически компоненти

| ID | Компонент | Основа/стек по подразбиране | Собствени данни |
|---|---|---|---|
| APP-AND | Android Wallet | EUDI Android app + wallet libraries; Kotlin/Compose | encrypted local wallet data и transaction history |
| APP-IOS | iOS Wallet | EUDI iOS app + wallet libraries; Swift/SwiftUI | encrypted local wallet data и transaction history |
| SVC-PID | PID Provider | fork/adaptation на `eudi-srv-pid-issuer`; запазва се upstream stack | issuance transaction metadata, без presentation history |
| SVC-WP | Wallet Provider Service | JVM/Kotlin service по подразбиране | wallet unit state, attestation metadata, revocation state |
| SVC-RPREG | RP Registry | JVM/Kotlin + relational DB | RP registration, purposes, attribute policy, certificates |
| SVC-TRUST | Trust Publication | подписани статични artefacts + API | trust entries, versions, signatures |
| SVC-STATUS | Status Service | stateless/read-optimised API + compact status data | credential/unit status без subject lookup API |
| SVC-VAL | Validation Service | adapter around mature ETSI/e-signature validation libraries | policy/configuration; report retention по заявена политика |
| SVC-TLOG | Transparency Service | RFC-9162-class append-only interface; engine replaceable | public commitments/checkpoints; никакъв raw PII |
| SVC-WIT | Witness/Gossip Service | независима минимална услуга | checkpoints и consistency evidence |
| ADP-REG | Authentic Source Adapter | отделен adapter за RegiX/ГРАО/МВР/друг източник | краткотраен response cache само ако е разрешен |
| ADP-QTSP | QTSP Adapter | CSC API v2/ETSI profile adapter | provider config, transaction references, evidence hashes |
| ADP-NOTIF | Second-channel Notification | provider-neutral adapter | destination token/consent; без document payload |
| PKG-CONTRACTS | Shared Contracts | OpenAPI 3.1, JSON Schema, AsyncAPI | няма runtime data |
| PKG-TESTKIT | Conformance/Test Kit | fixtures, simulators, negative tests | synthetic data only |
| OPS-PLATFORM | Deployment/Observability | Kubernetes-compatible manifests, Helm, OpenTofu/Terraform, OpenTelemetry | operational metadata без business payload |

✅ Не се пренаписва upstream компонент само за уеднаквяване на езика. Адаптер или contract boundary е предпочитан пред rewrite.

### 6.2 Репо/workspace структура

```text
/
├── baseline/
├── docs/
│   ├── architecture/
│   ├── adr/
│   ├── threat-models/
│   ├── data-inventories/
│   └── evidence/
├── apps/
│   ├── android-wallet/
│   └── ios-wallet/
├── services/
│   ├── pid-provider/
│   ├── wallet-provider/
│   ├── rp-registry/
│   ├── trust-publication/
│   ├── status-service/
│   ├── validation-service/
│   ├── transparency-service/
│   └── witness-service/
├── adapters/
│   ├── authentic-sources/
│   ├── qtsp/
│   └── notifications/
├── packages/
│   ├── contracts/
│   ├── testkit/
│   └── policy-model/
├── infra/
│   ├── local/
│   ├── staging/
│   ├── pilot/
│   └── observability/
└── tools/
    ├── sbom/
    ├── provenance/
    └── conformance/
```

🟦 Препоръчаният модел е **federated workspace**: upstream forks могат да останат отделни git repositories, но се заключват в общ manifest и общ integration CI. Това избягва смесване на release history и улеснява upstream sync.

### 6.3 Задължителен component manifest

Всеки компонент ТРЯБВА да има `COMPONENT.yaml` със:

- owner и backup owner;
- source/upstream и license;
- runtime и pinned toolchain;
- public/internal interfaces;
- data classes и retention;
- secrets/keys;
- trust assumptions;
- dependencies и consumers;
- verification commands;
- threat-model path;
- deployment profile;
- current status и known deviations.

---

## 7. Интерфейсни договори

### 7.1 Външни протоколи

| Поток | Договор |
|---|---|
| Credential issuance | OpenID4VCI, пинован профил; proof-of-possession и issuer metadata validation |
| Remote presentation | OpenID4VP, пинован profile/HAIP; signed request и RP identity binding |
| Proximity/offline | ISO/IEC 18013-5 и приложимият 18013-7 профил |
| Remote signing | CSC API v2 + приложим ETSI TS 119 432/SCAL2 профил |
| Signature formats | PAdES/XAdES/CAdES baseline profiles по policy в §10 |
| Trust/status | приложимите ETSI/EUDI formats, пиновани в `conformance-profile.md` |
| RP registration | machine-readable registry + RP access certificate profile по 2025/848 |

### 7.2 Вътрешни API правила

✅ За всички наши HTTP API:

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

### 7.3 Унифициран error model

```json
{
  "type": "https://errors.eid.bg/rp/requested-attribute-not-allowed",
  "title": "Requested attribute is not permitted",
  "status": 403,
  "code": "RP_ATTRIBUTE_NOT_ALLOWED",
  "request_id": "01J...",
  "retryable": false,
  "policy_version": "rp-policy-2026-07-01",
  "details": []
}
```

Кодовете са стабилни и машинно четими. Human-readable текстът не съдържа секрети, subject identifiers или stack traces.

### 7.4 Събития

Събитията използват CloudEvents-compatible envelope и versioned schema. Минимални полета:

- `event_id`, `event_type`, `occurred_at`;
- `producer`, `schema_version`, `policy_version`;
- `transaction_id` или opaque correlation handle;
- `artifact_hash`, когато е приложимо;
- `classification` и `retention_class`.

Забранени в събитията: credential payload, EGN/LNCh, full name, date of birth, document content, requested/released attributes и stable cross-service subject identifier.

### 7.5 Signature Provider plug-in

Всеки QTSP adapter имплементира логическия договор:

1. `discoverCapabilities()` — algorithms, credential types, CSC/SCAL profile, formats, TSA, status and evidence support;
2. `startEnrollment()` / `completeEnrollment()` — отделен, user-initiated lifecycle;
3. `createAuthorizationChallenge(dtbsr, keyRef, context)`;
4. `sign(authorizationEvidence, dtbsr, formatProfile)`;
5. `getTransactionEvidence(transactionRef)`;
6. `getCredentialStatus()` / `suspend()` / `revoke()` когато договорът го позволява;
7. `health()` без user-specific probes.

Wallet UI не съдържа provider-specific logic извън branded consent и capability-driven fields.

### 7.6 Authentic Source Adapter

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

SVC-PID не приема „best effort“ partial match за mandatory PID fields. Ambiguous match е hard failure и се насочва към assisted remediation.

---

## 8. Данни, поверителност и transparency

### 8.1 Класификация

| Клас | Примери | Правило |
|---|---|---|
| D0 Public | trust list, RP public profile, software release hash | може да се публикува след integrity review |
| D1 Operational | request ID, service health, non-user metrics | кратка retention; без връзка към subject |
| D2 Security-sensitive | key IDs, attestation evidence, admin audit | криптиране, строг RBAC, ограничена retention |
| D3 Personal | PID attributes, contact destination, registration records | purpose limitation, encryption, access logging |
| D4 Secret/key material | private keys, recovery secrets, HSM credentials | non-exportable или secret manager; никога в logs/backups в plaintext |

### 8.2 Къде живеят данните

| Данни | Място |
|---|---|
| PID/EAA credentials | само в wallet secure storage, освен transient issuance processing |
| Presentation history | само локално в wallet по подразбиране |
| RP registration | B3, защото е публично/регулаторно регистърно съдържание |
| Wallet unit lifecycle | B2, минимален state record |
| Credential/unit status | B5 в privacy-preserving representation |
| QES certificate/transaction reference | QTSP и локален wallet record; нашият adapter пази само минимално необходимото |
| Document to be signed | не се съхранява от wallet backend; QTSP получава само допустимия DTBS/R или документа според профила и договора |
| Security audit | отделен protected audit store без payload |
| Transparency commitments | SVC-TLOG, без raw identity или low-entropy identifier |

### 8.3 Забранени централни данни

✅ Нашите бекенди НЕ ТРЯБВА да създават:

- таблица „кой гражданин пред коя RP какво е представил“;
- cross-RP stable subject identifier;
- централен consent history payload;
- full credential copies след issuance;
- document archive за QES по подразбиране;
- analytics profile на потребителя;
- hash или salted hash на ЕГН в публичен/append-only log;
- debug dumps на tokens, QR codes, NFC sessions или key attestation blobs.

### 8.4 Transaction history и GDPR действия

Wallet dashboard:

- пази локален record на issuer/RP display name, time, purpose, disclosed claim names, result и local evidence reference;
- позволява delete/export от устройството;
- генерира erasure/access/complaint request към публикувания RP contact;
- пази локално response/proof, ако RP го предостави;
- ясно различава **„заявката е изпратена“** от **„RP потвърди изпълнение“**.

### 8.5 Transparency цели — разделени гаранции

✅ Transparency слоят има три отделни цели:

| Цел | Какво доказва | Какво не доказва |
|---|---|---|
| T-A Binary transparency | кой source/build/measurement е одобрен и разпространен | че самият одобрен код няма vulnerability |
| T-B Request-correlated issuance | че очаквана issuance/signing операция има immutable commitment | всички паралелни издавания за същото физическо лице |
| T-C Ecosystem accountability | че issuer/QTSP е публикувал договорения тип събитие и checkpoint | правната валидност на събитието или липсата на извънсистемен канал |

### 8.6 Публичен event commitment

🟦 За пилота публичният запис съдържа само:

```text
log_entry_version
log_id
entry_id
entry_type                 # release, wallet_attestation, pid_issuance_commit, qes_event_commit
issuer_or_service_id
opaque_correlation_handle  # random, wallet/request scoped
artifact_hash              # credential/signature/evidence hash, не identity hash
policy_version
created_at
previous/checkpoint reference
optional qualified timestamp reference
```

`opaque_correlation_handle` се създава от wallet/request контекста и не е derive-нат от идентичността. Той позволява на потребителя да потвърди очаквано събитие, но не решава откриването на parallel identity issuance.

🔶 Privacy-preserving identity-wide detection е отделен research/design въпрос Q-08. Докато няма формално анализиран OPRF/anonymous-index/notification модел, документът НЕ твърди, че портфейлът открива всяко удостоверение, издадено на същата самоличност.

### 8.7 Log-gated издаване

✅ Write path използва следния state machine:

```text
REQUEST_VALIDATED
  -> LOG_PREPARED
  -> LOG_COMMITMENT_ACCEPTED
  -> ARTIFACT_ISSUED
  -> LOG_FINALIZED
  -> COMPLETED
```

Правила:

- credential/signature final response не се връща преди `LOG_COMMITMENT_ACCEPTED`;
- всяка стъпка е идемпотентна и crash-recoverable;
- orphan `LOG_PREPARED` entries се маркират `ABORTED`, без да се изтриват;
- artifact hash се финализира след issuance; при несъответствие операцията е security incident;
- wallet проверява inclusion/consistency асинхронно и алармира при timeout или mismatch;
- key-bearing service и log service са отделни failure domains.

**Точна гаранция:** одобреният code path не може да завърши успешно без log commitment. Гаранцията не обхваща друг signing key, rogue administrator with external infrastructure, compromised trust root или issuer извън договора.

### 8.8 Witnesses, gossip и split view

- SVC-TLOG публикува signed checkpoints;
- поне `N` независими witnesses проверяват consistency и ко-подписват/архивират checkpoints;
- wallet/monitor services изпращат gossip summaries без user identifiers;
- несъвместими checkpoints са публично доказателство за equivocation;
- qualified timestamp/външно anchoring може да добави temporal evidence, но не заменя witnesses;
- blockchain/EBSI anchoring остава опционално и никога не съдържа лични или linkable данни.

🟦 Начална техническа стойност е `2-of-3` witnesses за пилота; институциите и операторите се решават в Q-17.


---

## 9. Security архитектура

### 9.1 Задължителен threat model

Минималният модел на заплахата включва:

| ID | Нападател/събитие | Основни контроли |
|---|---|---|
| THR-01 | откраднат или malware-компрометиран телефон | WSCD/non-exportable keys, PIN/biometric rate limits, device integrity risk signals, revocation, minimal local exposure |
| THR-02 | злонамерена или компрометирана RP | registration/access certificate, signed request, anti-overasking, selective disclosure, user consent |
| THR-03 | злонамерен PID/attestation issuer | authoritative-source provenance, log commitments, user-visible issuer, monitoring, independent audit |
| THR-04 | злонамерен/компрометиран QTSP | device-bound authorization, SAM policy, transaction evidence, second channel, contractual audit/transparency |
| THR-05 | паралелно издаване на credential/certificate | issuer controls, public commitments, notification; identity-wide detection остава ограничена до Q-08 |
| THR-06 | supply-chain compromise | pinned dependencies, signed commits/tags where available, SBOM, SLSA-style provenance, reproducible verification, binary transparency |
| THR-07 | malicious operator/insider | separation of duties, workload identity, HSM/TEE, four-eyes, immutable security audit, no support override |
| THR-08 | log equivocation/split view | signed checkpoints, consistency proofs, witnesses, gossip, independent archives |
| THR-09 | downgrade/replay/relay | protocol state binding, nonce, audience, transaction hash, version policy, anti-relay controls |
| THR-10 | denial of service | rate limits, multi-AZ deployment, cached trust/status, provider failover where legally valid |
| THR-11 | privacy correlation | pairwise pseudonyms, no central history, uniform status responses, no subject identifiers in logs |
| THR-12 | compromised build/release authority | N-of-M release approval for security-critical profile, protected branch, provenance verification in clients |
| THR-13 | clock manipulation | trusted time sources, max skew, signed timestamps for critical evidence |
| THR-14 | backup leakage | encrypted backups, no exportable wallet/QES private keys, tested restore and access audit |

Всеки компонент threat model ТРЯБВА да описва assets, trust boundaries, entry points, attacker capabilities, abuse cases, mitigations, residual risk и test references.

### 9.2 Trusted Computing Base

✅ Минималният TCB включва:

- wallet application и пинованите wallet libraries;
- mobile OS и secure hardware/WSCD implementation;
- issuer/QTSP trust anchors и status mechanisms;
- Wallet Provider/PID Provider signing keys;
- RP registration authority и access-certificate chain;
- selected cryptographic libraries;
- CI signing/provenance keys;
- при активен TEE profile — CPU vendor attestation root, firmware/TCB и verifier policy;
- measurement/release governance.

Документът не нарича TEE „суверенен“ или еквивалентен на сертифициран HSM/QSCD.

### 9.3 Обхват на „атестирана услуга“

🟦 TEE/confidential-computing profile е **задължителен само за high-assurance key-bearing или gate-enforcing компоненти**, когато инфраструктурата го поддържа:

- SVC-WP attestation signer и state transition authority;
- SVC-PID issuance signer/gate;
- SVC-RPREG certificate signer;
- SVC-TLOG checkpoint signer;
- optional authorization policy layer пред QTSP.

Не е задължителен за:

- public read-only trust mirror;
- static documentation;
- frontend assets;
- stateless validation workers, когато ключовете и policy signing са отделени;
- test/simulator environments.

⚠️ TEE е defense-in-depth. Когато липсва одобрена държавна/суверенна TEE среда, pilot profile използва HSM/KMS, hardened workloads, measured boot/provenance и separation of duties; това се записва като deviation, а не се симулира фалшива атестация.

### 9.4 Remote attestation protocol

Remote attestation се валидира:

1. при първо установяване на secure service session;
2. при изтичане на attestation TTL;
3. при промяна на service endpoint, certificate, measurement или policy version;
4. непосредствено пред privileged operation, ако последното доказателство е по-старо от privileged TTL;
5. след incident/recovery marker.

🟦 Стойности за пилота:

- standard session TTL: 15 минути;
- privileged issuance/signing-gate TTL: 2 минути;
- clock skew: максимум 60 секунди;
- stale evidence: hard failure за issuance/signing, warning/cache policy за public read-only data.

Attestation verifier проверява measurement allowlist, TCB status, nonce, workload identity, key binding, policy version и expiry. Allowlist-ът е подписан и versioned; wallet не съдържа hardcoded вечен списък.

### 9.5 Управление на ключове

| Ключ | Място | Rotation/Recovery |
|---|---|---|
| Wallet unit keys | WSCD/secure hardware; non-exportable | няма backup/export; нов unit при загуба |
| Wallet attestation issuer key | HSM или одобрена enclave-bound key | ротация с overlap и trust-list update |
| PID issuer key | HSM/qualified profile според изискването | overlap, published key history, emergency revoke |
| RP access certificate CA key | HSM | отделна root/intermediate policy; four-eyes issuance |
| Trust-list signing key | HSM/offline root + online delegated key | ceremony, archival evidence, emergency procedure |
| Transparency checkpoint key | HSM/enclave | key-transition entry, witness approval, no silent replacement |
| CI/release signing key | protected signing service | short-lived identity where possible; provenance transparency |
| Service TLS/workload keys | automated workload identity | кратък живот и автоматична ротация |

✅ Няма private key material в environment variables, container images, source control, CI logs или generic backups.

### 9.6 Supply-chain и release security

Всеки release ТРЯБВА да има:

- exact source revision;
- hermetic/pinned build inputs, доколкото платформата позволява;
- SBOM в SPDX или CycloneDX;
- vulnerability scan с documented triage;
- signed provenance;
- license report;
- artifact hash и transparency entry;
- deployment manifest hash;
- approval record;
- rollback и migration plan.

Android release profile ТРЯБВА да има independently reproducible verification procedure. За iOS се изискват source reproducibility, dependency locks, CI provenance, notarization/signing evidence и binary transparency; byte-for-byte App Store reproducibility не се твърди.

### 9.7 Fail-open / fail-closed матрица

| Условие | Поведение |
|---|---|
| RP certificate invalid/unknown/revoked | fail closed; няма presentation |
| Issuer trust/status unknown за online issuance | fail closed |
| Credential status temporarily unavailable при online high-risk use | fail closed |
| Credential status unavailable при offline verification | verifier policy според freshness; wallet показва ограничението |
| Attestation stale за privileged issuance/signing gate | fail closed и refresh |
| Transparency log unavailable след accepted commitment | issuance transaction остава pending/recoverable; не се връща success без commitment |
| Witness unavailable, но log consistency е валидна | ограничен режим според quorum policy; аларма, без фалшива success декларация |
| Notification provider unavailable | подписът не се отменя автоматично; локален record + retry + warning |
| Local transaction history corrupt | credentials не се изтриват; history се quarantine-ва и се предлага recovery/export evidence |
| Analytics unavailable | няма ефект; analytics не е critical dependency |

### 9.8 Incident response

Security incidents се класифицират SEV-1 до SEV-4. Минималният процес:

1. detect и preserve evidence;
2. freeze affected release/key/profile;
3. suspend affected wallet units/credentials/services, когато е необходимо;
4. publish signed incident marker и status update;
5. notify competent institutional actors и засегнатите потребители по приложимата процедура;
6. rotate/rebuild/re-attest;
7. independently verify recovery;
8. publish post-incident report с личните/защитените данни премахнати;
9. add regression tests.

SEV-1 runbooks покриват компрометиран issuer key, compromised release, RP CA compromise, log equivocation, mass device vulnerability и QTSP unauthorized-signing evidence.

---

## 10. Архитектура за квалифициран електронен подпис

### 10.1 Фиксиран пилотен път

✅ Основният път е **remote QES чрез съществуващ QTSP/rQSCD**, интегриран през CSC API v2 и приложим ETSI profile. Портфейлът не генерира и не държи квалифицирания signing key; той осигурява user authentication, intent confirmation и signature activation evidence.

✅ QES enrollment:

- е отделен от wallet activation;
- започва само след изрично действие на потребителя;
- показва QTSP, условия, certificate lifecycle и безплатна/платена категория;
- не се повтаря автоматично при всяко ново wallet device;
- има отделни suspend/revoke/re-enroll процеси.

### 10.2 Multi-QTSP модел

Wallet използва capability-driven provider catalog. Не се hardcode-ва един доставчик. Каталогът съдържа:

- provider legal identity и trust status;
- enrollment methods;
- CSC/SCAL profile;
- supported algorithms и key types;
- document/signature formats;
- qualified timestamp support;
- activation limits и session rules;
- evidence export;
- pricing/entitlement category, когато е разрешено да се показва;
- availability и incident endpoint.

🟦 Пилотът ТРЯБВА да има един реално интегриран provider и втори simulator/adapter conformance target. Production profile изисква договорно решение по Q-11 и Q-18.

### 10.3 Силен SCAL2 профил

Device създава подписано **Authorization Evidence Record (AER)** върху:

```text
version
wallet_unit_id (opaque)
activation_key_id
qtsp_credential_id/key_id
DTBS/R hash + hash algorithm
signature format/profile
transaction nonce
QTSP and endpoint audience
human-readable context hash
created_at / expires_at
user-authentication method class
wallet/app version and policy version
optional device-attestation reference
```

AER:

- се подписва с non-exportable activation key;
- е еднократно, audience-bound и краткоживеещо;
- се проверява от SAM/authorization component преди HSM signing;
- се hash-bind-ва към signature transaction evidence;
- не съдържа document content или излишни personal attributes;
- не може да бъде заменено от bearer access token.

### 10.4 Влагане на authorization evidence

✅ Поддържат се два interop режима:

1. **Standard-profile embedding** — AER или негов hash/reference се включва в стандартизирано/договорено signed attribute само ако профилът е пинован, валидаторите го разбират и не нарушава baseline format.
2. **Detached evidence package** — AER, QTSP receipt, timestamp и signature hash се пакетират като подписан evidence object, който B6 може да верифицира независимо.

🔶 Точният правно и технически интероперабилен профил е Q-20. До решението detached evidence е задължителен; embedding е feature flag.

### 10.5 Формати и validation longevity

🟦 Политика по подразбиране:

| Вход | Резултат при подписване | Long-term upgrade |
|---|---|---|
| PDF | PAdES Baseline-B-T | B6/preservation service може да надгради до B-LT/B-LTA |
| XML | XAdES Baseline-B-T | upgrade до LT/LTA според use case |
| произволни бинарни данни | CAdES Baseline-B-T | upgrade до LT/LTA според use case |

Не се обещава автоматично LTA за всяко подписване. LT/LTA изисква validation material, timestamps и preservation policy; това е отделна услуга/операция.

### 10.6 WYSIWYS и user intent

Преди activation wallet показва:

- име/тип на документа или транзакцията;
- източник/RP;
- ясен human-readable summary;
- hash/identifier и размер;
- избран QTSP и certificate;
- signature format;
- правно предупреждение;
- expiry на authorization challenge.

За machine-generated XML или непрегледаем payload wallet ТРЯБВА да покаже canonical rendering или да откаже „подпис на сляпо“, освен ако user flow изрично е класифициран и одобрен.

### 10.7 Модел „злонамерен сървър“

| Способност | Контрол | Остатъчен риск |
|---|---|---|
| подпис без user authorization | AER + SAM + HSM policy + transaction evidence | compromised device/WSCD или certified component defect |
| подмяна на DTBS/R | hash binding, audience, nonce, WYSIWYS, validator evidence | compromised rendering/device can mislead user |
| паралелен QES certificate | QTSP governance, certificate transparency commitment, notification, audit | identity-wide detection и QTSP cooperation са външни зависимости |
| отказ от подписване | multi-provider design, retry/idempotency, clear errors | няма offline QES; provider/legal failover may require new enrollment |
| фалшив transaction log | QTSP receipt + our commitment + witnesses/independent evidence | collusion across trust roots remains possible |

### 10.8 Допълнителни контроли

- user-configurable signing limits;
- risk-based step-up, но не hidden scoring без explanation;
- second-channel notification без document payload;
- per-transaction receipt export;
- immediate QTSP credential suspension shortcut;
- no background signing;
- no batch signing, освен ако profile, UX и legal policy го разрешат изрично;
- device integrity signals са risk input, не доказателство за user intent.

---

## 11. Жизнени цикли и ключови потоци

### 11.1 Wallet unit state machine

```text
UNINITIALIZED
  -> PROOFING_PENDING
  -> ATTESTATION_PENDING
  -> ACTIVE
  -> SUSPENDED
  -> ACTIVE          # само след разрешен recovery/review
  -> REVOKED         # terminal
  -> REPLACED        # terminal alias към revoke + successor reference
```

Правила:

- `ACTIVE` се достига само след успешен onboarding, key proof и wallet attestation;
- `SUSPENDED` блокира issuance и presentation, които изискват валидна wallet attestation;
- `REVOKED` не може да се активира отново;
- successor reference е opaque и не се публикува в RP-facing presentation;
- всеки unit има отделна audit trail и credential set.

### 11.2 Credential state machine

```text
PENDING -> VALID -> SUSPENDED -> VALID
                 -> REVOKED
                 -> EXPIRED
```

Wallet ТРЯБВА да различава issuer revocation, wallet-unit revocation и local deletion. Local deletion не променя issuer status.

### 11.3 RP state machine

```text
DRAFT -> REVIEW -> ACTIVE -> SUSPENDED -> ACTIVE
                              -> REVOKED
```

Всяка промяна на purpose, attribute set, legal entity или endpoint създава нов policy version и може да изисква нов access certificate.

### 11.4 Активация

1. Инсталиране от проверен release channel и проверка на app integrity/provenance според платформата.
2. Създаване на local wallet profile и device-bound keys.
3. Remote/on-site identity proofing по пинования LoA High profile.
4. Проверка на device/key attestation.
5. Създаване на wallet-unit record `ATTESTATION_PENDING`.
6. Log commitment и издаване на WUA; pilot WIA при активен feature flag.
7. Local verification на attestation и transition до `ACTIVE`.
8. Предлагане, но не автоматично стартиране, на PID issuance и QES enrollment.

### 11.5 PID issuance

1. Wallet валидира issuer metadata и trust.
2. Създава issuance request, proof и idempotency key.
3. SVC-PID валидира wallet/unit status и proof.
4. ADP-REG извлича authoritative record и provenance.
5. Policy engine валидира completeness/match.
6. Изграждат се mdoc и SD-JWT VC от един canonical record/version.
7. Създава се log commitment.
8. Credentials се подписват и връщат.
9. Wallet валидира съдържание, signatures, status references и cross-format consistency.
10. Finalized commitment се проверява асинхронно.

### 11.6 Online presentation

1. Получаване и валидиране на signed request.
2. Проверка на RP certificate, registry state, endpoint и policy version.
3. Anti-overasking intersection.
4. User display и consent.
5. Holder binding/device authentication.
6. Presentation response.
7. Локален history record; няма server callback към Wallet Provider.

### 11.7 Proximity/offline presentation

- wallet не изисква network;
- verifier използва cached trust/status material с timestamp;
- presentation включва freshness/validity evidence според профила;
- verifier прилага risk class и max staleness;
- expired trust/status cache не се прикрива като valid online check;
- wallet не записва centrally къде е използвано credential.

🟦 Пилотна freshness стойност: 24 часа за low-risk demo use case и 4 часа за high-risk administrative use case. Финалната policy е Q-15.

### 11.8 Lost device и recovery

1. User/authorized process идентифицира wallet unit по account/recovery channel, не чрез private key export.
2. Unit се `SUSPENDED` незабавно.
3. При потвърдена загуба се `REVOKED`.
4. Издадените credentials се revoke/reissue-ват според issuer policy.
5. QES credential lifecycle се управлява отделно при QTSP; wallet revocation не се представя автоматично като certificate revocation, освен ако договорът го изисква.
6. Новото устройство минава пълен onboarding и получава нови keys/attestations.
7. Local history се губи, освен ако потребителят е направил изрично encrypted export; credential private keys не се backup-ват.

### 11.9 Upgrade и rollback

- release има approved provenance и policy compatibility;
- wallet валидира минимална допустима версия и blocked versions;
- data migration е versioned, transactional и tested;
- non-exportable key остава в secure hardware; при невъзможна migration credential се reissue-ва;
- rollback е разрешен само към неподправена и неподлежаща на security block версия;
- backend key/state migration използва HSM/TEE-supported secure transfer или documented re-key; операторът не получава plaintext keys.

---

## 12. Нефункционални изисквания и операции

### 12.1 Pilot capacity profile

🟦 Пилотният sizing target е:

- 10 000 активирани wallet units;
- 1 000 едновременни активни сесии;
- burst 100 API requests/s на public services;
- 1 000 000 transparency entries;
- поне 20 регистрирани RPs;
- поне 2 credential formats и 1 QTSP integration.

Това е тестова цел, не production forecast.

### 12.2 SLO и latency

| Показател | Pilot target |
|---|---|
| Monthly availability на core online APIs | 99.5% без предварително обявени maintenance windows |
| Status/trust read endpoints | 99.9% target |
| p95 internal API latency | < 500 ms без външна dependency |
| p95 PID issuance | < 10 s след наличен authoritative response |
| p95 online presentation wallet processing | < 2 s без user think time |
| p95 QES transaction | < 30 s без user think time и външен outage |
| RTO | 4 часа |
| RPO | 15 минути за registry/state data; 0 загубени finalized security-audit records |

Production SLO, penalties и operator model са Q-16.

### 12.3 Observability

✅ Observability съдържа:

- RED/USE service metrics;
- distributed traces само с opaque request/transaction IDs;
- structured logs с allowlist на полета;
- security audit отделно от operational logs;
- synthetic transactions със synthetic identities;
- privacy budget/review за всяка нова метрика;
- dashboards за issuance failure, status freshness, RP certificate failures, log consistency и QTSP errors.

Забранено е trace/log sampling на request/response body за credential, presentation, onboarding и QES операции.

### 12.4 Retention по подразбиране

🟦 До DPIA/решение Q-14:

| Данни | Pilot default |
|---|---|
| operational logs D1 | 30 дни |
| security audit D2 | 180 дни |
| admin approval/evidence | продължителност на пилота + 12 месеца |
| transient issuance cache | максимум 15 минути или до transaction completion |
| validation report | не се съхранява, освен ако caller изрично избере policy и legal basis |
| binary transparency | безсрочно, защото съдържа само public build data |
| issuance/QES commitments | retention не се фиксира преди DPIA; pilot environment може да се reset-ва с архивиран test evidence |

Тези срокове не са правно заключение и не се пренасят автоматично в production.

### 12.5 Backup и disaster recovery

- encrypted, immutable backups за registry/state/configuration;
- private wallet keys не се backup-ват centrally;
- HSM keys следват сертифицирана backup/replication процедура;
- restore test минимум веднъж на milestone след M1;
- disaster exercise преди M5;
- separate credentials и accounts за backup operator;
- backup restore не заобикаля audit, key version или revocation state.

### 12.6 Accessibility и localization

- Bulgarian е primary language; English е задължителен interoperability/support language;
- terminology е централизирана и versioned;
- critical screens минават screen-reader, dynamic text, contrast, keyboard/switch и cognitive clarity tests;
- legal/purpose text има short и full variant;
- user-facing errors избягват protocol jargon и съдържат actionable next step;
- accessibility regression е release gate.

### 12.7 Оперативни runbooks

Преди pilot handoff са задължителни runbooks за:

- compromised signing/release key;
- wallet mass suspension;
- RP CA or registry incident;
- authoritative-source outage;
- status/trust outage;
- QTSP outage/unauthorized transaction report;
- transparency inconsistency;
- failed deployment/rollback;
- data-subject request;
- security vulnerability disclosure;
- certificate/key rotation;
- disaster restore.


---

## 13. Модел за изпълнение от автономни агенти

### 13.1 Правило за автономност

✅ Агент може самостоятелно да променя компонент само когато:

- входният contract е пинован;
- acceptance criteria са машинно проверими;
- няма промяна на trust boundary, legal interpretation, cryptographic profile или public API major version;
- тестовите данни са synthetic;
- промяната не изисква production secret или институционален достъп.

Промяна извън тези граници създава ADR/decision request и не се „довършва“ чрез скрито допускане.

### 13.2 Задължителни файлове за компонент

```text
README.md
COMPONENT.yaml
CHANGELOG.md
LICENSE / NOTICE
api/openapi.yaml или api/asyncapi.yaml
SECURITY.md
THREAT_MODEL.md
data-inventory.yaml
VERIFICATION.md
adr/
tests/
```

### 13.3 Единен verification interface

Всеки компонент излага следните root targets, директно или чрез wrapper:

```bash
make bootstrap
make format-check
make lint
make unit-test
make contract-test
make integration-test
make security-test
make sbom
make provenance
make verify
```

`make verify` е non-interactive, deterministic и връща non-zero при failure. Няма тест, който зависи от лични данни, production account или ръчно натискане в UI. Manual tests са отделни и генерират подписан result record.

### 13.4 Definition of Ready

Задача е Ready, когато има:

- requirement IDs;
- ясни входове/изходи;
- test oracle;
- synthetic fixtures;
- dependencies и mock/simulator;
- security/privacy constraints;
- migration/backward-compatibility очакване;
- owner на open institutional dependency.

### 13.5 Definition of Done

Промяна е Done само когато:

1. кодът и contract-ите са актуализирани;
2. positive, negative, replay, malformed и authorization tests са зелени;
3. threat model/data inventory са проверени;
4. няма нов Critical/High vulnerability без одобрено exception;
5. SBOM и provenance са генерирани;
6. docs/runbook са актуализирани;
7. traceability matrix сочи test evidence;
8. integration CI е зелен на Android и iOS consumers, когато contract-ът ги засяга;
9. няма secrets, PII fixtures или debug endpoints;
10. change е review-нат от различен owner за security-critical код.

### 13.6 Последователност на изграждане

✅ Dependency order:

1. `baseline`, contracts, canonical models и testkit;
2. local trust/status fixtures и verifier simulator;
3. wallet forks — чист build и demo removal;
4. SVC-PID + synthetic authentic-source adapter;
5. online issuance/presentation end-to-end;
6. SVC-WP wallet lifecycle и attestations;
7. SVC-RPREG + anti-overasking;
8. offline/proximity and freshness policy;
9. QTSP simulator, после реален ADP-QTSP;
10. B6 validation reports;
11. transparency commitments/witnesses;
12. hardening, negative interoperability и evidence pack.

TEE integration не блокира ранния functional slice; тя се добавя след стабилен contract и преди high-assurance evidence milestone.

### 13.7 Забранени агентни анти-модели

- нов crypto protocol или „по-проста“ JWT схема вместо пинования стандарт;
- копиране на production-like personal data в fixtures;
- floating dependencies или unpinned containers;
- заобикаляне на failing security test;
- mock, който остава активен в release profile;
- „temporary“ admin bypass;
- direct DB integration между services;
- one-off provider branch вместо plug-in contract;
- telemetry, добавена без data inventory;
- твърдение за compliance само защото happy path работи.

---

## 14. Проверка, интероперабилност и evidence pack

### 14.1 Нива на проверка

| Ниво | Обхват |
|---|---|
| V1 Static | formatting, lint, type checks, forbidden APIs/secrets, license policy |
| V2 Unit/property | parsers, policy evaluation, state machines, crypto-library integration |
| V3 Contract | OpenAPI/AsyncAPI/schema compatibility, consumer-driven contracts |
| V4 Component integration | DB, HSM/KMS simulator, status/trust, adapters |
| V5 Protocol conformance | OpenID4VCI/VP, mdoc, SD-JWT VC, CSC, signature validation |
| V6 End-to-end | Android/iOS × issuer × RP × QTSP flows |
| V7 Security/privacy | abuse cases, penetration, mobile hardening, fuzzing, traffic/log inspection |
| V8 Resilience | outage, replay, clock skew, partial commit, restore, key rotation |
| V9 Independent assessment | external review/CAB-preparation evidence |

### 14.2 Задължителна interoperability матрица

Преди M5 се изпълняват минимум:

- Android wallet ↔ наш PID issuer ↔ наш verifier;
- iOS wallet ↔ наш PID issuer ↔ наш verifier;
- наш wallet ↔ поне един независим/официален EUDI test issuer или verifier;
- mdoc и SD-JWT VC за един и същ canonical PID;
- online и proximity presentation;
- valid, expired, suspended, revoked и unknown-status cases;
- registered, suspended, revoked и overasking RP;
- CSC/QES happy path, user cancel, replay, expired AER, wrong DTBS/R и provider outage;
- old/new compatible client-server version pair;
- Bulgarian/English rendering и accessibility path.

### 14.3 P0 acceptance сценарии

| ID | Сценарий | Очакване |
|---|---|---|
| ACC-001 | fresh install → activation → WUA | ACTIVE unit; non-exportable key; valid evidence |
| ACC-002 | PID issuance in two formats | attributes match canonical record; both validate |
| ACC-003 | legitimate RP requests age-over-18 | only derived claim disclosed |
| ACC-004 | RP requests full DOB outside registration | wallet blocks before disclosure |
| ACC-005 | RP certificate revoked | wallet blocks even if endpoint is reachable |
| ACC-006 | offline presentation with fresh cache | verifier accepts under declared risk policy |
| ACC-007 | offline presentation with stale cache | verifier warns/rejects according to policy; no false online claim |
| ACC-008 | lost device | old unit revoked; new keys and reissued credentials |
| ACC-009 | QES with valid AER | signature and detached evidence validate |
| ACC-010 | replayed/altered AER | SAM/adapter rejects; no signature |
| ACC-011 | log commit fails | no successful issuance response; transaction recoverable |
| ACC-012 | incompatible log checkpoints | witness/gossip alert with verifiable evidence |
| ACC-013 | operational log inspection | no token, PID attribute, EGN, document or disclosure payload |
| ACC-014 | dependency/release verification | SBOM/provenance/hash match approved baseline |
| ACC-015 | restore exercise | registry/status state restored within RTO/RPO without key/audit inconsistency |

### 14.4 Traceability matrix

`docs/evidence/traceability.csv` съдържа:

```text
requirement_id
source_reference
source_clause
interpretation
component_id
control_id
test_id
test_result_uri
manual_evidence_uri
owner
status
deviation_id
```

Няма ред `COMPLIANT` без test/evidence URI и reviewer.

### 14.5 Evidence pack

Пакетът включва:

- system architecture и trust-boundary diagrams;
- asset/data inventory и DPIA inputs;
- normative baseline и change log;
- requirement traceability;
- source, build, SBOM и provenance records;
- key-management design и ceremony/runbooks;
- threat models и security test results;
- protocol conformance reports;
- mobile platform assurance evidence;
- operational/resilience test results;
- incident, vulnerability disclosure и patch processes;
- list of deviations/open institutional dependencies;
- independent review reports;
- reproducible deployment instructions за clean staging environment.

### 14.6 Security exit gate

Pilot release не се подписва при:

- unresolved Critical/High vulnerability;
- known private-key export path;
- RP bypass или presentation without consent;
- unsigned/unpinned production dependency;
- PII in logs/transparency entries;
- status/revocation bypass;
- non-idempotent issuance that can create unintended duplicates;
- QES signing without valid AER/SAD evidence;
- missing rollback/recovery test;
- unreviewed legal/profile deviation.

---

## 15. Пътна карта до технически pilot handoff

> Датите са engineering milestones, не обещание за институционална сертификация.

| Milestone | Краен срок | Резултат |
|---|---:|---|
| M0 — Baseline freeze | 31.07.2026 | Q-01/Q-02 working assumptions; pinned source commits; contracts; repo manifests; synthetic test data |
| M1 — Vertical slice | 31.08.2026 | Android+iOS build; synthetic onboarding; PID issuance; online presentation; verifier; CI |
| M2 — Trust and lifecycle | 30.09.2026 | SVC-WP, WUA/pilot WIA, RP registry, status/revocation, lost-device flow, offline presentation |
| M3 — QES and evidence | 31.10.2026 | QTSP simulator + first real integration; AER; B6 reports; transparency commitments; protocol freeze |
| M4 — Hardening | 30.11.2026 | mobile/backend hardening, TEE/HSM profile where available, negative interop, resilience, DPIA inputs, runbooks |
| M5 — Pilot release candidate | 18.12.2026 | all P0 scenarios, independent review closure, evidence pack, clean staging deployment, handoff |
| Institutional deadline | 24.12.2026 | извън инженерния контрол: certification/notification/official provision |

### 15.1 Scope guardrails

До M5 не се допуска добавяне на:

- втори QEAA домейн;
- blockchain anchoring;
- собствен threshold signing;
- SIM signing;
- broad production migration;
- custom credential formats;
- нова analytics платформа;
- feature, която няма requirement ID и acceptance test.

### 15.2 MVP pilot profile

✅ MVP включва точно:

- две mobile platforms;
- един PID issuer;
- един canonical PID attribute set;
- mdoc + SD-JWT VC;
- online + proximity presentation;
- един RP registry и минимум две RP use cases;
- wallet lifecycle, suspension/revocation и replacement;
- един real/pre-production QTSP path;
- one B6 validation API;
- binary transparency + request-correlated issuance commitments;
- complete evidence and operations package.

QEAA pilot, NFC signing и public-ledger anchoring не са MVP blockers.

---

## 16. Рискове и съзнателни компромиси

| ID | Риск | Влияние | Мярка |
|---|---|---|---|
| R-01 | Националният закон/роли не са финализирани | блокира legal authority и production operator | role-neutral architecture; Q-01; no compliance overclaim |
| R-02 | Националната certification scheme закъснява | evidence може да не съвпадне с финалната схема | ранна CAB консултация; traceability; modular evidence |
| R-03 | EUDI RI е demo/reference quality | security/reliability gaps | production hardening checklist; independent review; no demo defaults |
| R-04 | Пинованият protocol profile се променя | rework/interoperability risk | change watch; feature flags; freeze after M3 |
| R-05 | Достъпът до authoritative sources се забавя | PID issuance не е реален | synthetic adapter + contract tests; early institutional owner |
| R-06 | QTSP не поддържа силния AER/SAM профил | QES гаранцията отслабва | hard contract requirement; simulator; reject bearer-only flow |
| R-07 | „Безплатен КЕП“ няма финансиране/entitlement policy | user promise не може да се изпълни | отделен enrollment; Q-11/Q-13; no automatic certificate creation |
| R-08 | TEE hardware/attestation не е наличен | high-assurance backend profile се отлага | HSM + hardened fallback; deviation; no fake attestation |
| R-09 | CPU/TEE vendor е доверителен корен | sovereignty и side-channel risk | defense-in-depth only; multi-platform evaluation; limited scope |
| R-10 | iOS binary reproducibility е ограничена | weaker public verification | source/dependency/provenance transparency; independent build review |
| R-11 | Transparency entries станат linkable | необратим privacy риск | no identity hashes; separate objectives; DPIA; Q-08/Q-14 |
| R-12 | Witness collusion или outage | split view може да остане незабелязан | diverse witnesses, gossip, archives, quorum policy |
| R-13 | rQES зависи от мрежа/QTSP | няма offline signing | clear UX; retry; provider portability; no false offline promise |
| R-14 | WYSIWYS на compromised device | user може да бъде подведен | device hardening, canonical rendering, second channel; residual risk stated |
| R-15 | Multiple wallets създават entitlement/fraud complexity | QES cost и revocation confusion | per-unit lifecycle; decoupled QES; Q-13 |
| R-16 | Operational model остане неуточнен | „пилот без собственик“ | Q-16 before M4; runbooks and handoff criteria |
| R-17 | Scope creep преди 24.12.2026 | пропуснат core/evidence | MVP guardrails; change board; optional features after M5 |
| R-18 | False sense of security from logs/TEE | governance bypass remains | precise guarantees, red-team abuse cases, independent review |
| R-19 | Offline stale status | acceptance of revoked credential | risk-class freshness and visible evidence; Q-15 |
| R-20 | Cross-border matching not tested | national-only pilot | independent issuer/verifier target and 2025/846 tests |

---

## 17. Регистър на оставащите решения

### 17.1 Решения, които вече не са отворени

✅ С тази версия се фиксират:

- компонентният каталог и workspace структура;
- default interface/API conventions;
- общият stack принцип „запазване на upstream + adapters“;
- state machines за wallet, credential и RP;
- отделен QES enrollment lifecycle;
- local-only presentation history;
- точната ограничена гаранция на log-gating;
- разделянето на binary, transaction-correlated и identity-wide transparency;
- TEE като ограничен high-assurance profile, не задължително за всяка услуга;
- attestation per session/privileged TTL вместо per HTTP request;
- detached AER evidence като задължителен fallback;
- pilot SLO/capacity, verification interface, Definition of Done;
- MVP и engineering roadmap до 18.12.2026 г.

### 17.2 Приоритизиран списък

| ID | Приоритет | Въпрос | Default до решение | Blocker за |
|---|---|---|---|---|
| Q-01 | P0 | Кои институции изпълняват Wallet Provider, PID Provider, RP Registrar, Trust operator, supervisor и operator? | МЕУ е sponsor/candidate provider; ролите са логически разделени. | legal authority, production |
| Q-02 | P0 | Потвърждаваме ли ARF 2.9.0 и RI `2026.06.38-Demo` като kickoff baseline? | Да; точни SHA/locks в M0. | всички компоненти |
| Q-03 | P0 | Какъв е официалният pilot cohort и кои две RP use cases са задължителни? | затворен cohort; e-government login + one administrative transaction | acceptance/privacy |
| Q-04 | P0 | Кои OS/device/WSCD комбинации се поддържат и каква attestation policy приемаме? | Android hardware-backed/StrongBox where available; iOS Secure Enclave; documented fallback tiers | certification/mobile scope |
| Q-05 | P0 | Кои са authoritative sources и canonical PID attribute mapping? | adapter contract + synthetic source до официален достъп | real PID issuance |
| Q-06 | P0 | Кой LoA High onboarding flow и каква роля има еАвтентикация като преходен мост? | remote onboarding по 2026/798 + assisted fallback | activation |
| Q-07 | P0 | WIA production requirement ли е към избрания deadline/profile или pilot feature flag? | feature flag до приет/pinned amendment | attestation profile |
| Q-08 | P0 | Нужна ли е identity-wide detection на parallel issuance и как се прави без linkable identifier? | не се твърди решена; request-correlated commitments only | transparency claim/DPIA |
| Q-09 | P0 | Има ли одобрена TEE/attestation инфраструктура в държавен/суверенен cloud? | HSM/hardened fallback с deviation | high-assurance backend |
| Q-10 | P0 | Кой оперира RP registry и CA; как се одобряват purpose/attribute sets? | role-separated B3 service + four-eyes | RP onboarding |
| Q-11 | P0 | Кои QTSP участват, как се финансира безплатният QES и какъв CSC/SCAL profile приемат? | one provider integration; no automatic enrollment | real QES |
| Q-12 | P0 | Какъв е статусът на националната certification scheme и какво evidence очаква CAB? | generic 2024/2981 evidence pack + early gap assessment | certification readiness |
| Q-13 | P1 | Колко wallet units може да има човек и как се брои free-QES entitlement? | multiple units; one independent QES entitlement/account policy | cost/fraud/recovery |
| Q-14 | P1 | Какви lawful bases и retention срокове одобрява DPIA за audit, commitments и notifications? | pilot defaults от §12.4; no identity log | privacy/operations |
| Q-15 | P1 | Каква offline freshness/risk policy се приема по use case? | 24h low-risk / 4h high-risk pilot | offline acceptance |
| Q-16 | P1 | Кой оперира след пускане, с какви SLO, budget, on-call и incident authority? | pilot SLO; production unset | handoff/production |
| Q-17 | P1 | Кои са witnesses и measurement approvers; какъв N-of-M quorum? | 2-of-3 pilot, различни operator domains | transparency/release governance |
| Q-18 | P1 | Какви договорни клаузи към QTSP са задължителни? | AER/SAM, audit, incident, evidence export, event commitments | provider contract |
| Q-19 | P2 | Българската лична карта има ли използваем QSCD signing profile и QTSP enrollment support? | NFC signing disabled | optional local QES |
| Q-20 | P1 | Какъв стандартизиран/договорен профил се използва за AER embedding? | detached evidence mandatory; embedding off | public-verifiable authorization |
| Q-21 | P1 | Какъв е B6 scope и интеграцията с ЦАИС ЕОП? | generic validation API + one sandbox RP adapter | pilot use case |
| Q-22 | P2 | Кой QEAA домейн се пилотира? | none in MVP | optional level C |
| Q-23 | P1 | Какви iOS compensating controls и evidence са достатъчни? | source/dependency/provenance + binary transparency | assurance/evidence |
| Q-24 | P1 | Как се обработват смърт, настойничество, identity correction и legal incapacity? | manual institutional workflow; no automated assumption | revocation/legal lifecycle |
| Q-25 | P1 | Къде се хоства production, какви sovereignty/DR constraints важат? | portable Kubernetes-compatible design; deployment unset | operations/TEE/DR |

Подробният decision brief за всеки въпрос е в
[регистъра на отворените решения](open-questions-v0.2.md).

---

## 18. Дефиниции и референции

### 18.1 Дефиниции

- **AER — Authorization Evidence Record:** device-signed, transaction-bound evidence за user authorization; проектен термин в тази спецификация, който трябва да бъде мапнат към пинования SCAL/SAD профил.
- **WUA/WIA:** Wallet Unit / Wallet Instance Attestation според пинования правен и технически профил.
- **WSCD/WSCA:** Wallet Secure Cryptographic Device/Application.
- **SAD/SAM:** Signature Activation Data / Signature Activation Module.
- **SCAL2:** Sole Control Assurance Level 2.
- **DTBS/R:** Data To Be Signed / Representation.
- **Log commitment:** криптографски ангажимент, приет от append-only log преди завършване на операцията.
- **Identity-wide detection:** способност потребителят да открие всяко издаване за същата правна самоличност, включително паралелен wallet/certificate; не е решена само чрез request correlation.
- **Policy version:** неизменяем идентификатор на правилата, по които е взето решение.
- **Pilot profile:** ограничен deployment/conformance profile за техническа проверка; не е production/national profile.

### 18.2 Контролирани референции

Минималният source register включва:

1. Регламент (ЕС) № 910/2014, изменен с Регламент (ЕС) 2024/1183;
2. актове за изпълнение 2024/2977, 2024/2979, 2024/2980, 2024/2981 и 2024/2982;
3. актове 2025/846, 2025/847, 2025/848, 2025/849, 2025/1567 и 2025/1569;
4. Регламент за изпълнение (ЕС) 2026/798;
5. EUDI Wallet Architecture and Reference Framework 2.9.0;
6. EUDI Wallet Reference Implementation repositories и пинованите release/commit IDs;
7. приложимите OpenID4VCI, OpenID4VP, HAIP, ISO 18013-5/7, ETSI 119 4xx/5xx/6xx и CSC профили;
8. официалния български закон/национална схема, когато бъдат приети;
9. approved organizational policies, DPIA, CP/CPS и QTSP договори.

### 18.3 Правило за актуалност

`baseline/legal-sources.md` се проверява седмично до M5 и преди всеки release candidate. Висящите инициативи PLAN/2025/2856, PLAN/2025/2854 и PLAN/2025/2863 остават watch items, докато не бъдат приети и публикувани като приложими актове. Draft текст не се превръща мълчаливо в production requirement.

---

## Приложение A — Минимален requirement-to-component mapping

| Requirement group | Primary components | Verification |
|---|---|---|
| WAL-001–004 | APP-AND, APP-IOS, SVC-WP, SVC-PID | ACC-001/002/006/007 |
| WAL-005–008 | APP-AND, APP-IOS, SVC-RPREG | ACC-003/004/005 |
| WAL-009–010 | APP-AND, APP-IOS, SVC-WP, SVC-STATUS | ACC-008/013 |
| WAL-011–012 | APP-AND, APP-IOS, ADP-QTSP, SVC-VAL | ACC-009/010 |
| SRV-001–003 | SVC-PID, ADP-REG, SVC-TLOG | ACC-002/011 |
| SRV-004–006 | SVC-WP, SVC-STATUS, SVC-TRUST | ACC-001/008 |
| SRV-007–008 | SVC-RPREG | ACC-003/004/005 |
| SRV-009–011 | SVC-TRUST, SVC-STATUS, SVC-VAL | protocol/status test suites |
| SRV-012–015 | всички services, PKG-CONTRACTS, OPS | ACC-013/014/015 |
| Transparency §8 | SVC-TLOG, SVC-WIT, wallets | ACC-011/012 |
| Supply chain §9.6 | всички repos, CI, OPS | ACC-014 |

## Приложение B — Release profile checklist

- [ ] няма demo endpoints, anchors, credentials или secrets;
- [ ] exact source/dependencies са пиновани;
- [ ] supported protocol/profile matrix е публикувана;
- [ ] trust/status/RP certificate negative tests са зелени;
- [ ] PII/log inspection е зелен;
- [ ] mobile hardening и jailbreak/root policy са документирани;
- [ ] SBOM, provenance, vulnerability triage и license report са приложени;
- [ ] key rotation/revocation/restore tests са приложени;
- [ ] accessibility/localization regression е зелен;
- [ ] open deviations имат owner, expiry и compensating control;
- [ ] independent reviewer е подписал release evidence;
- [ ] deployment е възпроизведен от чиста среда.
