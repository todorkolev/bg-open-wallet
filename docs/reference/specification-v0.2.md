# Спецификация: Българска отворена eID екосистема (EUDI Wallet)

> **Каноничен документ:** това е пълната работна спецификация. За визуална
> навигация по теми започнете от [началната страница на документацията](../README.md).
>
> **Версия:** 0.2 — работна архитектурна база  
> **Дата на проверка:** 17.07.2026 г.
> **Статус:** контролирана planning specification; `WP-00`-ready, feature implementation gated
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

Маркерът за зрелост на решението не е източник на норма. Всяка контролирана
requirement group ТРЯБВА да има поне един source-class label. В traceability реда label-ът се записва
с каноничната `norm_class` стойност:

| Display label | `norm_class` | Значение |
|---|---|---|
| `EU` | `EU-LAW` | Задължение от правото на ЕС; посочва се конкретен акт, член/параграф/приложение и дата на приложимост. |
| `BG` | `BG-LAW` | Приложима българска норма или формално институционално решение. |
| `ARF` | `ARF` | Пиновано изискване от Architecture and Reference Framework. |
| `EUDI-TS` | `EUDI-TS` | Пинована EUDI техническа спецификация; не е закон или външен стандарт. |
| `STANDARD` | `STANDARD` | Пинован външен стандарт или профил. |
| `ARF/TS` | `ARF`, `EUDI-TS` и/или `STANDARD` | Umbrella label само когато източниците са алтернативни или exact profile още е open. Ако два източника едновременно управляват поведението, те се изписват като отделни display tokens и получават отделни provenance редове. |
| `PROJECT` | `PROJECT-POLICY` | Проектна security, privacy, UX или operational политика, която може да е по-строга от минимума. |
| `CONTRACT` | `CONTRACT` | Договорно изискване към външен доставчик; не се представя като закон. |
| `OPEN` | `OPEN-ASSUMPTION` | Временно работно допускане; не е правно или институционално заключение и има owner/expiry в decision register. |

### 0.2 Какво е добавено спрямо предходната версия

В тази версия са попълнени следните липсващи части:

1. нормативна база с правила за пиноване и управление на промени;
2. актьори, отговорности и разделение на ролите;
3. контролирани функционални и нефункционални requirement groups с идентификатори и задължителен decomposition gate преди implementation;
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
| SUC-002 | PID се издава в ISO/IEC 18013-5 mdoc и в SD-JWT VC профила на отделно пинованите ARF и PID Rulebook sources; traceability записът отделно мапва втория профил към правната референция към W3C VCDM 1.1, но съответствието не се счита за установено преди пинован clause-level mapping и independent review. |
| SUC-003 | Регистрирана RP може да заяви само предварително деклариран набор атрибути; нерегистрирана или несъответстваща заявка се блокира. |
| SUC-004 | Един end-to-end rQES поток работи с реален или квалифициран pre-production QTSP endpoint и device-bound authorization evidence. |
| SUC-005 | Загубено устройство може да бъде отнето и заменено без пренасяне на wallet private keys. |
| SUC-006 | Credential/PID/Wallet Unit validity и revocation, както и приложимите Wallet Solution/RP registration suspension states, се проверяват по отделните им online profiles; офлайн представянето прилага документирана freshness политика. |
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
- всички секторни QEAA атестации в MVP; един опционален домейн може да бъде добавен едва след решение по Q-22.

---

## 2. Нормативна и техническа база

### 2.1 Правна котва

✅ Основата е Регламент (ЕС) № 910/2014, изменен с Регламент (ЕС) 2024/1183. Работният краен срок за предоставяне на поне един EUDI Wallet е **24.12.2026 г.** Този срок е институционален; настоящият проект доставя технически пилот и evidence pack преди него.

### 2.2 Приети актове за изпълнение

| Източник | Роля в проекта | Бележка |
|---|---|---|
| 2024/2977 | PID/EAA issuance, verification, revocation и validity status | Нормативна база за credential lifecycle; не се извлича общ reversible-suspension model, ако актът или пинованият Rulebook не го предвижда. |
| 2024/2979 | Integrity и core wallet functionality | База за wallet unit, WUA, WSCD/WSCA и pseudonyms. |
| 2024/2980 | Commission ecosystem notifications | Тясна база за нотифициране на Commission за Wallet Providers, PID Providers и access-certificate providers; не се използва като обща правна котва за целия trust framework. |
| 2024/2981 | Certification framework | Определя посоката на evidence pack; националната схема остава външна зависимост. |
| 2024/2982 | Protocols и interfaces | База за OpenID и ISO интерфейсите. |
| 2025/846 | Cross-border identity matching | Включва се в test plan, но production access до източници е външна зависимост. |
| 2025/847 | Security breaches и suspension | База за incident и emergency suspension процесите. |
| 2025/848 | RP registration | База за SVC-RPREG, RP access certificates и опционални RP registration certificates; прилага се от 24.12.2026 г. |
| 2025/849 | Certified-wallet information | Външен notification процес. |
| 2025/1567 | Remote QSCD management | Следи се и се имплементира съвместим профил, но приложимостта му започва на 19.08.2027 г.; не се представя като единствената правна база за пилота през 2026 г. |
| 2025/1569 | QEAAs и electronic attestations | База за status/privacy профила и бъдещите QEAA пилоти. |
| 2026/798 | Remote onboarding | Само за маршрут с е-идентификационно средство на LoA Substantial плюс допълнителни дистанционни процедури, които заедно достигат LoA High; LoA High eID е отделен маршрут. |

Правната формулировка на 2024/2977 посочва ISO/IEC 18013-5:2021 и W3C Verifiable
Credentials Data Model 1.1. Observed ARF и отделно moved PID Rulebook 1.6
използват SD-JWT VC като допълнително техническо профилиране на втората
репрезентация. Това е `EU` → `ARF`/Rulebook candidate mapping с отделни
`GUIDE-EU-001` и `GUIDE-EU-004` provenance редове, а не твърдение, че самият
SD-JWT VC е изрично назован в акта.

### 2.3 Контролирана работна база към 17.07.2026 г.

🟦 До решение по Q-02 се използва следната база:

| Артефакт | Работна версия | Правило |
|---|---|---|
| Architecture and Reference Framework | candidate `v2.9.0`; observed local gitlink `c03dc5a…` | Candidate release и текущият shallow `main` snapshot са различни записи; release object-ът не е наличен локално и approval е `PENDING`. |
| PID Rulebook | observed `1.6` at catalog gitlink `9b9bd9a…`; candidate release `PENDING` | Rulebook-ът е moved в отделен repository и има собствен `GUIDE-EU-004`/`versions.lock` pin; observed commit-ът е candidate profile input, не production approval. |
| Android Reference Wallet | candidate `2026.06.38-Demo`; observed `5657268…` | Demo candidate е reference-only; release object, dependency lock и adoption review са pending. |
| iOS Reference Wallet | candidate `2026.06.38-Demo`; observed `2bce046…` | Demo candidate е reference-only; release object, dependency resolution и adoption review са pending. |
| EUDI server/reference libraries | observed local gitlinks; component selection pending | Одобреният build няма да използва плаващ `main`; избраните commits и locks се записват в `baseline/versions.lock`. |
| OpenID4VCI / OpenID4VP / HAIP | версиите, декларирани от пинования EUDI RI и приложимите актове | Всяко отклонение изисква ADR. |
| WUA profile | ARF 2.9 + TS3 | `WUA` е общото понятие за WIA и KA; пиноват се точни TS3 версия, WIA/KA formats, claims, status и privacy options. Бъдещи правни или TS изменения са change-watch items, а не „WIA feature flag“. |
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

✅ `baseline/` съдържа следните контролирани артефакти; наличието им не променя
техните `PENDING`/`NOT_ASSESSED` statuses:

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
2. ✅ **Минимално security-critical ядро; изрична граница на оценка.** Security-critical кодът е малък, изолиран и с по-бавен release cadence. Това е проектна мярка за оценимост, а не твърдение, че само то е обект на сертификация. Приложимата национална схема/CAB определя target of evaluation за цялата Wallet Solution и засегнатите софтуер, hardware, services, settings, configurations и operational processes.
3. ✅ **Privacy by construction.** Няма централен граф на използванията, няма hidden analytics и няма лични атрибути в журнали, traces, crash reports или transparency entries.
4. ✅ **Explicit trust.** Всеки trust root, операторска способност и външна зависимост е записан; „zero trust“ не се използва като маркетингов заместител на анализ.
5. ✅ **Fail closed за доверие; fail usable за UX.** Неясен issuer/RP/status/attestation резултат блокира чувствителната операция. Локалният dashboard и несекретни функции остават достъпни.
6. ✅ **Сменяемост.** QTSP, registry adapters, log engine, notification channel и hosting platform са зад стабилни интерфейси.
7. ✅ **Evidence as code.** Изискване без автоматичен тест или изрично описано manual evidence не е завършено.
8. ✅ **No hidden operator path.** Административните операции използват същите политики, audit и four-eyes controls; няма „support override“, който издава или подписва от името на потребител.
9. ✅ **Open-source licensing като release gate.** Application software components, за които се прилага чл. 5a, пар. 3 от eIDAS, ТРЯБВА да имат изричен open-source license и публикуван source. Не се твърди „open source“ преди наличие на лиценз. Всяко ограничено изключение за non-device component се мотивира по приложимото право; third-party SDK/HSM/QTSP ограниченията се описват в SBOM и license register.
10. ✅ **Interoperability over novelty.** Нестандартно разширение не се активира в production profile без negotiation, versioning и fallback.

---

## 4. Актьори и отговорности

| Роля | Отговорност | Забранено/ограничено |
|---|---|---|
| Wallet Provider | издава/управлява wallet units и приложението; издава WUA артефактите WIA и KA по пинования TS3 профил; recovery; validation mechanisms | няма достъп до историята на представянията; не може да подписва вместо потребителя |
| PID Provider | извлича атрибути от автентични източници и издава PID | не съхранява RP transaction history; не издава извън регистриран wallet/session policy |
| RP Registrar | регистрира RP, intended use и допустими атрибути; поддържа националния регистър и десетгодишните записи | не се смесва автоматично с доставчика на access certificates, доставчика на optional registration certificates или с органа, който оценява правната основа |
| RP Access-Certificate Provider | издава/отнема certificate за автентикация и валидация на регистрираната RP | access certificate не се третира като пълен носител на intended-use/attribute policy |
| RP Registration-Certificate Provider | при мандат от държавата членка издава optional registration certificate с intended use и регистрираните атрибути | не заменя access certificate и не разширява регистрирания intended use |
| Trust-list operator | публикува националните trust anchors и notification data | няма право еднолично да одобрява application releases |
| Status operator | публикува validity/revocation status по конкретния credential/Wallet Unit profile с минимална linkability | не измисля generic suspension state и не приема stable subject identifier в публичен status endpoint |
| QTSP/rQES provider | идентификация/издаване на QES certificate, rQSCD, SAM/HSM signing, timestamping | няма production signing без валиден SAD по пинования SCAL profile и одобрен contractually testable AER-to-SAM/authorization mapping; pilot/simulator flow винаги пази detached AER, но не твърди production enforcement; няма скрито enrollment |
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
| J-01 | Wallet Unit activation | Wallet Instance и Wallet Provider се автентикират взаимно, създават се user-authentication methods/account и key storage, издават се WIA+KA и unit става `OPERATIONAL`; това само по себе си не е LoA High доказване на civil identity. |
| J-02 | Получаване и activation на PID | PID subject identification/delivery достига LoA High; потребителят вижда issuer, тип, атрибути и срок; PID остава под local `ACTIVATION_PENDING` gate и е използваем само след успешен activation mapping. |
| J-03 | Online presentation | RP е валидирана; заявката е в регистрирания purpose/attribute set; потребителят потвърждава disclosure. |
| J-04 | Proximity/offline presentation | Представянето работи без wallet network; verifier прилага freshness и risk policy. |
| J-05 | Pseudonymous access | Избраният регистриран pseudonym е стабилен в scope-а на същата RP; user може да има повече от един pseudonym за RP, а различни RP не могат да ги корелират по стойност или protocol metadata. |
| J-06 | Qualified signature | Потребителят вижда DTBS/R контекст, потвърждава, device създава authorization evidence и QTSP връща валидируем QES. |
| J-07 | Загубено устройство | Старият unit влиза в immediate project hold и след потвърждение се revoke-ва terminally; successor минава нова Wallet Unit activation; private keys не се възстановяват от backup. |
| J-08 | RP complaint/erasure request | Wallet генерира адресирана заявка и следи статуса ѝ локално; не твърди, че изтриването е изпълнено без доказателство от RP. |
| J-09 | Второ устройство | Всеки wallet unit има отделни keys/attestations и се управлява/отнема независимо. |
| J-10 | Upgrade | Нов build има одобрена provenance/measurement; няма downgrade; credential data се мигрира без export на non-exportable keys. |
| J-11 | Wallet-to-wallet | Capability остава disabled до Q-26. След pin Holder wallet автентикира genuine/non-revoked Verifier wallet по approved TS9 mechanism, Verifier валидира presentation, user одобрява, rate limits важат и двата units записват type-specific result без WIA/KA disclosure. |
| J-12 | Export/migration | До `DEC-027` capability-то е disabled, защото observed TS10 `MigrationData` не дава очевиден field за изисквания от ARF Mig_03a metadata fallback при non-device-bound attestation. Одобреният profile ТРЯБВА да запази transaction log, device-bound reissuance metadata без attribute identifiers/values и за всяка non-device-bound attestation — metadata fallback или, само по user choice, пълния transferable credential. Private keys не се export-ват; generic configuration не се представя като част от TS10 schema. |
| J-13 | Support/report | User достига technical support и може да report-не vulnerability/security incident през payload-minimised support boundary; suspicious/unlawful RP request използва отделно публикуваните канали на компетентния DPA и се записва локално, без wallet backend да копира credential payload по подразбиране. |

### 5.2 Изисквания към портфейла

| ID | Ниво | Source class | Изискване |
|---|---|---|---|
| WAL-001 | ТРЯБВА | `ARF + EUDI-TS + PROJECT` | Wallet Unit activation взаимно автентикира Wallet Instance и Wallet Provider и установява account с бъдещи user-authentication methods, независими от Wallet Unit и user device. Provider-ът активира unit само след проверка на поне един WSCA/WSCD, сертифициран за приложимите LoA High изисквания, издава поне една KA за него и поне една KA за всеки допълнителен keystore и проверява, че съответните private keys са защитени там и са под user control; exact approved device/certification profile остава Q-04 gate. Издава се и поне една WIA по пинования profile. Wallet Unit activation не се представя като LoA High subject identification; това е отделна част от PID issuance/activation. |
| WAL-002 | ТРЯБВА | `ARF + EUDI-TS + PROJECT` | За нов PID/attestation wallet unit заявява нов key pair, освен при изрично одобрения synchronous remote-HSM case. WSCA interface не позволява export на private key от WSCD; native WSCD/keystore export behavior е profile-specific, а по-строгата project policy забранява plaintext/private-key export и изисква отделно одобрение за допустима secure migration. Hardware-backed key, StrongBox или Secure Enclave не се третират сами по себе си като доказан certified WSCA/WSCD. |
| WAL-003 | ТРЯБВА | `EU + ARF` | Поддържа PID в ISO/IEC 18013-5 mdoc и в SD-JWT VC профила на ARF и отделно пинования PID Rulebook; валидира issuer, status, schema и trust chain преди съхранение. Съответствието на SD-JWT VC профила с правната W3C VCDM 1.1 референция не се счита за установено, докато точните standard/Rulebook версии, профил и clause-level mapping не са пиновани и независимо прегледани. |
| WAL-004 | ТРЯБВА | `EU + ARF/TS` | Поддържа remote presentation по пинован OpenID4VP/ISO 18013-7 profile и proximity presentation по ISO 18013-5. Не класифицира 18013-7 като proximity transport. |
| WAL-005 | ТРЯБВА | `EU + PROJECT` | Показва RP identity, intended use и точните атрибути преди consent, като различава access certificate от registry/optional registration-certificate policy data. Retention declaration и controller/legal-basis display са по-строго `PROJECT` разширение, а не Annex I minimum на 2025/848. |
| WAL-006 | ТРЯБВА | `EU + PROJECT` | Прилага data minimisation и позволява избор само в границите на заявката; derived attributes се предпочитат пред raw values. |
| WAL-007 | ТРЯБВА | `EU + ARF/TS` | Генерира и управлява един или повече RP-specific pseudonyms без cross-RP linkability по пинования профил; user избира кой регистриран pseudonym да използва, когато има повече от един. |
| WAL-008 | ТРЯБВА | `EU + ARF + PROJECT` | Блокира нерегистрирана RP, невалиден RP access certificate и downgrade. При registered intended-use/attribute mismatch observed ARF допуска user override след warning; по-строгият project default блокира заявката до отделно одобрен profile/decision и не се представя като ARF минимум. |
| WAL-009 | ТРЯБВА | `EU + ARF + EUDI-TS + PROJECT` | Съхранява transaction history локално, confidential/integrity-protected, позволява export и не я синхронизира по подразбиране. User може да изтрие всеки transaction дори преди minimum retention period след предупреждение за последиците; автоматично/size-driven изтриване преди срока изисква предварително известяване и export guidance по пинования dashboard profile. |
| WAL-010 | ТРЯБВА | `EU + ARF/TS + PROJECT` | Показва всички wallet units на user и поддържа незабавен lost-device report, reversible `PROJECT_LOCAL_HOLD` като fail-closed project control и user-requested Wallet Unit revocation. Wallet Provider автентикира регистрирания user преди да приеме revocation request. Hold-ът не е ARF suspension state; unit revocation е terminal, а replacement е връзка към нов unit. |
| WAL-011 | ТРЯБВА | `EU + ARF/TS + PROJECT` | Поддържа rQES чрез сменяем Signature Provider интерфейс и поне една configured default qualified signing service; remote flow валидира, че rQSCD е част от qualified service на QTSP, поддържа mandatory PAdES profile, показва потвърден резултат от signature creation и прилага пинования SCAL/ETSI/CSC contract. QES enrollment е отделен, изрично иницииран процес. |
| WAL-012 | ТРЯБВА | `PROJECT + ARF/TS` | Показва WYSIWYS контекст за подписване: документ/тип, human-readable summary, hash/identifier, QTSP и правен ефект. |
| WAL-013 | ТРЯБВА | `EU + PROJECT` | Не изпраща credential payload, presentation history или subject identifiers към analytics/crash systems. |
| WAL-014 | ТРЯБВА | `EU + PROJECT` | Поддържа Bulgarian и English UX и приложимите accessibility изисквания; critical flows са достъпни без color-only cues. |
| WAL-015 | СЛЕДВА | `PROJECT` | Позволява втори канал за signing notification, управляван отделно от wallet push channel. |
| WAL-016 | ТРЯБВА | `PROJECT` | Показва trust/status freshness и разбираемо обяснение при блокирана операция. |
| WAL-017 | ТРЯБВА | `EU + ARF + PROJECT` | Поддържа activation на новоиздаден PID по LoA High профила и държи local `ACTIVATION_PENDING` gate до успех. Gate-ът не се представя като issuer wire status и не управлява самостоятелно ARF Wallet Unit state. При обичайно issuance на или след `validFrom` PID и unit следват отделните ARF issuer/unit transitions при issuance; pre-provisioned `ISSUED` edge-ът и exact activation mechanism се пиноват изрично. Presentation или друга употреба преди activation success е забранена независимо от issuer/unit state. |
| WAL-018 | ТРЯБВА | `EU + EUDI-TS + OPEN` | Поддържа wallet-to-wallet interaction само по одобрен immutable TS9 profile и пълния му conformance suite. Holder wallet автентикира verifier wallet като genuine, non-revoked unit на recognised Wallet Provider чрез механизъм, който още не е определен в observed TS9 snapshot; capability остава disabled до pin. `DEC-026` изрично приема или заменя observed candidate constraints: proximity-only mdoc, QR engagement, BLE device retrieval и sliding Verifier limits 5/hour, 20/day, 50/week; agent не избира SD-JWT, remote transport или различни limits по подразбиране. WIA/KA не се представят за тази цел, защото TS3 ги ограничава до issuance на PID/attestations. |
| WAL-019 | ТРЯБВА | `EU` | Логва всички успешни и неуспешни транзакции, включително presentation, signing/sealing и wallet-to-wallet, с минималните полета от §8.4. |
| WAL-020 | ТРЯБВА | `EU` | Поддържа подаване на report към компетентния орган за защита на данните и пази в transaction history запис за изпратения report. |
| WAL-021 | ТРЯБВА | `EU + OPEN` | Production profile предоставя на физически лица QES по подразбиране и безплатно; отворени са само funding/entitlement и евентуалната пропорционална граница до непрофесионална употреба, а не самото задължение. Пилотът може да използва sandbox/pre-production QTSP, без да твърди production fulfillment. |
| WAL-022 | ТРЯБВА | `EU + EUDI-TS` | Предоставя отделен EU Digital Identity Wallet Trust Mark интерфейс с марката, обща certification информация и връзки към актуалния certification status по пинования TS1. Пилотът показва ясен `NOT CERTIFIED / PILOT` state и никога не имитира официалната марка. |
| WAL-023 | ТРЯБВА | `EU + ARF + EUDI-TS + OPEN` | Migration capability остава disabled до `DEC-027`, защото observed TS10 `MigrationData.listOfCredentials` покрива device-bound metadata, а `nonDeviceBoundCredentials` съдържа full credential и не дава очевидна representation за ARF Mig_03a metadata fallback. Одобреният immutable profile ТРЯБВА да reconcile-не това без proprietary field по подразбиране и да използва JWE с `PBES2-HS256+A128KW` и `A128GCM`: current transaction log; device-bound reissuance metadata без attribute identifiers, attribute values или private keys; и за всяка non-device-bound attestation — същия metadata fallback или, само по user choice, пълния transferable credential. Import проверява integrity/password, пази provenance и reissue-ва metadata-only artefacts. Друг download/export или configuration format е отделен versioned contract, не разширение на TS10 schema. |
| WAL-024 | ТРЯБВА | `EU + PROJECT` | Предоставя лесно достъпни technical-support, vulnerability и security-incident entry points през ADP-SUPPORT; показва owner, contact, status и expected response и не включва credential payload без изрична необходимост/consent. За suspicious/unlawful-request report използва отделно публикуваните browser/email/phone канали на компетентния орган за защита на данните и не го насочва към общ support operator. |
| WAL-025 | ТРЯБВА | `EU + ARF/TS` | За QEAA, PuB-EAA и non-qualified EAA извлича и пази embedded disclosure policy, ако има; поддържа поне Annex III политиките „authorised relying parties only“ и „specific root of trust“, оценява ги спрямо RP request/access certificate, показва резултата и дава на user да allow/deny. Не се приписва такава policy на PID без отделна правна/техническа основа. |
| WAL-026 | ТРЯБВА | `EU + OPEN` | Използването на wallet е доброволно; pilot RP acceptance не поставя неизползващите wallet в неблагоприятно положение и документира поне един достъпен alternative access path. Точната българска процедура остава open до приет national source и Q-01 review; draft не се маркира като `BG-LAW`. |
| WAL-027 | ТРЯБВА | `PROJECT + CONTRACT + OPEN` | За всяка project QES transaction device създава signed, single-use, audience- и DTBS/R-bound AER и пази detached evidence package; expired, replayed, altered, wrong-audience или wrong-DTBS/R AER се отхвърля преди signing authorization. AER не заменя SCAL/SAD. Production rQES остава disabled, докато одобрен QTSP contract и pinned profile не направят AER-to-SAM/authorization mapping-а testable; pilot/simulator flow пази detached AER, но не твърди production sole-control enforcement. Standard-profile embedding остава disabled до Q-20. |

### 5.3 Изисквания към сървърната екосистема

| ID | Компонент | Source class | Изискване |
|---|---|---|---|
| SRV-001 | SVC-PID + ADP-REG | `EU + EUDI-TS + PROJECT` | Издава PID само след валидни WIA/KA и request proof, successful versioned authoritative-source lookup през ADP-REG с provenance и policy decision. ADP-REG/versioning са project architecture boundaries, не допълнителни полета, приписани на EU/TS източника. |
| SRV-002 | SVC-PID | `EU + ARF` | Поддържа ISO/IEC 18013-5 mdoc и SD-JWT VC профила на отделно пинованите ARF и PID Rulebook sources без divergent subject data; legal-to-ARF/Rulebook mapping-ът е versioned и tested. |
| SRV-003 | SVC-PID | `PROJECT` | Използва idempotent issuance transaction; повторение със същия key не създава второ credential събитие. |
| SRV-004 | SVC-WP | `EU + ARF + EUDI-TS` | Управлява ARF Wallet Unit states `INSTALLED`/`OPERATIONAL`/`VALID`/`REVOKED`, user account association и издава WIA и KA по пинования TS3; keys на wallet unit не се генерират на сървъра. |
| SRV-005 | SVC-WP | `EU + ARF/TS + PROJECT` | Осигурява незабавен lost-device report, fail-closed project hold и документиран user-requested terminal revocation flow, който автентикира регистрирания user преди приемане на заявката. Отделно прилага Member-State decision за units при Wallet Solution suspension; не създава нормативен `SUSPENDED` Wallet Unit state. |
| SRV-006 | SVC-WP | `EU` | Предоставя публични, безплатни validation artefacts/endpoints без user tracking. |
| SRV-007 | SVC-RPREG + ADP-RP-ACCESS-CA + ADP-RP-REGCERT-CA | `EU + PROJECT` | Регистрира legal identity, intended uses, allowed attributes, contacts, endpoints, access-certificate references и, когато е мандатирано, optional registration-certificate references през отделните provider adapters. Legal-basis reference, controller и retention declaration са `PROJECT` policy extension към Annex I minimum; registry не държи certificate-provider signing keys. |
| SRV-008 | SVC-RPREG | `EU + PROJECT` | Публикува human- и machine-readable view; external registry lifecycle използва `REGISTERED`/`SUSPENDED`/`CANCELLED`, включително direct cancellation, а internal `DRAFT`/`REVIEW` са versioned project workflow states. Пази registration, certificate-issuance и change records 10 години по 2025/848, чл. 10. |
| SRV-009 | SVC-TRUST | `EU + PROJECT` | Консумира и валидира подписаните/versioned Commission trust artefacts и history. Публикува само national/project notification data или mirror artefacts в actor scope-а на одобрената национална роля; project mirror-ът е versioned и archived, но не се представя като изпълнение на Commission-owned `TLPub_03`/`TLPub_05`/`TLPub_08`. |
| SRV-010 | SVC-STATUS | `EU + PROJECT` | Отговаря без stable subject identifier и без response variation, позволяваща масово проследяване. |
| SRV-011 | SVC-VAL | `PROJECT` | Валидира QES, credential и wallet evidence по отделни versioned policies и връща машинно четим report, не само boolean. Exact нормативни/standard profiles за трите scopes се пиноват поотделно; generic service не се приписва на несвързана ARF presentation section. |
| SRV-012 | всички | `EU + PROJECT` | Не записват credential payloads, user consent contents или presentation pairs в operational logs; задължителната локална wallet transaction history не е operational telemetry. |
| SRV-013 | всички write paths | `PROJECT` | Използват request ID, idempotency key, append-only security audit и four-eyes за privileged admin actions. |
| SRV-014 | key-bearing services | `PROJECT + CONTRACT` | Използват approved HSM/KMS/TEE профила и договорената assurance граница за конкретната backend гаранция; няма plaintext export на private keys. Wallet-side WUA/WSCD clauses не се използват като blanket evidence за server key custody. |
| SRV-015 | всички | `PROJECT` | Публикуват OpenAPI/AsyncAPI contracts и backward-compatibility policy. |
| SRV-016 | SVC-PID + SVC-STATUS | `EU` | Публикуват PID validity/revocation policy; поддържат user-requested и mandatory SRV-020 WIA/KA-underlying-status-triggered PID revocation, необратим revocation state и privacy-preserving публичен PID status по 2024/2977. |
| SRV-017 | SVC-WP + SVC-STATUS + ADP-NOTIF | `EU + ARF` | След Wallet Unit revocation Wallet Provider уведомява засегнатия user без забавяне и до 24 часа с ясни причина, последици, оставащи/недостъпни функции и recovery/migration мерки; задължително използва канал, независим от revoked Wallet Unit, а wallet channel е само допълнителен. Публикува privacy-preserving Wallet Unit status по пинования profile. Това уведомление не се приписва на PID revocation. |
| SRV-018 | SVC-TLOG | `PROJECT` | Приема privacy-reviewed request-correlated commitments и public release-manifest hash/provenance commitments идемпотентно и crash-recoverable; issuance/signing response не е successful преди accepted commitment; публикува signed append-only checkpoints и никога raw PII, identity-derived или low-entropy correlation handle. |
| SRV-019 | SVC-WIT | `PROJECT` | Независими witnesses проверяват log consistency, co-sign/archive-ват checkpoints и обменят gossip без user identifiers; incompatible checkpoints създават verifiable split-view finding и блокират false-success claim. |
| SRV-020 | SVC-WP + SVC-PID + SVC-STATUS | `EUDI-TS` | Прилага пинования TS3 privacy/lifecycle contract: WIA TTL под 24 часа и at-most-one issuer/issuance употреба освен одобрен per-issuer reuse; KA и всеки attested key се използват at most once; presented WIA/KA status-maintenance horizon е поне 31 дни; technical validity end на издавания PID е строго преди и `client_status.exp`, и `key_storage_status.exp`, иначе issuance се отказва; PID Provider проверява WIA и KA status при issuance и след това поне веднъж на всеки 24 часа, докато PID е валиден, и terminally revoke-ва PID, ако което и да е underlying status е revoked. За PID с validity под 24 часа issuance check е достатъчен, освен ако пинованият profile изисква по-честа проверка. |

### 5.4 Cross-cutting governance, data и assurance изисквания

| ID | Обхват | Source class | Изискване |
|---|---|---|---|
| GOV-001 | release/legal | `EU + PROJECT` | Application software в приложимия eIDAS scope има explicit open-source license и published source; всяко допустимо ограничено изключение е clause-mapped, review-нато и видимо в SBOM/license report. Няма „open source“ claim само защото source е достъпен. |
| GOV-002 | roles/admin | `EU + PROJECT` | Несъвместимите institutional/service roles, keys, deployment identities, approval groups и audit scopes са разделени; privileged промяна използва four-eyes и named decision owner. |
| GOV-003 | всеки component | `PROJECT` | Всеки component има versioned manifest с owner, upstream/license, interfaces, data classes/retention, keys/secrets, trust assumptions, dependencies/consumers, verification commands, threat model, deployment profile и deviations. |
| DAT-001 | wallets/services/ops | `EU + PROJECT` | Забранени са централен usage graph, credential/presentation/consent payload telemetry, identity hashes в public logs и production-like personal test fixtures. Request IDs се третират като potentially personal до DPIA; real-data processing изисква approved inventory, lawful basis, controller/processor map, retention и explicit authority. |
| SEC-001 | всички components | `EU + ARF/TS + PROJECT` | Всеки component има review-нат threat model и negative/security tests за applicable abuse cases. Release е blocked при unresolved Critical/High, private-key export, consent/RP/status bypass, unpinned dependency, PII leakage, invalid QES authorization или непроверен recovery/rollback. |
| SUP-001 | source/build/release | `EU + PROJECT` | Source и dependencies са exact-pinned; build генерира SBOM, provenance, hashes, license report и reproducible/independent verification procedure. Release manifest hash-ът и provenance reference се публикуват като `release` commitment в SVC-TLOG, а inclusion/checkpoint/witness verification е release gate. Android и iOS evidence не се представят като по-силни от реално проверимото. |
| OPS-001 | operations/resilience | `EU + PROJECT` | Има reviewed SLO/RTO/RPO, incident/support runbooks, encrypted backups само за допустими data, key-aware restore/rotation/revocation/rollback exercises и immutable security-audit continuity. Wallet private keys не се backup-ват centrally. |

Раздели §7–§13 са design elaboration на тези IDs и на `WAL-*`/`SRV-*`/
`INC-*`; думата ТРЯБВА извън таблиците не създава скрито untraced requirement.
Тези 61 ID са coarse controlled requirement groups, а не твърдение, че всяка
таблична клетка вече е една независимо имплементируема/оценима норма. `WAL-009`,
`WAL-024`, `DAT-001`, `SEC-001`, `OPS-001` и всеки друг conjunctive ред се
разбиват в child control/requirement IDs в `WP-00`, преди feature задача или
parent status над `PLANNED`. Parent може да стане `VERIFIED`/`COMPLIANT` само
след всички приложими children. Ако elaboration не може да бъде мапнато без
скрит partial status, първо се добавя нов ID/child ID и traceability row.

### 5.5 Anti-overasking политика

✅ Wallet не решава дали всяка цел е законосъобразна; той проверява криптографски и регистърно заявеното. Алгоритъмът е:

1. валидира RP certificate и registry status;
2. извлича регистрираните `intended_use`, `requested_attribute_set` и `policy_version`, както и проектните extensions `retention`, `controller` и `legal_basis_reference`, ако са налични;
3. сравнява ги с подписаната presentation request;
4. пресмята минималното сечение между допустими, налични и user-selected атрибути;
5. блокира неизвестен атрибут, по-широка цел, по-дълъг retention или несъответстващ endpoint;
6. показва на потребителя несъответствието и локална възможност за report.

Derived claim като `age_over_18=true` ТРЯБВА да се предпочита пред пълна дата на раждане, когато RP profile го допуска.

### 5.6 Опционално ниво C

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
| SVC-RPREG | RP Registry | JVM/Kotlin + relational DB | RP registration, purposes, attribute policy и certificate references; няма certificate-provider private keys |
| SVC-TRUST | Trust Publication | подписани статични artefacts + API | validated Commission inputs и actor-scoped national/project mirrors, versions, signatures |
| SVC-STATUS | Status Service | stateless/read-optimised API + compact status data | credential/unit status без subject lookup API |
| SVC-VAL | Validation Service | adapter around mature ETSI/e-signature validation libraries | policy/configuration; report retention по заявена политика |
| SVC-TLOG | Transparency Service | RFC-9162-class append-only interface; engine replaceable | public commitments/checkpoints; никакъв raw PII |
| SVC-WIT | Witness/Gossip Service | независима минимална услуга | checkpoints и consistency evidence |
| ADP-REG | Authentic Source Adapter | отделен adapter за RegiX/ГРАО/МВР/друг източник | краткотраен response cache само ако е разрешен |
| ADP-RP-ACCESS-CA | RP Access-CA Adapter | provider-neutral contract към отделния access-certificate provider | certificate references и минимални status metadata |
| ADP-RP-REGCERT-CA | RP Registration-CA Adapter | provider-neutral contract към optional registration-certificate provider | certificate references и минимални status metadata |
| ADP-QTSP | QTSP Adapter | CSC API v2/ETSI profile adapter | provider config, transaction references, evidence hashes |
| ADP-NOTIF | Notification Adapter | provider-neutral boundary за mandatory independent Wallet Unit revocation notices и optional separately consented QES second channel | destination token/consent; без document payload |
| ADP-SUPPORT | Support/Reporting Adapter | provider-neutral inbound boundary само за technical support, vulnerability и security-incident reports; DPA reporting остава отделен external route | case metadata, contact/consent и payload-minimised attachments; без credential payload по подразбиране |
| PKG-CONTRACTS | Shared Contracts | OpenAPI 3.1, JSON Schema, AsyncAPI | няма runtime data |
| PKG-TESTKIT | Conformance/Test Kit | fixtures, simulators, negative tests | synthetic data only |
| PKG-POLICY | Shared Policy Models | versioned intended-use, retention, risk и lifecycle policy schemas | няма runtime data |
| OPS-PLATFORM | Deployment/Observability | Kubernetes-compatible manifests, Helm, OpenTofu/Terraform, OpenTelemetry | operational metadata без business payload |

✅ Не се пренаписва upstream компонент само за уеднаквяване на езика. Адаптер или contract boundary е предпочитан пред rewrite.

### 6.2 Репо/workspace структура

```text
/
├── .github/
├── baseline/
├── docs/
│   ├── architecture/
│   ├── adr/
│   ├── decisions/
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
│   ├── rp-access-ca/
│   ├── rp-registration-ca/
│   ├── qtsp/
│   ├── notifications/
│   └── support-reporting/
├── packages/
│   ├── contracts/
│   ├── testkit/
│   └── policy-model/
├── infra/
│   ├── local/
│   ├── staging/
│   ├── pilot/
│   └── observability/
├── integration/
│   ├── presentation/
│   ├── qes/
│   ├── recovery-migration-incidents/
│   └── release/
├── scripts/
├── upstream/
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
| Remote presentation | OpenID4VP + приложим ISO/IEC 18013-7 profile/HAIP; signed request и RP identity binding |
| Proximity/offline | ISO/IEC 18013-5; transports и reader authentication по пинования profile |
| Remote signing | CSC API v2 + приложим ETSI TS 119 432/SCAL2 профил |
| Signature formats | PAdES е mandatory legal baseline candidate; XAdES/JAdES/CAdES/ASiC са disabled до approved use case/profile по §10 |
| Trust/status | приложимите ETSI/EUDI formats, пиновани в `conformance-profile.md` |
| RP registration | machine-readable national registry по 2025/848; RP access certificate за authentication/validation; optional RP registration certificate за intended use и регистрираните атрибути, когато е издаден |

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
| D1 Operational | service health и доказано non-user aggregate metrics | кратка retention; без връзка към subject |
| D2 Security-sensitive | key IDs, attestation evidence, admin audit | криптиране, строг RBAC, ограничена retention |
| D3 Personal/linkable | PID attributes, contact destination, registration records и request/transaction IDs до DPIA доказване на unlinkability | purpose limitation, encryption, access logging и approved retention |
| D4 Secret/key material | private keys, recovery secrets, HSM credentials | non-exportable или secret manager; никога в logs/backups в plaintext |

### 8.2 Къде живеят данните

| Данни | Място |
|---|---|
| PID/EAA credentials | само в wallet secure storage, освен transient issuance processing |
| Transaction history за всички типове от §8.4 | само локално в wallet по подразбиране |
| RP registration | SVC-RPREG, защото е публично/регулаторно регистърно съдържание; mandatory records се пазят 10 години |
| Wallet unit lifecycle | SVC-WP, минимален state record |
| Credential/unit status | SVC-STATUS в privacy-preserving representation |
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

Wallet dashboard пази локално всички завършени и незавършени транзакции през
wallet unit. Пинованият ARF/TS10 mapping определя точните полета по тип:

- общо: дата/час, transaction type, completion result и причина при
  незавършване;
- presentation: RP identity/Member State, intermediary когато има,
  attestation types и identifiers на заявените/представените attributes,
  registrar/erasure/DPA contacts, intended use и privacy-policy reference;
- wallet-to-wallet: локалната роля (`Holder`/`Verifier`), attestation types и
  identifiers на заявените/представените attributes; не се записват attribute
  values и не се записва WIA/KA на другия wallet;
- issuance/reissuance, pseudonym, signing/sealing, credential deletion,
  erasure-request и DPA-report entries използват отделните им пиновани полета;
- local evidence reference е project extension и не дублира credential или
  document payload, освен ако приложимият пинован profile изисква конкретна
  transaction value.

Dashboard-ът:

- позволява export/download на историята и я прави достъпна независимо от това дали външният доставчик е online;
- позволява на user да изтрие всеки transaction, включително преди minimum
  retention period, след предупреждение за потенциалните последици за data
  protection rights;
- не позволява на друг actor да изтрива history; при автоматично/size-driven
  изтриване по изрично допустимото изключение предупреждава предварително и
  дава export instructions;
- генерира erasure/access/complaint request към публикувания RP contact;
- поддържа report към компетентния орган за защита на данните и логва дата/час, destination, report type, result и local evidence reference;
- пази локално response/proof, ако RP или органът го предостави;
- ясно различава **„заявката е изпратена“** от **„получателят потвърди изпълнение“**.

### 8.5 Transparency цели — разделени гаранции

✅ Transparency слоят има три отделни цели:

| Цел | Какво доказва | Какво не доказва |
|---|---|---|
| T-A Binary transparency | кой source/build/measurement е одобрен и публикуван | че самият одобрен код няма vulnerability или че artefact-ът е разпространен през release channel |
| T-B Request-correlated issuance/signing | че очаквана issuance/signing операция има immutable commitment | всички паралелни издавания за същото физическо лице или операции извън наблюдавания flow |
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
artifact_hash              # credential/signature/evidence или release-manifest hash; не identity hash
provenance_reference       # immutable URI/digest; required for release, optional otherwise
policy_version
created_at
previous/checkpoint reference
optional qualified timestamp reference
```

`opaque_correlation_handle` е задължителен за wallet/request-scoped event и се
създава от този контекст, без да е derive-нат от идентичността. За `release`
той се пропуска: `artifact_hash` е hash на exact release manifest, а
`provenance_reference` сочи immutable provenance artefact. Това доказва
publication/approval в transparency log-а, не реално разпространение през app
store или друг release channel. Request handle-ът позволява на потребителя да
потвърди очаквано събитие, но не решава откриването на parallel identity
issuance.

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
- SVC-RPREG registry/policy-record signer; access-certificate и optional
  registration-certificate signing keys са извън него и се достигат само през
  ADP-RP-ACCESS-CA/ADP-RP-REGCERT-CA contracts;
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

Security incidents се класифицират SEV-1 до SEV-4. Операторът и кодът ТРЯБВА да дават на
компетентната държава членка и Wallet Provider данните и техническите механизми за
следните атомарни `EU` изисквания от 2025/847; институционалният decision owner е Q-01/Q-16:

| ID | Source class | Изискване |
|---|---|---|
| INC-001 | `EU` | При възможен breach/compromise се записва оценката по критериите от Приложение I на 2025/847 и дали надеждността на wallet solution, validation mechanism или eID scheme е засегната. |
| INC-002 | `EU` | При формално Wallet Solution suspension provision и новата activation на solution-а се спират по приложимия incident profile. Issuing Member State взема и записва отделно решение дали associated Wallet Units да бъдат revoked; unit revocation не се извежда автоматично от solution suspension. Решението и мерките се прилагат без неоснователно забавяне и в приложимия 24-часов срок, като сигурната data portability остава налична. |
| INC-003 | `EU` | За suspension се изпраща ясна информация без неоснователно забавяне и до 24 часа до националните SPOC, Commission, засегнатите users и регистрираните RPs. Payload-ът съдържа поне provider; solution ID/version; detection/effective/suspension times; contacts; breach и compromised-data description; approximate affected users; impacts/user mitigations; remedy, deadline и applicable transition plan. |
| INC-004 | `EU` | При re-establishment всички получатели на suspension notice се уведомяват без неоснователно забавяне за remedy/re-establishment times, мерки и residual impacts. |
| INC-005 | `EU + EUDI-TS` | Ако breach/compromise не е отстранен до 3 месеца от suspension, засегнатата Wallet Solution се оттегля и валидността ѝ се отнема без неоснователно забавяне и до 72 часа след изтичането. Associated Wallet Units се revoke-ват terminal: всички WIA entries се revoke-ват; KA entries — само по приложимото TS3 compromised-storage/per-KA правило; PID revocation chaining е задължително, а другите attestation issuers следват своята публикувана policy. Не се издават нови WIA/KA или units и сигурната portability се запазва. Краткоживеещ WUA token не се представя като самостоятелен normative lifecycle object. |
| INC-006 | `EU` | За withdrawal се уведомяват SPOC, Commission, affected users и registered RPs без неоснователно забавяне и до 24 часа с полетата по 2025/847, чл. 9. |
| INC-007 | `EU` | Информацията до Commission/SPOC се изпраща чрез CIRAS или договорен еквивалент; този път е активен от 07.05.2026 г. |

Вътрешният минимален процес, който осигурява данните и действията за INC-001–007, е:

1. detect и preserve evidence;
2. freeze affected release/key/profile;
3. suspend affected Wallet Solution provision/services, приложи `PROJECT_LOCAL_HOLD` само като reversible project gate и terminally revoke засегнатите Wallet Units/credentials, когато приложимият actor decision и issuer policy го изискват;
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

`EU`: Production EUDI Wallet за физически лица ТРЯБВА да предоставя възможност за QES по подразбиране и
безплатно. Държавата членка може да определи пропорционално ограничение за безплатната
употреба до непрофесионални цели. Q-11/Q-13 определят funding, entitlement и евентуалната граница;
те не могат да отменят самото production задължение. Само sandbox/pre-production QES е достатъчен за техническия
пилот, но не е evidence за изпълнено production entitlement.

✅ QES enrollment:

- е отделен от wallet activation;
- започва само след изрично действие на потребителя;
- показва QTSP, условия, certificate lifecycle и приложимия free-QES entitlement; платен вариант не заменя задължителната безплатна production възможност;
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
- се проверява от wallet-side authorization adapter преди request-а за signing;
- за production се проверява и от SAM/authorization component преди HSM
  signing по одобрен contract и pinned profile;
- се hash-bind-ва към signature transaction evidence;
- не съдържа document content или излишни personal attributes;
- не може да бъде заменено от bearer access token.

### 10.4 Влагане на authorization evidence

✅ Поддържат се два interop режима:

1. **Standard-profile embedding** — AER или негов hash/reference се включва в стандартизирано/договорено signed attribute само ако профилът е пинован, валидаторите го разбират и не нарушава baseline format.
2. **Detached evidence package** — AER, QTSP receipt, timestamp и signature hash се пакетират като подписан evidence object, който SVC-VAL може да верифицира независимо.

🔶 Точният правно и технически интероперабилен embedding profile е Q-20.
Detached evidence е задължителен за всеки project flow, а embedding остава
disabled. Detached AER сам по себе си не доказва, че QTSP/SAM го е enforced;
production изисква contractually testable AER-to-SAM/authorization mapping по
Q-18 и ACC-009/010.

### 10.5 Формати и validation longevity

🔶 Няма одобрен production signing profile. Candidate matrix:

| Вход | Резултат при подписване | Long-term upgrade |
|---|---|---|
| PDF | candidate PAdES Baseline-B-T | mandatory format family; exact profile/test approval pending; SVC-VAL/preservation service може да надгради до B-LT/B-LTA |
| XML | `DISABLED`; XAdES candidate | enable само след одобрен use case, exact profile и conformance tests |
| произволни бинарни данни | `DISABLED`; CAdES/ASiC candidate | enable само след одобрен use case, exact profile и conformance tests |

Не се обещава автоматично LTA за всяко подписване. LT/LTA изисква validation
material, timestamps и preservation policy; това е отделна услуга/операция.
Нито един candidate формат не се активира от implementation agent, преди
[`conformance-profile.md`](../../baseline/conformance-profile.md) да бъде
одобрен.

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

### 11.1 Wallet Solution, Wallet Unit и project gate са отделни модели

**Wallet Solution lifecycle (ARF):**

```text
CANDIDATE -> VALID -> SUSPENDED -> VALID
                     -> WITHDRAWN       # terminal
VALID ----------------> WITHDRAWN       # terminal
```

Suspension/withdrawal е решение за Wallet Solution. При suspension issuing
Member State отделно решава дали associated Wallet Units да бъдат revoked. Ако
не бъдат revoked, observed ARF казва, че units продължават да функционират;
implementation agent не може да превърне solution suspension автоматично в
unit revocation. При withdrawal всички associated units се revoke-ват.

**Wallet Unit lifecycle (ARF):**

```text
INSTALLED -> OPERATIONAL -> VALID
     |            |          |
     +------------+----------+--> REVOKED   # terminal
                  ^          |
                  +----------+              # последният PID вече не е valid
```

- `INSTALLED` позволява Wallet Unit activation;
- `OPERATIONAL` означава activated unit без valid PID;
- `VALID` означава поне един valid PID;
- `VALID -> OPERATIONAL` става, когато последният PID expire/revoke/delete;
- `REVOKED` е необратим и блокира ново PID/attestation issuance;
- replacement не е пети нормативен state: старият unit се revoke-ва, а новият
  получава opaque successor relationship;
- всеки unit има отделни keys, WIA/KA associations, audit trail и credentials.

**Project operational gate:**

```text
NORMAL <-> PROJECT_LOCAL_HOLD
```

`PROJECT_LOCAL_HOLD` е reversible fail-closed control за loss/risk review. Той
не променя ARF state, не се публикува като issuer revocation и не се нарича
Wallet Unit suspension. След review hold-ът се маха или Wallet Provider
извършва terminal revocation. Revoked unit не може да бъде освободен от hold.

### 11.2 PID и WUA използват отделни измерения

**Issuer lifecycle за PID/attestation (ARF):**

```text
ISSUED -> VALID -> EXPIRED   # terminal
             \--> REVOKED   # terminal
```

Ако validity start е достигнат при issuance, credential може да влезе директно
в `VALID`. Общ reversible `SUSPENDED` credential state не е част от observed
ARF model; profile-specific extension изисква отделен pin и source mapping.

**Local PID activation gate (project representation):**

```text
ACTIVATION_PENDING -> ACTIVATED
                  \-> ACTIVATION_FAILED
```

Този gate не е issuer wire status и не причинява Wallet Unit state transition.
PID е използваем само когато issuer state е `VALID`, local gate е `ACTIVATED` и
текущите trust/status/freshness проверки минават. При обичайно issuance на или
след `validFrom` issuer PID и Wallet Unit следват ARF transition-ите при
issuance, независимо че local gate може още да блокира употребата. Exact
pre-provisioned `ISSUED` edge и LoA High activation mechanism се пиноват, без да
се сливат с local gate; non-PID attestations не го наследяват автоматично.
Local deletion не променя issuer state.

**WIA/KA dimensions (TS3):** WUA е umbrella за WIA и KA, използвани само при
PID/attestation issuance. За всеки artefact се следят отделно:

```text
token time:          NOT_YET_VALID -> TEMPORALLY_VALID -> TOKEN_EXPIRED
WIA status target:   WALLET_INSTANCE_NOT_REVOKED -> WALLET_INSTANCE_REVOKED
KA status target:    KEY_STORAGE_NOT_REVOKED     -> KEY_STORAGE_REVOKED
maintenance horizon: STATUS_MAINTAINED_UNTIL <timestamp>
```

WIA status reference описва Wallet Instance; KA status reference описва
WSCD/keystore type или instance според пинованата index option. Token expiry,
underlying-object revocation и края на status-maintenance периода не се сливат
в един state. Преди issuance PID Provider гарантира, че technical validity end
на PID е строго преди и `client_status.exp`, и `key_storage_status.exp`; equality
или по-късен край блокира issuance. След това проверява двата underlying status
references при issuance и поне веднъж на всеки 24 часа през PID validity. Ако
PID validity е под 24 часа, issuance check е достатъчен, освен ако пинованият
profile не е по-строг. Revoked WIA или KA задължително revoke-ва PID; optional
issuer policy се отнася само за други attestation types и не отслабва TS3 PID
chaining.

### 11.3 RP state machine

```text
DRAFT -> REVIEW -> REGISTERED -> SUSPENDED -> REGISTERED
                    |              |
                    +--------------+-> CANCELLED
```

`DRAFT`/`REVIEW` са project workflow states. External registry artefacts и API
използват пинованото ARF `REGISTERED`; не въвеждат отделен `ACTIVE` normative
state. Cancellation е допустима директно от `REGISTERED` или `SUSPENDED`.

Всяка промяна на intended use или attribute set създава нов policy version и, когато се издава,
нов/updated registration certificate. Промяна на legal identity, authentication key, endpoint binding или
профила на доставчика може да изисква нов access certificate. Двата certificate types не се сливат.

### 11.4 Активация

1. Инсталиране от проверен release channel и проверка на app integrity/provenance според платформата.
2. Unit се записва като `INSTALLED`; Wallet Instance автентикира Wallet Provider,
   а Wallet Provider автентикира genuine Wallet Instance по approved mechanism.
3. Wallet Provider получава с user consent минималните device/key-storage
   characteristics, необходими за WSCA/WSCD/keystore policy; това не е
   civil-identity proofing.
4. User настройва пинованите local methods и поне един future backend
   user-authentication method, независим от Wallet Unit и user device; Wallet
   Provider създава pseudonymous account association, освен ако отделна
   approved PID-activation policy изисква real-world attributes.
5. Provider валидира поне един WSCA/WSCD като сертифициран за приложимите LoA
   High изисквания, присвоява пинован security level на всеки допълнителен
   keystore и проверява key generation/protection и user control. При липсващо
   или невалидно evidence unit остава `INSTALLED` и activation fail-ва closed.
6. Log commitment и издаване на поне една WIA, поне една KA за WSCA/WSCD и поне
   една KA за всеки допълнителен keystore по пинования TS3 WUA profile.
7. Wallet валидира WIA/KA, key binding, token time и status references; unit
   преминава в `OPERATIONAL`.
8. PID issuance и QES enrollment могат да бъдат предложени, но не стартират
   автоматично и имат отделни identity/consent gates.

### 11.5 PID issuance

1. Wallet валидира issuer metadata и trust.
2. Създава issuance request, proof, WIA/KA presentation към issuer и idempotency key.
3. SVC-PID валидира Wallet Unit state, temporal validity и underlying status на
   WIA/KA, request proof и remaining status-maintenance periods; избраният PID
   technical validity end трябва да е строго преди и двата maintenance horizons.
4. PID subject минава approved identification/delivery route, който заедно с
   activation assurance достига LoA High; това е отделно от Wallet Unit activation.
5. ADP-REG извлича authoritative record/provenance, а policy engine валидира
   completeness и match.
6. Изграждат се ISO/IEC 18013-5 mdoc и SD-JWT VC по отделно пинованите ARF и
   PID Rulebook sources от един canonical record/version; conformance evidence
   мапва втория профил към W3C VCDM 1.1 референцията на 2024/2977.
7. Създава се log commitment.
8. Credentials се подписват и връщат.
9. Wallet валидира съдържание, signatures, status references и cross-format
   consistency, и иска user approval за съхранение.
10. До завършване на approved LoA High PID activation mapping wallet държи
    local `ACTIVATION_PENDING` gate независимо от issuer wire state.
11. User и PID/Wallet Provider изпълняват пинования activation mechanism; само
    при issuer `VALID` + local `ACTIVATED` PID става използваем. Activation не
    променя сама Wallet Unit state: при обичайния direct-valid issuance unit вече
    е преминал в `VALID` по ARF issuance transition, а pre-provisioned edge-ът
    следва отделно пинования lifecycle mapping.
12. Finalized commitment се проверява асинхронно.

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
2. Unit се поставя под reversible `PROJECT_LOCAL_HOLD` незабавно; това е
   project control, не нормативен Wallet Unit state.
3. При потвърдена загуба Wallet Provider изпълнява terminal `REVOKED` transition.
4. Издадените credentials се revoke/reissue-ват според issuer policy.
5. QES credential lifecycle се управлява отделно при QTSP; wallet revocation не се представя автоматично като certificate revocation, освен ако договорът го изисква.
6. Новото устройство минава нова Wallet Unit activation и получава нови
   keys/WIA/KA; PID identification/activation се изпълнява отделно.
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
- distributed traces само с opaque request/transaction IDs, третирани като D3
  до DPIA/empirical unlinkability review;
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
| RP registration, certificate issuance и последващи промени | 10 години по 2025/848, чл. 10; не се заменя от общите pilot defaults |
| transient issuance cache | максимум 15 минути или до transaction completion |
| validation report | не се съхранява, освен ако caller изрично избере policy и legal basis |
| binary transparency | безсрочно, защото съдържа само public build data |
| issuance/QES commitments | retention не се фиксира преди DPIA; pilot environment може да се reset-ва с архивиран test evidence |

Освен изричния десетгодишен срок за RP registrar records, останалите стойности са `OPEN` pilot defaults,
не са правно заключение и не се пренасят автоматично в production.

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
10. SVC-VAL validation reports;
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
- issuer-valid/expired/revoked и unknown-status cases, плюс отделни Wallet
  Solution suspension, Wallet Unit revocation и project-hold cases;
- registered, suspended, cancelled и overasking RP;
- CSC/QES happy path, user cancel, replay, expired AER, wrong DTBS/R и provider outage;
- old/new compatible client-server version pair;
- Bulgarian/English rendering и accessibility path.

### 14.3 P0 acceptance сценарии

| ID | Сценарий | Очакване |
|---|---|---|
| ACC-001 | fresh install → Wallet Unit activation → WIA+KA issuance | happy path transitions `INSTALLED → OPERATIONAL` only after provider/instance mutual authentication, an account recovery method independent of the unit/device, a verified LoA-High-certified WSCA/WSCD, at least one KA for it and one KA for every additional keystore, verified private-key protection/user control and a valid WIA; negative fixtures for each missing/invalid prerequisite remain `INSTALLED` and fail closed; no civil-identity/LoA subject claim is inferred |
| ACC-002 | PID issuance in two formats | authorised authentic-source lookup and its policy/provenance decision validate; attributes match the canonical record; both credential formats validate |
| ACC-003 | legitimate RP requests age-over-18 | only derived claim disclosed |
| ACC-004 | RP requests full DOB outside registration | wallet blocks before disclosure |
| ACC-005 | RP access certificate revoked or RP registration suspended/cancelled | wallet blocks even if endpoint is reachable |
| ACC-006 | offline presentation with fresh cache | verifier accepts under declared risk policy |
| ACC-007 | offline presentation with stale cache | verifier warns/rejects according to policy; no false online claim |
| ACC-008 | lost device | immediate project hold is distinguishable from ARF state; unauthenticated revocation request is rejected; after registered-user authentication/confirmation the old unit is terminally revoked; successor gets new keys/WIA/KA; credentials are reissued only when required or permitted by issuer policy |
| ACC-009 | QES mandatory-profile happy path | configured default qualified signing service is available; remote QSCD is verified as part of a qualified QTSP service; mandatory PAdES output, pinned-SCAL SAD verification, detached project AER and its contract/simulator AER-to-SAM authorization mapping, result confirmation and final validation all succeed; simulator evidence is not labelled production enforcement |
| ACC-010 | invalid AER authorization matrix | wallet adapter and contract/simulator SAM reject expired, replayed, altered, wrong-audience and wrong-DTBS/R AER before signing; no signature or false sole-control claim |
| ACC-011 | log commit fails during issuance or signing | neither issuance nor signing returns a successful final response before `LOG_COMMITMENT_ACCEPTED`; both transaction classes recover without duplicate or unlogged success |
| ACC-012 | incompatible log checkpoints | witness/gossip alert with verifiable evidence |
| ACC-013 | operational log inspection | no token, PID attribute, EGN, document or disclosure payload |
| ACC-014 | dependency/release verification | SBOM/provenance/hash match approved baseline; exact release manifest hash/provenance commitment has a verified SVC-TLOG inclusion proof, signed checkpoint and witness evidence before release |
| ACC-015 | restore exercise | registry/status state restored within RTO/RPO without key/audit inconsistency |
| ACC-016 | PID issuance without completed activation | local `ACTIVATION_PENDING` gate blocks presentation/use without inventing an issuer status or changing Wallet Unit state; for direct-valid issuance issuer PID and unit perform their ARF issuance transitions while the gate still blocks use, and approved activation only lifts that gate; a pre-provisioned `ISSUED` fixture follows the separately pinned lifecycle mapping |
| ACC-017 | wallet-to-wallet verifier authentication matrix | pre-Q-26 gate proves the capability is disabled; M5 pass requires the approved immutable profile and full pinned STS9 suite, genuine non-revoked verifier wallets accepted, revoked/unknown/untrusted wallets rejected, WIA/KA never disclosed and every attempt logged locally; unless DEC-026 explicitly replaces them, candidate fixtures enforce proximity-only mdoc, QR engagement, BLE device retrieval and sliding limits 5/hour, 20/day, 50/week |
| ACC-018 | successful and failed presentation/signing/wallet-to-wallet/report flows | local history contains every mandatory §8.4 field, distinct requested/presented data and failure reason; export preserves integrity |
| ACC-019 | time-compressed 2025/847 suspension/withdrawal drill | solution-level provision/activation controls, explicit Member-State unit-revocation decision, 24-hour/72-hour/three-month rules, recipients, payload fields, CIRAS package and portability controls validate |
| ACC-020 | RP access vs registration certificate lifecycle | authentication and intended-use artefacts are not conflated; suspension/cancellation revokes applicable certificates; registrar change records retain 10 years |
| ACC-021 | Trust Mark interface in pilot and certified fixtures | pilot never displays official mark; certified fixture shows mark, certification information and live status links per pinned TS1 |
| ACC-022 | TS10 export/import to new wallet fixture | before `DEC-027`, the migration capability is disabled and no proprietary representation is emitted; final pass requires an approved immutable profile that reconciles ARF Mig_03a with the exact TS10 schema, uses `PBES2-HS256+A128KW` + `A128GCM`, includes transaction log and device-bound reissuance metadata without attribute identifiers/values, represents each non-device-bound attestation by reissuance metadata or—after user selection—its transferable credential, excludes configuration/private keys, rejects tamper/wrong-password imports and reissues metadata-only artefacts |
| ACC-023 | support/vulnerability/suspicious-request report | correct owner/contact/status is shown; DPA report is logged; no credential payload is transmitted by default |
| ACC-024 | both mandatory embedded disclosure policies | authorised-RP and specific-root policies are retrieved, stored and evaluated; user sees outcome and can deny/allow |
| ACC-025 | pilot RP user declines wallet | documented accessible alternative path remains available without disadvantage |
| ACC-026 | open-source and certification-boundary evidence | applicable source has explicit license; SBOM exceptions are justified; evidence pack identifies full proposed TOE without claiming certification |
| ACC-027 | pseudonym fixture with two values at one RP and a second RP | the selected pseudonym remains stable for its RP; multiple values can be selected at that RP; a different RP receives no shared stable value or correlating protocol metadata |
| ACC-028 | local history protection and user controls | history confidentiality/integrity, no-default-sync and export validate; the user can delete any entry before the minimum period after a consequence warning; non-user deletion is blocked except the pinned capacity case with advance notice and export guidance |
| ACC-029 | Bulgarian/English critical-flow accessibility suite | activation, presentation, signing, support and recovery complete in both languages with the pinned accessibility profile |
| ACC-030 | stale or unknown status/freshness decision | operation is blocked or risk-gated and the user receives an accurate explanation without a false online/current claim |
| ACC-031 | optional second-channel signing notification | when the feature is enabled by an approved decision, notification uses a separately consented channel and contains no document, credential or disclosure payload; disabled remains an acceptable P0 result until that decision |
| ACC-032 | trust, status and validation-service contract suite | signed/versioned trust history validates; status queries do not expose a stable subject or enumeration oracle; validator returns a machine-readable report |
| ACC-033 | API compatibility and privileged-operation controls | supported old/new clients pass contract tests; retries are idempotent; sensitive administrative actions require four-eyes approval and a security audit record |
| ACC-034 | production-QES entitlement policy fixture | a natural person is not charged for the default qualified-signature function; any professional-use limitation is explicitly configured from an approved Member-State policy; pilot/sandbox behavior is labelled |
| ACC-035 | threat-model and security-exit assessment | every component covers its applicable abuse cases; negative/security tests and independent review are linked; no unresolved Critical/High or enumerated exit-gate bypass remains |
| ACC-036 | remote/proximity protocol matrix | OpenID4VP with the pinned ISO 18013-7 remote profile and ISO 18013-5 proximity flows pass independently; transport/profile confusion and downgrade are rejected |
| ACC-037 | WYSIWYS and blind-signing matrix | document/transaction type, canonical human-readable summary, hash/identifier, QTSP, certificate, format, legal effect and expiry are shown; non-renderable payload is refused unless an explicitly approved classified flow applies |
| ACC-038 | key-boundary and export-negative suite | each guarantee maps to an approved WSCA/WSCD/keystore/HSM/KMS/TEE profile; private-key plaintext/export attempts fail; backup, rotation and revocation preserve the boundary |
| ACC-039 | TS3 privacy, horizon and PID revocation matrix | WIA TTL is below 24 hours and issuer/issuance reuse policy prevents linkability; KA/attested-key reuse fails; WIA/KA status horizons are at least 31 days; PID validity ending strictly before both horizons is accepted, while equality or a later end against either horizon is rejected; PID Provider checks both at issuance and within every subsequent 24-hour window while PID remains valid, with issuance-only sufficient for PID validity below 24 hours unless the pinned profile is stricter; either revocation terminally revokes PID; public PID status remains privacy-preserving |
| ACC-040 | institutional/service role-separation matrix | incompatible roles, keys, deployment identities, approval groups and audit scopes remain distinct; privileged cross-role actions fail without the named four-eyes decision |
| ACC-041 | component-manifest completeness | every component manifest contains all GOV-003 ownership, interface, data, key, trust, dependency, verification, threat-model, deployment and deviation fields and all referenced artefacts exist |
| ACC-042 | synthetic-to-real-data gate | production-like personal fixtures and real source connectors remain blocked until approved inventory, lawful basis, controller/processor map, retention, DPIA and explicit authority are linked; logs contain no prohibited payload/identity hash |
| ACC-043 | operational resilience suite | backup/restore, key rotation/revocation, rollback, audit continuity and incident/support runbooks meet reviewed RTO/RPO without central wallet-key backup or state/evidence inconsistency |
| ACC-044 | Wallet Unit revocation notice matrix | after unit revocation the affected user is informed without delay and within 24 hours, in concise accessible plain language, of the reason, consequences, remaining/unavailable functions and recovery/migration measures; the mandatory channel is independent of the revoked Wallet Unit, wallet delivery is supplementary only, and published unit status is privacy-preserving |

### 14.4 Traceability matrix

`docs/evidence/traceability.csv` съдържа:

```text
requirement_id,norm_class,source_reference,source_clause,applicability,interpretation,component_id,control_id,implementation_uri,test_id,test_result_uri,manual_evidence_uri,owner,reviewer,reviewed_at,status,deviation_id,notes
```

`IMPLEMENTED`, `VERIFIED` и `COMPLIANT` изискват immutable
`implementation_uri`; няма ред `COMPLIANT` без непразни `norm_class`,
`source_reference`, `source_clause`, `applicability`, test/evidence URI,
`reviewer` и `reviewed_at`. `OPEN` допускане не може да има status `COMPLIANT`.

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
- production QES signing without valid SAD under the pinned SCAL profile or
  without an approved, contractually testable AER-to-SAM/authorization mapping;
- pilot/simulator QES flow without detached AER or with a false production
  sole-control claim;
- missing rollback/recovery test;
- unreviewed legal/profile deviation.

---

## 15. Пътна карта до технически pilot handoff

> Датите са engineering milestones, не обещание за институционална сертификация.

| Milestone | Краен срок | Резултат |
|---|---:|---|
| M0 — Baseline freeze | 31.07.2026 | Q-01/Q-02 working assumptions; pinned source commits; contracts; repo manifests; synthetic test data |
| M1 — Vertical slice | 31.08.2026 | Android+iOS build; synthetic onboarding; PID issuance; online presentation; verifier; CI |
| M2 — Trust and lifecycle | 30.09.2026 | SVC-WP, WIA+KA по TS3 WUA профила, RP registry/certificates, status/revocation, lost-device flow, offline presentation |
| M3 — QES and evidence | 31.10.2026 | QTSP simulator + first real integration; AER; SVC-VAL reports; transparency commitments; protocol freeze |
| M4 — Hardening | 30.11.2026 | mobile/backend hardening, TEE/HSM profile where available, negative interop, resilience, DPIA inputs, runbooks |
| M5 — Pilot release candidate | 18.12.2026 | all P0 scenarios, independent review closure, evidence pack, clean staging deployment, handoff |
| Institutional deadline | 24.12.2026 | извън инженерния контрол: certification/notification/official provision |

### 15.1 Scope guardrails

До M5 не се допуска добавяне на:

- QEAA домейн преди решение по Q-22;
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
- wallet-to-wallet presentation по approved immutable TS9 profile; Q-26 блокира M5, а capability остава disabled преди решението;
- TS10 migration/export capability, disabled до Q-27/DEC-027; финалният
  ACC-022 pass изисква approved immutable profile, който reconcile-ва ARF
  Mig_03a с exact TS10 schema;
- един RP registry и минимум две RP use cases;
- Wallet Solution suspension/withdrawal, Wallet Unit terminal revocation,
  `PROJECT_LOCAL_HOLD` и replacement relation;
- един real/pre-production QTSP path;
- one SVC-VAL validation API;
- binary transparency + request-correlated issuance/signing commitments;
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
| R-07 | Production free-QES няма финансиране/entitlement policy | задължението не може да се изпълни в production | Q-11/Q-13; funded entitlement; proportional non-professional limit only if formally adopted; pilot makes no production claim |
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
- разделянето на Wallet Solution, Wallet Unit, issuer credential и project-gate
  state dimensions; exact profile mappings остават governed decisions;
- отделен QES enrollment lifecycle;
- local-only transaction history по тип;
- точната ограничена гаранция на log-gating;
- разделянето на binary, transaction-correlated и identity-wide transparency;
- TEE като ограничен high-assurance profile, не задължително за всяка услуга;
- attestation per session/privileged TTL вместо per HTTP request;
- detached AER evidence като задължителен project artefact и отделен
  contract-gated AER-to-SAM production enforcement;
- pilot SLO/capacity, verification interface, Definition of Done;
- MVP и engineering roadmap до 18.12.2026 г.

### 17.2 Приоритизиран списък

| ID | Приоритет | Въпрос | Default до решение | Blocker за |
|---|---|---|---|---|
| Q-01 | P0 | Кои институции изпълняват Wallet Provider, PID Provider, RP Registrar, Trust operator, supervisor и operator? | МЕУ е sponsor/candidate provider; ролите са логически разделени. | legal authority, production |
| Q-02 | P0 | Потвърждаваме ли candidate ARF 2.9.0 и RI `2026.06.38-Demo` като kickoff baseline? | Не е одобрено; candidate objects липсват в shallow local clones, observed gitlinks са отделни и exact fetch/verification/locks са M0 gate. | всички компоненти |
| Q-03 | P0 | Какъв е официалният pilot cohort и кои две RP use cases са задължителни? | затворен cohort; e-government login + one administrative transaction | acceptance/privacy |
| Q-04 | P0 | Кои OS/device/WSCA/WSCD/keystore комбинации се поддържат и каква attestation policy приемаме? | hardware-backed/StrongBox/Secure Enclave са pilot capabilities, не сами по себе си certified WSCA/WSCD; CAB mapping отворен | certification/mobile scope |
| Q-05 | P0 | Кои са authoritative sources и canonical PID attribute mapping? | adapter contract + synthetic source до официален достъп | real PID issuance |
| Q-06 | P0 | Кой LoA High PID identification/delivery/activation flow се използва и каква роля има еАвтентикация? | отделен High-eID route; само за Substantial eID се прилага 2026/798 + additional remote procedures; не се слива с Wallet Unit activation | PID issuance/activation |
| Q-07 | P0 | Кои TS3 WIA/KA профили и privacy/status options са пиновани за WUA в ARF 2.9? | WUA е umbrella за WIA+KA; точна TS3 version и options се пиноват в M0 | attestation profile |
| Q-08 | P0 | Нужна ли е identity-wide detection на parallel issuance и как се прави без linkable identifier? | не се твърди решена; request-correlated commitments only | transparency claim/DPIA |
| Q-09 | P0 | Има ли одобрена TEE/attestation инфраструктура в държавен/суверенен cloud? | HSM/hardened fallback с deviation | high-assurance backend |
| Q-10 | P0 | Кой оперира SVC-RPREG и отделните providers на access/optional registration certificates; как се одобряват intended-use/attribute sets? | role-separated SVC-RPREG + four-eyes + 10-year records | RP onboarding |
| Q-11 | P0 | Кои QTSP участват, как се финансира безплатният QES и какъв CSC/SCAL profile приемат? | one provider integration; no automatic enrollment | real QES |
| Q-12 | P0 | Какъв е статусът на националната certification scheme и какво evidence очаква CAB? | generic 2024/2981 evidence pack + early gap assessment | certification readiness |
| Q-13 | P1 | Колко wallet units може да има човек и как се брои free-QES entitlement? | multiple units; one independent QES entitlement/account policy | cost/fraud/recovery |
| Q-14 | P1 | Какви lawful bases и retention срокове одобрява DPIA за audit, commitments и notifications? | pilot defaults от §12.4; no identity log | privacy/operations |
| Q-15 | P1 | Каква offline freshness/risk policy се приема по use case? | 24h low-risk / 4h high-risk pilot | offline acceptance |
| Q-16 | P1 | Кой оперира след пускане, с какви SLO, budget, on-call и incident authority? | pilot SLO; production unset | handoff/production |
| Q-17 | P1 | Кои са witnesses и measurement approvers; какъв N-of-M quorum? | 2-of-3 pilot, различни operator domains | transparency/release governance |
| Q-18 | P1 | Какви договорни клаузи към QTSP са задължителни? | production изисква testable AER-to-SAM/SAD mapping, audit, incident, evidence export и event commitments; pilot detached AER не доказва QTSP enforcement | provider contract |
| Q-19 | P2 | Българската лична карта има ли използваем QSCD signing profile и QTSP enrollment support? | NFC signing disabled | optional local QES |
| Q-20 | P1 | Какъв стандартизиран/договорен профил се използва за AER embedding? | detached evidence mandatory; embedding off; production enforcement остава Q-18 contract gate | public-verifiable authorization |
| Q-21 | P1 | Какъв е SVC-VAL scope и интеграцията с ЦАИС ЕОП? | generic validation API + one sandbox RP adapter | pilot use case |
| Q-22 | P2 | Кой QEAA домейн се пилотира? | none in MVP | optional level C |
| Q-23 | P1 | Какви iOS compensating controls и evidence са достатъчни? | source/dependency/provenance + binary transparency | assurance/evidence |
| Q-24 | P1 | Как се обработват смърт, настойничество, identity correction и legal incapacity? | manual institutional workflow; no automated assumption | revocation/legal lifecycle |
| Q-25 | P1 | Къде се хоства production, какви sovereignty/DR constraints важат? | portable Kubernetes-compatible design; deployment unset | operations/TEE/DR |
| Q-26 | P0 | Как Holder Wallet Unit автентикира genuine, non-revoked Verifier Wallet Unit по TS9? | W2W disabled; WIA/KA са issuance-only; mechanism се избира само чрез approved immutable TS9 profile | wallet-to-wallet |
| Q-27 | P1 | Как ARF Mig_03a metadata-only fallback за non-device-bound attestation се представя в exact TS10 schema? | migration disabled; не се добавя proprietary field преди approved immutable profile | migration/export |

Подробният decision brief за всеки въпрос е в
[регистъра на отворените решения](open-questions-v0.2.md).

---

## 18. Дефиниции и референции

### 18.1 Дефиниции

- **AER — Authorization Evidence Record:** device-signed, transaction-bound evidence за user authorization; проектен термин в тази спецификация, който трябва да бъде мапнат към пинования SCAL/SAD профил.
- **WUA / WIA / KA:** по ARF 2.9/TS3 Wallet Unit Attestation (`WUA`) е umbrella понятието за Wallet Instance Attestation (`WIA`), която атестира Wallet Instance, и Key Attestation (`KA`), която атестира WSCA/WSCD или keystore и ключовете.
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
5. candidate EUDI Wallet Architecture and Reference Framework 2.9.0 и отделно
   observed local ARF gitlink;
6. EUDI Wallet Reference Implementation repositories, observed gitlinks и
   одобрените след local verification release/commit IDs;
7. приложимите OpenID4VCI, OpenID4VP, HAIP, ISO 18013-5/7, ETSI 119 4xx/5xx/6xx и CSC профили;
8. официалния български закон/национална схема, когато бъдат приети;
9. approved organizational policies, DPIA, CP/CPS и QTSP договори.

### 18.3 Правило за актуалност

`baseline/legal-sources.md` се проверява седмично до M5 и преди всеки release candidate. Висящите инициативи PLAN/2025/2856, PLAN/2025/2854 и PLAN/2025/2863 остават watch items, докато не бъдат приети и публикувани като приложими актове. Draft текст не се превръща мълчаливо в production requirement.

---

## Приложение A — Минимален requirement-to-component mapping

| Requirement group | Primary components | Verification |
|---|---|---|
| WAL-001–004 | APP-AND, APP-IOS, SVC-WP, SVC-PID | ACC-001/002/006/007/036/038 |
| WAL-005–008 | APP-AND, APP-IOS, SVC-RPREG | ACC-003/004/005/020/027 |
| WAL-009–010 | APP-AND, APP-IOS, SVC-WP | ACC-008/018/028 |
| WAL-011–016 | APP-AND, APP-IOS, ADP-QTSP, ADP-NOTIF | ACC-009/013/029/030/031/037 |
| WAL-017–021 | APP-AND, APP-IOS, SVC-PID, ADP-QTSP | ACC-016/017/018/023/028/034 |
| WAL-022–026 | APP-AND, APP-IOS, SVC-RPREG, ADP-SUPPORT | ACC-021/022/023/024/025 |
| WAL-027 | APP-AND, APP-IOS, ADP-QTSP, SVC-VAL | ACC-009/010 |
| SRV-001–003 | SVC-PID, ADP-REG | ACC-002/011/016/033 |
| SRV-004–006 | SVC-WP, SVC-STATUS, SVC-TRUST | ACC-001/008/019/032 |
| SRV-007–008 | SVC-RPREG, ADP-RP-ACCESS-CA, ADP-RP-REGCERT-CA | ACC-020/040 |
| SRV-009–011 | SVC-TRUST, SVC-STATUS, SVC-VAL | ACC-032 |
| SRV-012–015 | всички services, PKG-CONTRACTS, OPS-PLATFORM | ACC-013/014/033/038 |
| SRV-016 | SVC-PID, SVC-STATUS | ACC-016/039 |
| SRV-017 | SVC-WP, SVC-STATUS, ADP-NOTIF | ACC-044 |
| SRV-018–019 | SVC-TLOG, SVC-WIT, SVC-PID, SVC-WP, ADP-QTSP, CI, RELEASE | ACC-011/012/013/014 |
| SRV-020 | SVC-WP, SVC-PID, SVC-STATUS | ACC-039 |
| Incident INC-001–007 | SVC-WP, SVC-PID, SVC-STATUS, SVC-TRUST, ADP-NOTIF, OPS-PLATFORM | ACC-019 |
| GOV-001–003 | всички repos, governance, CI, OPS-PLATFORM | ACC-014/026/033/040/041 |
| DAT-001 | wallets, services, OPS-PLATFORM | ACC-013/018/028/042 |
| SEC-001 | всички components, verification, security | ACC-035 |
| SUP-001 | всички repos, CI, release engineering, SVC-TLOG, SVC-WIT | ACC-014/026 |
| OPS-001 | OPS-PLATFORM, stateful services, runbooks | ACC-015/019/023/043 |
| Supply chain §9.6 | всички repos, CI, OPS-PLATFORM | ACC-014 |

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
