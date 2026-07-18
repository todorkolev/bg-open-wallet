# Драфт: две имплементации за УЕП и КЕП

> **Статус:** WORKING DRAFT, неканоничен и не е решение за имплементация
>
> **Версия:** 0.2
>
> **Snapshot:** 18.07.2026 г.
>
> **Обхват:** production профил за усъвършенстван електронен подпис (УЕП),
> отделен production профил за квалифициран електронен подпис (КЕП), общи
> компоненти, 2-of-2 threshold/MPC, TEE, собствен QTSP, SAM/HSM remote QSCD,
> сертификация, разходи и roadmap

[← Работни драфтове](README.md)

Този документ събира обсъденото до момента, за да не се изгуби. Той не е
правно становище, Security Target, certification plan, RFP или доказателство,
че проектът предоставя AdES/QES. Точните правни изводи трябва да се потвърдят
от български правен екип, conformity assessment body, QSCD certification body
и КРС. Продуктовите сертификати и evaluated configurations трябва да се
проверят отново непосредствено преди procurement.

## 1. Решение в едно изречение

Изграждаме **две отделни signature-production имплементации върху общ wallet
UX и общ evidence слой**:

1. **Портфейлен УЕП (AdES)** — гражданинът подписва директно със собствен
   non-exportable P-256 ключ в Secure Enclave или attested Android
   `TrustedEnvironment`/StrongBox; подписът самостоятелно трябва да покрива
   четирите условия на eIDAS чл. 26.
2. **Портфейлен КЕП (QES)** — QES signature-creation data/private key е в
   собствено оперирана QTSP инфраструктура върху exact Article 30-certified и
   Article 31-notified remote-QSCD configuration, която може да включва
   evaluated SAM и одобрен HSM в точно посочени версии; wallet-ът дава
   еднократно document-bound криптографско разрешение преди signing.

Това не са „слаб“ и „силен“ вариант на един и същ ключ. Това са две отделни
правни категории, ключови йерархии, certificate profiles, validation policies,
UI действия и evidence results. Общи могат да бъдат document preparation,
WYSIWYS, identity proofing inputs, formats, validation engine, transparency и
operations tooling, но не и signing keys или твърденията за правен статус.

## 2. Двете продуктови цели

| | Цел A — портфейлен УЕП | Цел B — портфейлен КЕП |
|---|---|---|
| Целеви правен статус | AdES по eIDAS чл. 26 | QES по eIDAS чл. 3(12) и чл. 25(2) |
| Подписващ ключ | Един ключ за един wallet device, генериран и използван в mobile secure hardware | QES signature-creation data/private key в exact certified/notified remote-QSCD configuration, управлявана от нашия QTSP |
| Certificate | Отделен non-qualified X.509 signing certificate, надеждно обвързан с идентифицирания гражданин | Qualified certificate for electronic signature, издаден от qualified service |
| User control | Explicit auth-per-sign върху точния локално проверен `ToBeSigned` | Wallet authorization, криптографски обвързано към exact DTBS/R и наложено от SAM/SAD path |
| Server compromise target | Backend не може сам да създаде нов подпис от съществуващия device key без wallet participation | Backend и Authorization Server не могат да активират QES key без регистрирания wallet |
| Формат v1 | PAdES върху P-256 ECDSA; други формати само след отделен profile | Project-selected PAdES v1 profile, conforming to applicable EUDI/ETSI rules; algorithm constrained by exact remote-QSCD configuration |
| Assurance път | Article 26 legal mapping, threat model, independent security audit, format conformance и evidence dossier | QSCD product certification/notification + QTSP/CAB assessment + qualified status/Trusted List + wallet integration assurance |
| Recovery | Revoke стария device key/certificate; ново identification/enrollment и нов ключ | Certified remote-QSCD lifecycle; отделно revoke/reissue/re-bind на wallet activation без server-only authorization |
| Видим label | „Подпиши с УЕП“ | „Подпиши с КЕП“ |

### 2.1 Избран подход за цел A — УЕП

Production baseline е **hardware-backed device signature**, не threshold:

- P-256 signing key се генерира като non-exportable в Apple Secure Enclave или
  Android Keystore с доказано `TrustedEnvironment`/StrongBox security level;
- един device има отделен signing key и certificate; второ устройство получава
  друг ключ и certificate;
- wallet-ът получава целия документ и metadata, показва точния human-readable
  контекст и локално формира или проверява format-specific `ToBeSigned`;
- всяка операция изисква explicit authentication и user presence;
- гражданският подпис трябва самостоятелно да покрие Article 26; operator
  receipt, timestamp и transparency commitment са отделни project
  evidence и не компенсират липсващо условие;
- server-only recovery, key escrow и silent software-key fallback са забранени.

Истинският **2-of-2 ECDSA P-256** остава паралелен R&D/pilot за УЕП. Той се
промотира само ако независимо докаже по-добър общ риск профил и operational
устойчивост. Threshold не е изискване на чл. 26 и не дава автоматично AdES.

### 2.2 Избран подход за цел B — КЕП

Production baseline е **собствен QTSP върху закупена exact Article
30-certified и Article 31-notified COTS remote-QSCD configuration**, която
може да включва evaluated SAM и одобрен HSM в точно посочени версии:

- ние оперираме infrastructure, CA/RA, certificate lifecycle, OCSP/CRL,
  remote-QSCD management, validation, audit, incident response и two-DC DR;
  TSA/QTSA е отделен изрично избран service workstream;
- не пишем собствен HSM firmware, SAM или threshold QSCD за първото излизане;
- wallet използва отделен non-exportable activation key, не УЕП signing key;
- wallet authorization обвързва DTBS/R, QES key/qualified certificate, format,
  transaction, RP/audience, nonce, срок и policy;
- избраната certified configuration трябва да налага това authorization в
  SAM/SAD path; backend-generated bearer token, OTP или AS-only JWT не е
  достатъчен за желаната гаранция;
- QES success се показва само след отделна пълна validation проверка.

Custom threshold QSCD и естонският SplitKey/Smart-ID модел остават отделна
18–36+ месечна R&D и certification програма. Те не блокират QES v1.

### 2.3 Общи задължителни свойства

- гражданите подписват безплатно в одобрения scope;
- инфраструктурата се оперира от нас, без външна per-signature услуга;
- потребителското действие е обвързано с точния документ, RP, purpose и
  transaction;
- identity proofing, certificate issuance, recovery approval и signing
  operations са разделени роли;
- УЕП и КЕП issuer/signing keys са в отделни cryptographic domains и HSM
  partitions; certificate policies/OIDs и status endpoints не позволяват
  chain или validator ambiguity;
- format/profile, policy OID, certificate chain, validation result и UI label
  еднозначно показват дали резултатът е УЕП или КЕП;
- няма автоматично „повишаване“ на УЕП до КЕП и няма fallback от КЕП към УЕП
  без ново изрично действие;
- open source се използва за проверимост и намаляване на lock-in, но никоя
  библиотека сама по себе си не е доказателство за AdES, QSCD или QES;
- тежкият специализиран хардуер се концентрира в малката QES boundary.

Критичната обща security формулировка е:

> Компромис, ограничен до application backend/API/database и техните
> administrator roles, не трябва да позволява създаване на валиден нов подпис
> с вече регистрирания граждански ключ без криптографско участие на wallet-а.

За УЕП това участие е самият device signature. За КЕП то е exact
vendor-evaluated или изрично scoped/assessed wallet-to-SAD/SAM activation path.
Отделно трябва да предотвратим или направим
незабавно откриваемо злонамерено издаване на replacement certificate/key,
защото иначе enrollment/CA може да заобиколи и двете гаранции. App release,
CA/RA/recovery и remote-QSCD/SAM/HSM са отделни adversary domains и не са
включени в тесния „application backend compromise“ claim.

## 3. Термини и разграничения

| Термин | Работно значение в този документ |
|---|---|
| Electronic signature | Най-широката eIDAS категория |
| AdES | Advanced electronic signature, която покрива четирите условия на чл. 26 |
| QES/КЕП | AdES, създаден чрез QSCD и базиран на qualified certificate |
| QSCD | Продуктова/системна конфигурация, покриваща Annex II и сертифицирана по приложимия ред |
| Remote QSCD | QSCD, управлявано дистанционно от QTSP от името на подписващия |
| QTSP | Trust service provider с qualified status за конкретно вписани услуги |
| HSM | Хардуерен модул за генериране, пазене и използване на ключове |
| SAM | Signature Activation Module; policy и authorization boundary пред HSM |
| AER | Проектен Authorization Evidence Record, подписан от wallet/device; не е ETSI SAD |
| SAD | Signature Activation Data, приемано от remote-QSCD/SAM според точния сертифициран protocol |
| SCAL2 | Активационен профил с обвързване към конкретните data to be signed |
| TEE | Изолирана execution среда с измерване и обикновено remote attestation |
| MPC/threshold | Протокол, при който частни shares съвместно създават стандартен подпис без събиране на целия ключ |
| Device signature | Подпис от non-exportable ключ в Secure Enclave или attested Android TrustedEnvironment/StrongBox |
| Operator receipt | Отделен HSM-protected подпис на оператора върху гражданския подпис и transaction evidence; не е подписът на гражданина |

SAM не е непременно отделна физическа кутия. Това е код и конфигурация с
конкретна certification boundary. Може да се достави като appliance или
software component, но за QES има значение точната evaluated конфигурация,
връзката му с позволения HSM, версиите, режимите и operational guidance.
HSM обичайно е специализиран физически хардуер. Timestamp и
preservation/LTV evidence са отделни услуги/свойства: сами не създават УЕП или
КЕП, а timestamp не е част от дефиницията на КЕП.

## 4. Текущо заложеното в repository-то

Текущият target profile в
[QES архитектурата](../architecture/qes.md) е wallet-driven remote QES:

1. Wallet показва WYSIWYS контекст.
2. Потребителят потвърждава.
3. Wallet създава подписан AER с non-exportable activation key.
4. AER съдържа DTBS/R hash, audience, nonce, срок, key/credential references,
   format и policy context.
5. QTSP adapter преобразува или криптографски обвързва AER към
   provider-specific SAD според точния сертифициран protocol.
6. SAM/authorization компонентът трябва да провери wallet-originated
   cryptographic evidence, пренесено чрез SAD, преди HSM signing.
7. Отделен validation boundary валидира подписа, certificate chain,
   qualified status, revocation/time, timestamp и format.

Това е добра целева защита само ако SAM действително проверява
wallet-криптографията или неразривно обвързано с нея SAD. OAuth token, OTP или
assertion, подписано единствено от backend Authorization Server, не дава
същата гаранция. AER е наш проектен object; не трябва да се нарича SAD или да
се приема, че SAM го разбира без certified mapping.

В момента [QTSP integration boundary](../integrations/ext-qtsp.md) приема, че
външен provider притежава certificate lifecycle, SAM, rQSCD/HSM ключовете и
qualified-status obligations. [Foundation scope](../foundation/README.md)
изрично не твърди собствен QTSP/HSM/threshold implementation, а
[upstream assessment](../upstream/README.md) класифицира EU QTSP server като
reference, не като production implementation.

Следователно желанието да оперираме цялата услуга сами е **архитектурна
промяна**, а не детайл на текущия adapter:

- ние ставаме trust service provider и кандидат QTSP;
- ние оперираме CA/RA, certificate lifecycle, OCSP/CRL, TSA, validation,
  remote-QSCD management, audit и incident response;
- можем да купим сертифицирани SAM/HSM компоненти, без външен доставчик да
  подписва като услуга;
- трябва да бъдат променени Q-11/Q-12/Q-18/Q-20 и свързаните requirements,
  risks, acceptance tests, work packages и traceability;
- дотогава настоящият документ остава драфт и не отменя каноничния profile.

## 5. Правна рамка

### 5.1 eIDAS категории

Според [консолидирания eIDAS](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:02014R0910-20241018):

- electronic signature е общата категория по чл. 3(10);
- AdES е подписът по чл. 3(11), който покрива чл. 26;
- QES по чл. 3(12) е AdES, създаден чрез QSCD и базиран на qualified
  certificate;
- само QES има автоматично еквивалентния на саморъчен подпис правен ефект по
  чл. 25(2);
- на друг електронен подпис не може да бъде отказана правна сила и
  допустимост като доказателство в съдебно производство единствено защото е
  електронен или не е квалифициран — чл. 25(1). Това не гарантира конкретна
  доказателствена тежест или еквивалентност на саморъчен подпис.

Условията на чл. 26 за AdES са подписът:

- да е uniquely linked към подписващия;
- да позволява идентифицирането му;
- да е създаден с signature creation data, което подписващият може с високо
  ниво на увереност да използва под свой sole control;
- да е свързан с подписаните данни така, че последваща промяна да се открива.

Съответствието с PAdES/CAdES/XAdES/JAdES format улеснява interoperability и
public-sector recognition, но не доказва само по себе си четирите условия на
чл. 26. По същия начин timestamp, LTV material или operator seal/receipt не
променят автоматично правната категория на citizen signature.

Technology-neutral definitions не изключват изрично threshold конструкции.
Това не прави всяка MPC реализация допустима: правният статус и QSCD
съответствието трябва да бъдат доказани за exact composition. Силният MPC
протокол не заменя qualified certificate, QSCD product certification, QTSP
assessment и Trusted List status.

### 5.2 Българско използване на УЕП

Работната интерпретация на чл. 13, ал. 4 ЗЕДЕУУ е, че страните могат да
уговорят електронен подпис извън QES да има силата на саморъчен подпис помежду
им. Това не създава универсално задължение за всяка администрация, съд или
трето лице да го приеме, когато специален закон, процедура или profile изисква
QES.

Затова УЕП не трябва да се рекламира като универсален заместител на КЕП или
просто като „по-слаб КЕП“. Той е самостоятелна eIDAS категория. За всеки use
case се поддържа правна матрица:

| Use case | Изисквана форма | Приема ли портфейлния УЕП | Нужда от изрично съгласие/правило | Evidence срок |
|---|---|---|---|---|
| Вътрешна държавна транзакция | Pending legal analysis | Pending | Pending | Pending |
| Договор с присъединила се страна | Pending legal analysis | Възможно AdES | Вероятно да | Pending |
| Процедура със законово изискване за КЕП | QES | Не | Не е достатъчно | Според процедурата |
| Нискорисково потвърждение/receipt | Electronic signature/other evidence | Възможно | Според profile | Pending |

Ако операторът издава certificates, създава или участва в създаването на
подписи и предоставя evidence като организирана услуга, трябва отделно да се
оцени дали е non-qualified trust service provider. При 2-of-2 backend share
операторът фактически участва в creation of electronic signatures и може да
попадне и в management of remote signature creation devices по eIDAS
чл. 3(16)(c)/(f). Безплатният за гражданина модел не е достатъчно основание да
приемем, че режимът не се прилага. Чл. 19a и
[2025/2160](https://eur-lex.europa.eu/eli/reg_impl/2025/2160/oj/eng) трябва да
влязат в изричен legal/compliance анализ за УЕП профила.

### 5.3 Безплатно QES и собствен оператор

В EUDI Wallet режима eIDAS чл. 5a(5)(g) изисква wallet-ът да предлага на
физическите лица възможност за QES по подразбиране и безплатно; държавата може
с пропорционални мерки да ограничи безплатната употреба до непрофесионални
цели. [Регламент за изпълнение 2024/2979](https://eur-lex.europa.eu/eli/reg_impl/2024/2979/oj/eng)
урежда free access през wallet/signature-creation application. Това не е общо
задължение всеки QTSP да предлага безплатна услуга. Безплатно за гражданина не
означава безплатна инфраструктура; разходът трябва да е бюджетно, договорно
или операторски финансиран.

Няма изискване външен търговски QTSP да извършва услугата. Можем да изградим
собствен оператор, ако:

- юридическото лице премине QTSP conformity assessment;
- получи qualified status за всяка конкретна услуга;
- услугите са вписани в Trusted List;
- remote QSCD management се предоставя като qualified service;
- се използва сертифицирана и нотифицирана QSCD конфигурация;
- се спазват приложимите security, audit, incident, termination и supervision
  изисквания.

### 5.4 Нови актове и срокове, които трябва да се следят

Към snapshot датата са особено релевантни:

- [2025/1567](https://eur-lex.europa.eu/eli/reg_impl/2025/1567/oj/eng) —
  reference standards и изисквания за qualified remote QSCD management;
  прилага се от 19.08.2027 г.;
- [2025/1570, консолидиран](https://eur-lex.europa.eu/eli/reg_impl/2025/1570/2025-07-30/eng) —
  нотификация на certified QSCD с точни product/software/hardware версии,
  certificate, certification report и Security Target; прилага се от
  19.11.2025 г. след corrigendum;
- [2025/1572](https://eur-lex.europa.eu/eli/reg_impl/2025/1572/oj/eng) —
  notification и qualified-status process; прилага се от 19.08.2026 г.;
- [2025/2160](https://eur-lex.europa.eu/eli/reg_impl/2025/2160/oj/eng) —
  вече приложими изисквания към non-qualified trust service providers;
- [2025/2162](https://eur-lex.europa.eu/eli/reg_impl/2025/2162/oj/eng) —
  вече приложима conformity-assessment framework, включително surveillance;
- [2025/1943](https://eur-lex.europa.eu/eli/reg_impl/2025/1943/oj/eng) —
  qualified certificates for electronic signatures и seals;
- [2025/1945](https://eur-lex.europa.eu/eli/reg_impl/2025/1945/oj/eng) —
  validation на QES и AdES based on qualified certificates;
- [2025/1566](https://eur-lex.europa.eu/eli/reg_impl/2025/1566/oj/eng) —
  identity verification; прилага се от 19.08.2027 г.;
- [2026/248](https://eur-lex.europa.eu/eli/reg_impl/2026/248/oj/eng) —
  formats за advanced signatures/seals; основните нови recognition rules се
  прилагат от 23.02.2027 г., с transition за по-старите formats до
  23.02.2028 г.;
- [2025/2530](https://eur-lex.europa.eu/eli/reg_impl/2025/2530/oj/eng) —
  reference standards и specifications за QTSP;
- [2025/2462](https://eur-lex.europa.eu/eli/reg_impl/2025/2462/oj/eng)
  — EUCC related protection profiles.

КРС е българският supervisory body за trust services и поддържа
[секцията за електронни удостоверителни услуги](https://crc.bg/bg/rubriki/560/elektronni-udostoveritelni-uslugi).
EUCC/TEE сертификат не е автоматично QSCD сертификат по eIDAS чл. 30.

## 6. Threat model и реални гаранции

### 6.1 Атакуващи, които разглеждаме

- компрометиран публичен API/backend;
- компрометирана application database;
- злонамерен application administrator;
- откраднат backend authorization signing key;
- компрометиран CI/CD или rollout;
- злонамерен или компрометиран wallet runtime;
- загубен/откраднат телефон;
- компрометиран SAM, HSM или TEE;
- злонамерен CA/RA/recovery оператор;
- collusion между няколко trust boundaries;
- supply-chain дефект или уязвимост в криптографска библиотека.

### 6.2 Какво отделните конструкции гарантират

| Конструкция | Компрометиран backend може ли да създаде валиден нов подпис с вече регистрирания граждански ключ? | Основен остатъчен риск |
|---|---:|---|
| Device-only hardware key | Не | Компрометиран wallet може да поиска операция; CA може да издаде нов ключ |
| Device signature + operator receipt/seal | Не | Два отделни signatures/evidence; operator policy и CA/recovery остават рискове |
| Истински 2-of-2 MPC | Не | Mobile share е в app memory по време на MPC; lifecycle сложност |
| Server HSM + bearer/OAuth/OTP | Потенциално да | Backend/AS може да фабрикува authorization |
| Article 30-certified remote-QSCD configuration, която налага wallet-originated evidence/SAD | Не за app/backend-only compromise | Компромис на remote-QSCD boundary или bypass в exact evaluated configuration |
| TEE-held server share | Не без phone share при истински 2-of-2 | Allowlist/update/recovery и TEE supply-chain |

### 6.3 CA и recovery са отделна критична граница

Нито device signature, нито threshold предотвратяват сами злонамерен оператор
да издаде паралелен сертификат с нов ключ на същата идентичност. Затова са
нужни:

- proof of possession при enrollment;
- append-only log за issuance, device registration, recovery, revocation и
  re-key;
- незабавно известяване на всички активни устройства;
- four-eyes и cooldown за високорисков recovery;
- независими witnesses върху Merkle commitments;
- достъпен за гражданина self-care изглед и бърза suspend/revoke операция;
- правило, че загубен threshold share води до revoke, нов DKG, нов key и нов
  certificate, а не до server reconstruction;
- separation of duties между identity proofing, certificate issuance,
  recovery approval и signing operations.

## 7. Двупистова целева архитектура

~~~mermaid
flowchart LR
    U["Гражданин"] --> W["Wallet"]
    W --> A["Цел A: портфейлен УЕП"]
    W --> Q["Цел B: портфейлен КЕП"]

    A --> DK["Hardware-backed P-256 citizen key"]
    DK --> AS["Citizen PAdES signature"]
    AS --> R["Separate operator receipt + time evidence"]

    Q --> AK["Separate wallet activation key"]
    AK --> SAD["Evaluated vendor SCA/wallet-to-SAD path"]
    SAD --> RQ["Article 30-certified remote-QSCD configuration"]
    RQ --> SAM["Evaluated SAM, when included"]
    SAM --> HSM["Approved exact HSM/version"]

    R --> V["Independent typed validation + evidence"]
    HSM --> V
    V --> T["Transparency commitments / witnesses"]
~~~

Потребителският интерфейс има два недвусмислени режима:

- **Подпиши с УЕП** — device-key AdES profile;
- **Подпиши с КЕП** — Article 30-certified/Article 31-notified remote-QSCD QES
  profile.

Wallet-ът първо определя какви подписи приема конкретният use case и никога не
избира по-слаб правен profile без изрично действие. Ако процедурата изисква
КЕП, УЕП action е disabled с обяснение. Ако и двата са допустими, wallet-ът
показва различния правен ефект преди избора.

Threshold variant не е трети правен режим и първоначално не е production
бутон. Той е R&D алтернатива за вътрешната реализация на УЕП, която трябва
отново да покрие същия Article 26 assurance case.

Общите компоненти са:

- WYSIWYS и локално изчисляване на document hash;
- общ versioned transaction context и отделни profile-specific authorization
  objects;
- audience, purpose, RP, nonce, created-at, expiry и policy binding;
- общ identity-proofing input може да бъде reused, но QES RA/QTSP независимо
  приема или извършва identity verification по qualified policy; keys,
  certificates, policy OIDs, dossiers и lifecycle records са отделни;
- independent typed validation, която никога не връща QES за УЕП chain;
- evidence receipt;
- privacy-preserving transparency log;
- incident, suspension и revocation flows.

Криптографските signing boundaries остават отделни. УЕП key никога не активира
директно HSM QES key, QES activation key не се представя като граждански УЕП,
а MPC TEE не държи QES ключ и не е част от първоначалния QSCD Target of
Evaluation.

## 8. Цел A — production портфейлен УЕП

### 8.1 Поток

1. Backend изпраща документа, metadata и еднократен challenge, не само готов
   digest.
2. Wallet проверява origin/RP, целия подготвен PDF и локално пресмята hash върху
   exact позволените `ByteRange` bytes.
3. Wallet показва документа, типа подпис, RP, purpose и срока.
4. Signature creation application формира exact format-specific ToBeSigned
   value, включително signed attributes, които bind-ват document hash-а.
   Wallet го проверява и след explicit user authentication го подписва с
   non-exportable P-256 ключ.
5. RP/purpose/transaction context се включва в пинования signature/evidence
   profile. Ако има отделен AER, той е supplemental evidence и негов commitment
   се bind-ва към подписа; AER никога не заменя директния граждански подпис
   върху format-specific `ToBeSigned`.
6. Server проверява citizen signature, certificate/device status, nonce,
   audience, expiry, policy и replay state.
7. Server добавя отделен operator-signed receipt, timestamp и evidence
   references.
8. Независим validator проверява целия package.
9. Issuance/revocation/receipt commitment се публикува в transparency log без
   document content или граждански personal data.

Минималният authorization object съдържа:

~~~text
version
document_hash
hash_algorithm
canonicalization_or_format_profile
document_name_or_type
relying_party
purpose
transaction_id
nonce
created_at
expires_at
policy_id
citizen_key_id
certificate_hash
wallet_unit_id_or_pseudonymous_device_reference
human_readable_context_hash
~~~

### 8.2 Защо това е избраният production УЕП

[Apple Secure Enclave P-256](https://developer.apple.com/documentation/cryptokit/secureenclave/p256/signing/privatekey)
и [Android Keystore/StrongBox](https://developer.android.com/privacy-and-security/keystore)
предоставят non-exportable signing key и platform-controlled операция. Частният
scalar не се дава на wallet процеса.

StrongBox е optional Android capability. Production policy трябва да различава
StrongBox, TEE-backed Keystore и software-backed key, да проверява attestation
и никога тихо да не заменя изискван hardware-backed profile със software key.
Unsupported device не получава УЕП claim. Отделен обикновен electronic
signature profile е възможен само след legal/security решение, с различен
label, policy и validation result; няма silent downgrade.

Android Key Attestation може да удостоверява свойства на конкретния key.
Enrollment policy трябва да проверява поне security level
StrongBox/TrustedEnvironment, purpose, curve, digest, attestation challenge,
app identity, verified-boot state и приложим patch/TCB status. Всеки подпис
изисква explicit auth-per-sign според одобрения profile.

При Apple моделът е асиметричен: App Attest удостоверява app instance, не
директно конкретния Secure Enclave citizen signing key. Enrollment трябва
отделно да докаже possession на signing key и криптографски да обвърже public
key, App Attest instance, wallet unit и enrollment challenge. Не трябва да
наричаме App Attest пряка key attestation.

При компрометиран backend:

- attacker може да откаже услугата;
- може да изпрати подвеждащ документ, но wallet трябва локално да го hash-не и
  покаже;
- не може да създаде валиден подпис от съществуващия citizen key;
- не може да замени document hash след подписа;
- може да се опита да издаде нов certificate/key чрез CA/recovery, затова тези
  операции трябва да са independently visible и строго контролирани.

Operator receipt не прави гражданския подпис threshold. Това са два отделни
подписа. Политиката на online relying party може да изисква receipt-а като
условие за приемане на transaction, но УЕП статусът се оценява върху citizen
signature самостоятелно.

### 8.3 Article 26 assurance case

УЕП claim се разрешава за конкретната production конфигурация само когато
всяко условие има проследим control, test, evidence и named reviewer:

| eIDAS чл. 26 | Задължителен контрол | Минимално доказателство |
|---|---|---|
| Уникална връзка с подписващия | Уникален device key, on-device generation, proof of possession, един device = един key/certificate | Attestation/configuration record, CSR/PoP, issuance record и certificate/key binding |
| Идентифициране на подписващия | Одобрено identity proofing и стабилна връзка person–public key | Enrollment dossier, identity policy, certificate profile и audit record |
| High-confidence sole control | Non-exportable key, auth-per-sign, explicit user presence, без escrow/server recovery, защитени app releases | Device-policy evidence, auth bypass tests, server-only negative test, recovery/release audit |
| Откриваема последваща промяна | Wallet проверява exact document bytes/hash и format-specific signed attributes; standard PAdES validation | Signed corpus, mutation/wrapping tests и EU DSS/Adobe/целеви national validator reports |

TEE, biometric authentication и attestation са части от evidence, но не
доказват сами честен UI, user intent или правния статус. Нужни са още:

- versioned Signature Policy и отделен policy OID;
- задължителни CP/CPS issuance/lifecycle правила;
- одобрена legal use-case matrix и анализ дали операторът е доставчик на
  неквалифицирана удостоверителна услуга;
- mobile/backend threat model, independent security audit и penetration test;
- transaction evidence bundle и retention/DPIA profile;
- независимо правно заключение върху точната имплементация.

До затварянето на този assurance case използваме „УЕП target/profile“, а не
production твърдение „това е УЕП“. Стари подписи не получават ретроактивно
по-висок статус след бъдещ review или промяна на certificate policy.

### 8.4 Фиксиран v1 signature и device-lifecycle profile

Работният production default, който трябва да се превърне в пинован DEC/CP,
е:

- **online-only v1** — challenge, certificate/device status, replay state,
  timestamp/receipt и final validation се завършват в една контролирана
  transaction; offline signing е бъдещ отделен profile;
- **един non-qualified X.509 certificate за един device key** — CP/CPS фиксира
  subject или pseudonym mapping, issuer chain/trust-anchor distribution,
  `keyUsage`, EKU/policy OID, validity, OCSP/CRL и status semantics;
- **PAdES Baseline-B-T target** върху ECDSA P-256/SHA-256, насочен към ETSI EN
  319 142-1 V1.2.1 и приложимите EUDI/2026/248 правила; exact version,
  algorithms и B-T/TSA trust level се пиноват преди production и не определят
  сами AdES статуса;
- wallet получава целия подготвен PDF, валидира `ByteRange`, signature
  placeholder и CMS signed attributes и сам пресмята document digest и exact
  `ToBeSigned`; server-provided digest никога не е самостоятелен input;
- v1 приема restricted static-PDF profile и отказва active content,
  JavaScript/actions, XFA, encryption, attachments/embedded files, непозволени
  forms, optional-content/shadow конструкции и непозволени pre-sign incremental
  updates; разрешените post-sign timestamp/DSS/LTV incremental updates са
  изрично allowlisted;
- wallet build, renderer, PDF parser, canonicalization/profile и UI-context
  versions се записват. Renderer/profile mismatch, PDF shadow attack и
  incremental-update ambiguity са fail-closed;
- пълният transaction/AER object се пази като evidence, а неговият hash се
  включва чрез пинован standards-compatible CMS signed attribute с project
  OID; interoperability на този attribute е production gate;
- server издава един конкретен operator-signed receipt върху citizen signature,
  transaction context, status/time evidence и validation result. Receipt-ът
  може да е условие за приемане на транзакцията, но никога не доказва вместо
  citizen signature нейния УЕП статус.

Device policy се прилага през целия lifecycle, не само при enrollment. Тя
фиксира freshness/re-attestation, trust-root/revocation updates, maximum
patch/TCB age и реакция при passcode removal, biometric-set change,
root/jailbreak, app reinstall, backup/restore clone, shared-device risk и
downgрадена app/OS версия. Събитието води до step-up, suspend или revoke/re-enroll
според пинована policy; auth-per-sign не се приема само по себе си за
доказателство, че biometric set принадлежи единствено на идентифицирания
гражданин.

### 8.5 Ограничения

- правната категория не става автоматично AdES само защото ключът е в secure
  hardware; трябва цялостна оценка по чл. 26;
- operator receipt не е УЕП или КЕП на гражданина;
- offline citizen signing не е част от v1 и изисква отделни freshness,
  revocation, time, replay и evidence правила;
- няма математически един signature value, който изисква и phone, и server;
- compromised wallet runtime може да злоупотреби с разрешена platform signing
  операция, макар да не може да извлече key scalar-а;
- Android key attestation и Apple App Attest са различни risk/evidence
  сигнали; нито едното не е доказателство за user intent или правен статус.

## 9. Цел A — optional 2-of-2 threshold R&D

### 9.1 Как работи

При enrollment phone и server изпълняват distributed key generation:

- phone получава share A;
- server получава share B;
- публичният P-256 key се изчислява общо;
- пълният private key никога не се сглобява;
- certificate се издава за общия public key.

При всяко подписване:

1. Wallet локално проверява и показва документа.
2. Wallet и server договарят unique session ID и freshness.
3. Phone участва със share A и server участва със share B.
4. Malicious-secure MPC протоколът създава един стандартен ECDSA P-256
   signature.
5. Нито една страна сама не може да създаде нов валиден подпис под общия
   public key.

P-256 ECDSA е най-практичният първи избор заради X.509/PAdES/CAdES/XAdES и
deployed validator екосистеми. [RFC 9591 FROST](https://www.rfc-editor.org/rfc/rfc9591.html)
е Schnorr threshold protocol: FROST(P-256) не произвежда ECDSA signature, а
FROST(Ed25519) може да произведе стандартно проверим Ed25519 signature. EdDSA
вече присъства в ETSI algorithm guidance, но deployed document-signature
interoperability трябва да се докаже. [Zcash Foundation FROST](https://github.com/ZcashFoundation/frost)
остава research кандидат за контролиран future profile, не първият external
PAdES default.

### 9.2 Защо да не го приемем сляпо като default от ден първи

Главният практически проблем е mobile hardware API. Secure Enclave и StrongBox
излагат sign операция, но не позволяват произволният MPC код да използва
вътрешен scalar share. Обичайният модел е:

~~~text
share, encrypted at rest with hardware-backed wrapping key
    -> explicit user authentication
    -> decrypt briefly into wallet process memory
    -> execute MPC
    -> zeroize best-effort and close session
~~~

Това запазва гаранцията, че server не може да подпише сам, но по време на MPC
phone share е изложен на по-голям собствен mobile TCB от истинския
non-exportable device signing key. При компрометиран runtime attacker може да
копира share-а трайно; zeroization и memory locking са best-effort
hardening, не security boundary.

Допълнителните рискове са:

- nonce/precomputation reuse;
- abort, retry и rollback след crash;
- session mix-up и replay;
- protocol downgrade;
- untrusted peer messages и malicious inputs;
- share backup и recovery;
- едновременно използване на няколко телефона;
- app/OS update и crypto-library compatibility;
- online-only availability;
- side channels и memory extraction на компрометиран телефон;
- много по-тежък external cryptographic audit.

Следователно въпросът не е дали 2-of-2 е добра криптографска идея. Той е добра
идея, когато изискването е **един стандартен подпис, който математически не
може да бъде създаден от нито една страна сама**. Не е задължително най-сигурният
real-world mobile default, ако основното изискване е само server да не може да
имитира гражданина — device signature вече изпълнява това с по-малък TCB.

### 9.3 Задължителни design правила

- malicious-secure, не honest-but-curious протокол;
- DKG без trusted dealer;
- domain-separated, unique session identifiers;
- transcript binding към точния authorization object;
- authenticated transport и pinned peer roles;
- crash-safe monotonic state за nonce/precomputation;
- никакъв generic signing oracle;
- server share като encrypted envelope, освободен в attested TEE; стандартен
  PKCS#11 HSM/KMS може да wrap/unwrap-ва share-а, но не се приема, че изпълнява
  произволен MPC scalar protocol. HSM execution е отделен вариант само при
  custom/evaluated MPC capability;
- phone share hardware-wrapped at rest, обработван в audited native buffer с
  минимални копия, без crash/core logs и с best-effort zeroization;
- никакъв server-readable backup на phone share;
- lost phone води до revoke, нов DKG, нов certificate и re-enrollment;
- share refresh не се използва като скрит identity recovery;
- независим crypto, mobile, protocol-composition и side-channel review;
- negative tests при phone-only, server-only, replay, rollback и malicious
  messages.

За v1 е по-чисто **един device = един key = един certificate**. Конструкция
server AND (phone A OR phone B) е възможна, но усложнява access structure,
revocation и certification evidence. Multi-device започва с отделни ключове и
сертификати.

### 9.4 Кога threshold може да замени device-key имплементацията

Go decision се взема само ако:

- има business/legal use cases, които изискват един joint signature;
- mobile prototype работи на поддържаните iOS/Android версии;
- external audit не намира high/critical issue;
- crash/retry/recovery тестовете са зелени;
- interoperability е потвърдена с EU DSS, Adobe и националните валидатори;
- latency и availability са приемливи при national scale;
- operational team може да поддържа attestation, TEE, crypto releases и
  incident response;
- legal review потвърди точните AdES твърдения и policy.

До тогава hardware-backed device-key УЕП е production recommendation, а
2-of-2 е parallel pilot без production AdES claim.

## 10. Цел B — production КЕП чрез собствен QTSP и exact certified/notified remote QSCD

### 10.1 Какво реално купуваме и какво изграждаме

Ние не купуваме външна per-signature услуга. Купуваме или лицензираме exact
Article 30-certified и Article 31-notified remote-QSCD product configuration и
я инсталираме в собствените ни центрове според evaluated operational guidance:

~~~text
Wallet
  -> device cryptography over exact DTBS/R authorization
  -> vendor-supported evaluated SCA/SAD protocol
     (or explicitly accepted AER-to-SAD mapping)
  -> QTSP authorization endpoint
  -> evaluated SAM / SCAL2 policy, когато е част от configuration
  -> exact approved HSM and firmware
  -> QES created by the QSCD and based on the qualified certificate
  -> independent validation, timestamp and evidence
~~~

Типично:

- **HSM** е специализиран физически модул с redundant units в поне два data
  centres;
- **SAM** е evaluated software/appliance, който проверява authorization,
  transaction binding, identity/key reference, freshness и policy;
- exact evaluated configuration трябва технически да налага, а adversarial
  acceptance tests да доказват, че citizen HSM key се използва само през
  разрешения SAM path;
- нашите CA/RA/OCSP/CRL/TSA/validation, IAM, audit, incident и operations
  компоненти обграждат тази малка certified core boundary.

Не трябва да пишем собствен HSM firmware или SAM за първото QES излизане.
Можем да държим останалата платформа open source и собствено разработена.

Citizen QES keys, CA issuer keys, OCSP responder, TSA, operator receipt/seal и
infrastructure keys са в отделни HSM partitions или clusters, роли и мрежови
пътища. SAM/no-bypass policy се отнася до citizen QES keys и не превръща SAM в
общ CA/TSA signer.

### 10.2 Enrollment, activation key и recovery

Production enrollment sequence е:

1. Qualified RA/QTSP независимо извършва или приема identity verification по
   приложимата qualified policy; УЕП enrollment dossier не се наследява
   автоматично.
2. Wallet генерира отделен non-exportable QES activation key, доказва
   possession и предоставя изискваните app/device integrity evidence.
3. Activation public key, wallet instance, signer identity, enrollment nonce,
   policy и device-assurance class се bind-ват в signed registration record.
4. QES signature-creation data/private key се генерира вътре в exact certified
   remote-QSCD configuration; plaintext key не напуска позволената boundary и
   public-key proof of possession/origin се записва.
5. QTSP проверява този proof и обвързва signer, QES public key,
   remote-QSCD record и activation registration, след което издава qualified
   certificate по отделната qualified CP/CPS.
6. Independent validator проверява certificate/profile/status и тестова
   activation transaction преди credential да стане active.

Минималният v1 activation-key profile изисква non-exportability, proof of
possession, app identity binding, auth-per-sign, explicit user presence,
revocation/status, anti-replay и policy за rooted/jailbroken, downgraded или
unsupported device. Точните attestation и authentication controls следват
vendor-evaluated SCA/SAD profile и wallet certification; не се наследяват
автоматично от УЕП device policy.

За v1 приемаме **един active wallet activation key за един QES credential**.
При lost/replaced device:

- старият activation key се блокира, active sessions и неизползвани SAD се
  invalid-ват преди rebind;
- qualified RA изпълнява отделен re-proof/rebind process с notification,
  cooldown/four-eyes според риска и нов proof of possession;
- QES key/certificate се запазва само ако exact certified lifecycle и CP/CPS
  изрично позволяват secure rebind; иначе certificate се revoke-ва и се
  създават нов QES key и qualified certificate;
- remote-QSCD key backup/replication е допустим само в минималния certified
  qualified-management lifecycle и никога не се използва за server-only
  wallet authorization.

Multi-wallet activation на един QES credential е future profile с отделни
SAD semantics, revoke model и certification review, не implicit v1 feature.

### 10.3 Launch service и format catalogue

Минималният qualified launch scope включва:

- qualified certificate issuance за electronic signatures;
- qualified management на remote QSCD по Article 29a;
- exact certified/notified remote-QSCD product configuration;
- project final-validation service, която може да е independent internal
  validator, без да се представя като qualified validation service.

Qualified timestamp, qualified validation и qualified preservation са отделни
qualified services и assessment workstreams. Не ги включваме implicit в QES
claim. Работният format plan е:

1. PAdES Baseline-B е минималният signature core за v1.
2. PAdES Baseline-B-T е предпочитаният transaction output, когато избраният
   собствен TSA/QTSA profile и availability са одобрени; timestamp не създава
   QES статуса.
3. B-LT/B-LTA upgrade и preservation са post-validation lifecycle, не
   автоматичен резултат от signing.
4. CAdES/XAdES/JAdES/ASiC са `DISABLED` до отделен use case, exact standards
   profile и conformance corpus.

Algorithm matrix се пинова преди RFI/PoC. Приоритетът е ECDSA P-256/SHA-256,
ако има подходяща current certified configuration; RSA-3072/4096 със SHA-256 е
допустим launch alternative само с достатъчен support/certification lifecycle.
Нито wallet, нито backend може динамично да избере алгоритъм, key size или hash
извън exact certificate/QSCD/policy profile.

### 10.4 Може ли компрометиран server да подпише сам

Отговорът зависи от SAD enforcement:

1. Ако SAM приема bearer token, OTP резултат или JWT, което може да бъде
   създадено само от backend Authorization Server, тогава компрометиран
   backend/AS key потенциално може да изфабрикува activation.
2. Ако wallet подписва AER с device-bound non-exportable key, AER е
   криптографски обвързан към SAD по сертифицирания protocol, а SAM независимо
   проверява device participation, exact DTBS/R, RP/audience, nonce, expiry,
   credential/key ID и replay state, тогава application server сам не може да
   активира QES key.
3. Ако администратор има direct HSM signing path, който заобикаля SAM, системата
   не дава желаната гаранция, независимо от маркетинговия етикет.

Mandatory acceptance test е:

> Компрометиран backend плюс компрометиран Authorization Server signing key не
> могат да създадат SAM-accepted authorization/SAD или да предизвикат
> authorized HSM signing operation без криптографско участие на регистрирания
> wallet.

Тестът се изпълнява върху exact evaluated configuration. Не е достатъчна
архитектурна диаграма или vendor assertion.

При пълен компромис на SAM + HSM + enrollment/CA границите системата може да
бъде компрометирана. Класическият remote QSCD не е mathematical threshold:
пълният QES private key обичайно е в HSM. Сигурността идва от certified
composition, role separation, audited policy, tamper resistance и SAM
enforcement.

### 10.5 Проектен SCAL2/SAD security profile

Следващият списък е нашият желан security profile, а не твърдение за
универсален минимален набор, предписан дословно от eIDAS/ETSI. SCAL2 изисква
high-confidence binding към DTBS/R; конкретното SAD encoding, signer и
verification path зависят от сертифицираната композиция.

Предпочитаният път е wallet-ът да използва пряко vendor-supported и evaluated
device/SCA-to-SAD protocol. Custom AER-to-SAD adapter е допустим само ако
certification body/lab писмено потвърди exact scope и adapter-ът не може да
преавторизира, подмени или mint-не wallet-originated fields. Backend signature
върху AER или SAD не е заместител на device participation.

Двата модела не се смесват:

1. **Native SCA/SAD — production default.** Wallet създава vendor-defined
   device proof/SAD по evaluated protocol; AER е само supplemental project
   evidence и не се представя като input, което QSCD непременно разбира.
2. **Custom AER mapping — exception.** AER-to-SAD adapter става
   security/certification-critical. Трябва да е класифициран като `inside QSCD
   TOE`, `security objective/assumption on the operational environment` или
   `outside TOE but QTSP/wallet-assessed`; точният certification body, lab и
   CAB приемат собствената си граница, без ролите им да се смесват.

SAM трябва независимо или чрез изрично оценения си protocol да валидира поне:

- wallet/device activation public key и registration status;
- native device proof или, само при изрично scoped custom model, device
  signature върху AER и binding на AER към SAD;
- точния DTBS/R hash и algorithm;
- qualified credential/key reference;
- signature format/profile;
- QTSP endpoint и RP audience;
- nonce, created-at, expiry и single-use state;
- policy/version;
- permitted number of signatures;
- optional human-readable context commitment;
- required device/user-authentication class.

Backend не трябва да може да замени wallet-originated fields. Ако стандартният
vendor flow използва собствено mobile приложение, RFI трябва изрично да пита
как нашият wallet създава device authorization, как то се преобразува/обвързва
към SAD и дали целият path остава в сертифицирания scope.

### 10.6 Кандидати за проверка, не предварително одобрени композиции

| Кандидат | Какво представлява | Силна страна | Критичен въпрос |
|---|---|---|---|
| Ascertia ADSS Server SAM 7.0.2 | SAM software/appliance за позволени HSM конфигурации | EN 419 241-2, EAL4+ / AVA_VAN.5; има device-certificate authorization path | Само direct Go>Sign/device-certificate режимът дава търсената гаранция; delegated IdP/RAS path трябва да е забранен, а нашият wallet path да остане evaluated |
| Entrust SAM 1.1.2 + nShield5s | SAM + актуално nShield HSM поколение | Article 30 certificate 10.03.2026–09.03.2031 за точна конфигурация | Certificate оставя SIC, user-session integrity и authorization transport извън scope и допуска IdP/AS/OTP; не доказва сам cryptographic wallet participation |
| Cryptomathic Signer 4.8 FP8 Update 1 | Национална remote-signing platform | Модулна SCA/SSA/rQSCD архитектура; certificate 05.03.2025–04.03.2030 | След 31.12.2025 exact profile е RSA 3072/4096 върху nShield Connect XC 12.72.1/12.72.3; XC lifecycle прави нов procurement нереалистичен без certified migration |
| Monet+/ProID Remote Sign | On-prem remote-sign platform | Реален SAM/HSM deployment кандидат | SAD е JWS/JWT от trusted AS, а exact HSM е nShield Solo/Connect XC 12.60.15; AS fabrication и hardware sunset са blockers |
| Cybernetica SplitKey | Distributed/threshold signing technology | Най-близо до желаната cryptographic architecture | Proprietary; отделен licensing и certification path |

Таблицата не приравнява Common Criteria/EN report, Article 30 conformity
certificate, Article 31 notification и vendor product claim. Кандидат се
нарича certified remote QSCD за нашия deployment едва след проверка на всички
тези слоеве и exact hardware/software/firmware configuration.

Основни източници:

- [Ascertia certification report](https://www.commoncriteriaportal.org/files/epfiles/cr_adss_sam_702_v1.0_en.pdf);
- [Ascertia Security Target v12](https://www.commoncriteriaportal.org/files/epfiles/st_mnt_adss-sam-v.7.0.2_v12.pdf);
- [Entrust QSCD certificate](https://www.a-sit.at/wp-content/uploads/2026/03/VIG-25-090_QSCD-Certificate_Entrust-Final_sig_HL.pdf);
- [Cryptomathic QSCD certificate](https://www.a-sit.at/wp-content/uploads/2025/12/VIG-25-033_QSCD-Certificate_Cryptomathic_Signer-v48-FP8-Update-1_Finalv2_sig_HL.pdf);
- [Cryptomathic product overview](https://www.cryptomathic.com/products/signer-remote-digital-signatures);
- [Monet+/ProID QSCD certificate](https://www.a-sit.at/wp-content/uploads/2023/01/VIG-21-092_Certificate_QSCD_Monetplus_ProID-SAM-1-0-Update-1_Final_signed.pdf);
- [Cybernetica SplitKey](https://cyber.ee/products/splitkey/);
- [EU QSCD dashboard](https://eidas.ec.europa.eu/efda/browse/notification/qscd-sscd).

Работното класиране е:

1. Ascertia, ако нашият device-certificate authorization path е изрично в
   evaluated scope и delegated IdP/RAS activation е забранен.
2. Entrust, ако backend/Authorization Server fabrication рискът е
   криптографски затворен, wallet participation е доказано в evaluated
   configuration и CAB приеме модела.
3. Cryptomathic само с доказан current certified migration path към
   поддържан HSM.
4. Cybernetica като отделен strategic threshold-QSCD track.

Това не е procurement решение. Сертификатът на общ продукт не е достатъчен;
изисква се exact Article 31 notification, certification report, Security
Target, evaluated configuration, hardware/firmware/software versions и
assurance-continuity roadmap.

## 11. Future R&D track — threshold QSCD и естонският Smart-ID

### 11.1 Какво са направили естонците

[RIA описанието на Smart-ID](https://www.ria.ee/sites/default/files/documents/2024-12/Smart-ID-skeemi-kirjeldus-2024.pdf)
потвърждава split-key RSA схема с threshold свойства:

- server сам не може да създаде валиден подпис;
- client share сам също не е достатъчен;
- резултатът изглежда като обикновен RSA signature и се валидира със
  стандартни crypto libraries;
- има control/verification code, свързан с DTBS/R;
- има clone detection и online защита срещу guessing;
- backend SecureZone и mobile Threshold Signature Engine са отделно оценени
  компоненти.

Публикуваният технически модел е опростено:

1. Mobile side генерира RSA component.
2. Неговата secret част се разделя на client share и server-side protected
   share.
3. HSM генерира допълнителен RSA component.
4. Общият public modulus комбинира компонентите.
5. Phone и SecureZone/HSM пресмятат partial values.
6. Крайният signature е стандартен RSA signature; пълният private key не се
   сглобява.

Съществената иновация не е само формулата. Публикуваната текуща композиция
включва:

- Smart-ID SecureZone 11.5.23, с посочена валидност 26.09.2023–26.09.2028;
- HSM configurations;
- mobile Threshold Signature Engine Android 11.5.59 и iOS 11.5.51, EAL2, с
  посочена валидност до 22.11.2029;
- protocol, clone detection и state management;
- enrollment, PIN handling, account lifecycle и operational environment.

При смяна или загуба на устройство правилният модел е нов account/key/certificate,
не backend recovery на client share. Старият account/certificate не се
прекратява автоматично само от регистрацията на новия; трябва изрично да бъде
изтрит, suspended или revoked според lifecycle policy.

Версиите и периодите трябва да се проверят отново в
[SecureZone QSCD certificate](https://www.skidsolutions.eu/wp-content/uploads/2025/03/9803UE.pdf)
и [mobile TSE certification report](https://www.skidsolutions.eu/wp-content/uploads/2024/11/9266BE.pdf)
преди formal comparison.

### 11.2 Можем ли да го използваме

Можем да използваме публичното описание като:

- precedent, че една конкретна threshold composition е била сертифицирана;
- reference threat model;
- пример за recovery без server-restorable share;
- аргумент пред CAB/certification body за distributed TOE.

Не можем:

- да копираме proprietary implementation;
- да наследим Smart-ID QSCD certificate;
- да приемем, че друг algorithm или друга mobile platform е покрита;
- да наречем Coinbase/Fireblocks integration еквивалентна на Smart-ID.

Практическата стъпка е RFI към Cybernetica за:

- national self-hosted licensing;
- source access или source escrow;
- право за независим security audit;
- exact current certification scope;
- mobile TSE и SecureZone delivery model;
- HSM compatibility;
- unlimited citizen/signature pricing;
- assurance continuity и vulnerability handling;
- възможност нашият wallet да носи evaluated mobile component.

### 11.3 Собствен threshold QSCD

Собствена конструкция е възможна, но вероятният Target of Evaluation включва:

- mobile MPC/TSE library и integration;
- share storage и runtime protection;
- server MPC service;
- HSM/TEE binding;
- DKG, signing, refresh и state protocols;
- transport и peer authentication;
- document-bound authorization;
- enrollment, recovery, revoke и re-key;
- mobile/server release signing и update process;
- operational environment, administrator roles и audit.

Това е причината custom threshold QSCD да е отделна 18–36+ месечна R&D и
certification програма, а не dependency за първия QES launch.

## 12. Компонентен избор и open source по пътеки

| Пътека | Подходящ open source | Какво остава специализирано/оценено |
|---|---|---|
| УЕП production | Native Secure Enclave/Android Keystore APIs, standard crypto/CMS/PAdES libraries, EU DSS validation, собствен wallet/evidence код | Mobile platform secure hardware, issuer/seal HSM и независим audit |
| УЕП threshold R&D | cb-mpc като research starting point; Fireblocks само след license review като reference/oracle | Независим crypto audit, protocol hardening, TEE/operations и евентуален нов Article 26 review |
| КЕП production | EU wallet/QTSP reference code за interop, DSS за formats/validation, open platform around the core | Exact Article 30-certified/Article 31-notified remote-QSCD configuration и qualified QTSP processes |

Open-source компонент може да намали lock-in и да улесни review, но не
наследява правен статус от repository, алгоритъм или upstream deployment.

### 12.1 Coinbase cb-mpc

[Coinbase cb-mpc](https://github.com/coinbase/cb-mpc) е най-подходящият от
обсъдените кандидати за ECDSA research prototype и source-level reference:

- MIT license;
- DKG, signing, refresh/derivation и backup primitives;
- high-level public API с по-безопасни validation defaults;
- C/C++ core и wrappers;
- публикувани protocol/specification материали;
- latest GitHub release при snapshot-а е v0.2.1 от 31.03.2026 г.

Репозиторито изрично не предоставя:

- signing service;
- peer authentication и transport;
- secret storage;
- access-control/policy engine;
- backup/recovery operations;
- incident handling;
- mobile platform support.

Share blobs са secret key material, за чийто lifecycle отговаря интеграторът.
Custom OpenSSL/toolchain и constant-time assumptions също стават част от
нашата supply chain.

Публичният README документира ECDSA-2PC/ECDSA-MPC, но не е достатъчно
доказателство, че exact P-256 profile, от който се нуждаем, е production-ready.
Curve support, protocol variant и interoperability се приемат за
непотвърдени, докато не ги докажат source review, test vectors и prototype.

Изводът е: може да се използва в isolated research branch и audited pilot, но
не се вгражда директно в production wallet и не се представя като QSCD.
Нужни са mobile port/FFI review, protocol-composition audit, deterministic
build, fuzzing, side-channel анализ и собствен lifecycle layer.

За pilot се използва само одобреният high-level public signing API.
Low-level/full APIs увеличават composition риска. Отделно трябва да се
прегледат и заключат следните library-specific предупреждения:

- sign-with-global-abort вариантът може при повторни malicious aborts да
  допуска bit leakage и изисква глобална incident реакция; не е default;
- библиотеката не е inherently thread-safe;
- constant-time свойствата не са гарантирани за непроверен mobile
  toolchain/platform;
- EdDSA вариантите имат отделни probabilistic/repeated-message ограничения и
  не се приемат по аналогия с ECDSA;
- opaque share blobs, backup и restore APIs не определят нашата recovery
  policy.

### 12.2 Fireblocks mpc-lib

[Fireblocks mpc-lib](https://github.com/fireblocks/mpc-lib) съдържа C++
implementation на CMP ECDSA и EdDSA variants и extensive tests. При snapshot-а:

- license е GPL-3.0;
- target-ът, описан от проекта, е Ubuntu Linux 20.04;
- няма публикуван GitHub release;
- не е готов mobile SDK, QTSP или QSCD.

Подходящо използване:

- differential test oracle;
- algorithm и test-vector reference;
- performance/security comparison;
- отделен research prototype при изчистена GPL стратегия.

Не трябва да смесваме GPL code в product core преди formal license review.

### 12.3 EU repositories и DSS

[EUDI wallet-driven QTSP repository](https://github.com/eu-digital-identity-wallet/eudi-srv-web-walletdriven-rpcentric-signer-qtsp-java)
е полезен reference за:

- CSC API v2;
- OAuth/OIDC/OID4VP flows;
- authorization/resource server decomposition;
- EJBCA и generic PKCS#11 integration;
- wallet-driven sequence diagrams.

Неговият README изрично го определя като initial development release с
намалени security, privacy, availability и reliability свойства и препоръчва
да не се използва production. Той не съдържа Article 30-certified remote-QSCD
core, threshold engine,
secure recovery или готов QTSP operational system.

[EU DSS](https://github.com/esig/dss) е зрял LGPL-2.1 кандидат за:

- PAdES, CAdES, XAdES, JAdES и ASiC;
- signature creation/extension;
- OCSP/CRL и EU Trusted Lists;
- independent validation и validation reports.

DSS е част от formatting/validation layer, не е QSCD, SAM или sole-control
boundary.

### 12.4 Open source не премахва сертификацията

Open source е полезен за:

- прозрачност и независим review;
- reproducible builds и source escrow;
- намаляване на vendor lock-in;
- shared conformance tooling;
- по-бързо намиране на implementation defects.

Но certification оценява exact source version, build, binary, configuration,
dependencies, platform, lifecycle и operational environment. Няма
общодостъпно open-source repository, което да клонираме и автоматично да
получим threshold QSCD/QTSP status.

## 13. TEE по двете пътеки

### 13.1 Препоръчана употреба

Разпределението е:

| Пътека | Роля на TEE | Роля на HSM/SAM |
|---|---|---|
| УЕП production | Mobile Secure Enclave/Android TEE пази citizen key; server TEE не е необходим | HSM защитава issuer/seal keys, но не създава citizen signature |
| УЕП threshold R&D | Mobile hardware wrapping + attested server TEE за server share; MPC share влиза в RAM по време на protocol | Не е QSCD и няма qualified claim |
| КЕП production | Optional defense-in-depth за околни services, извън първия TOE | Exact Article 30-certified remote-QSCD configuration е signing trust boundary |

TEE е defense-in-depth за УЕП MPC research server share:

- server share се пази като encrypted envelope; отделен key-release service
  го освобождава само към attested ephemeral key, обвързан с позволен
  measurement, verifier nonce и anti-rollback state;
- wallet проверява remote attestation преди MPC session;
- host/root/operator не трябва да вижда plaintext share или session secrets;
- release measurement и minimum TCB се управляват чрез отделно подписан
  allowlist.

За първия QES profile:

- QES key остава в certified HSM;
- wallet-signed AER е криптографски обвързан към SAD;
- evaluated remote-QSCD activation component проверява SAD и необходимото
  device participation;
- TEE може да защитава околни services, но не е trust anchor и не е в QSCD TOE.

Това пази certification boundary малка. Ако TEE стане част от QSCD, firmware,
attestation, sealing, update, platform lifecycle и cloud/on-prem зависимостите
също влизат в оценката.

### 13.2 Platform избор

| Platform | Deployment | Attestation root | Препоръчана роля |
|---|---|---|---|
| AWS Nitro Enclaves | Само AWS | AWS Nitro PKI | Бърз PoC, ако cloud е допустим |
| AMD SEV-SNP | On-prem или cloud | AMD ARK/ASK/VCEK chain | Първи on-prem evaluation кандидат |
| Intel TDX | On-prem или cloud | Intel quote/TCB verification | Втора платформа за vendor diversity |

[AWS Nitro Enclaves](https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave-concepts.html)
няма persistent storage, interactive access или директна външна network
връзка; attestation document може да носи PCR measurements, timestamp, nonce
и public-key binding. Verification се опира на
[AWS attestation root](https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html).
Това е добър prototype, но не е физически собствена инфраструктура и
attestation root остава AWS.

[AMD SEV-SNP](https://www.amd.com/en/developer/sev.html) защитава confidential
VM memory confidentiality/integrity спрямо host/hypervisor и позволява
on-prem EPYC deployment. Това е първият evaluation кандидат, не одобрена
production платформа, докато не бъдат приети guest TCB, firmware lifecycle,
key-release design и verifier stack.

[Intel TDX](https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/documentation.html)
е разумен втори target за избягване на single-vendor platform risk.

### 13.3 Wallet-to-TEE remote attestation

Препоръчаният protocol е:

1. Wallet генерира fresh nonce.
2. TEE генерира ephemeral channel public key.
3. Hash на ephemeral key, nonce и deployment/profile ID се включва в
   attestation report или report-data field.
4. Wallet проверява vendor certificate chain.
5. Wallet проверява verifier nonce и key binding; freshness никога не се
   извежда само от platform clock.
6. Wallet прилага platform-specific проверки: Nitro PCR/timestamp fields;
   AMD SNP measurement, policy и TCB/VCEK collateral; Intel TDX
   measurements, attributes, SVN/TCB и quote collateral.
7. Wallet проверява signed release manifest чрез независим trust root.
8. Едва тогава wallet установява channel към attested ephemeral key и започва
   MPC.

AMD SNP и Intel TDX нямат универсален еквивалент на Nitro authenticated
wall-clock timestamp. PCR, debug/attributes, SVN/TCB и revocation collateral
не трябва да се моделират като еднакви полета за всички платформи.

Allowlist не трябва да идва единствено от същия backend, който може да е
компрометиран. Подходящ модел е threshold-signed release manifest, публикуван
чрез transparency log и наблюдаван от независими witnesses.

### 13.4 Какво attestation не доказва

Remote attestation не доказва:

- че enclave кодът е логически правилен;
- че гражданинът е видял документа;
- user intent или sole control;
- че няма опасен, но официално позволен recovery/admin API;
- че системата е QSCD;
- че операторът е QTSP;
- липса на CPU/firmware vulnerability;
- runtime integrity след launch във всички модели;
- availability или защита от DoS.

Следователно TEE е силна техническа контрола, но не замества cryptographic
two-party protocol, SAM, HSM, CAB assessment или legal status.

### 13.5 Може ли телефонът да атестира HSM като TEE

Обичайно не директно и не по същия универсален начин. Enterprise HSM може да
има manufacturer attestation, signed audit, secure-channel authentication и
certified firmware/configuration evidence, но browser/mobile-friendly remote
measurement report за всяка транзакция не е стандартната QSCD trust схема.

При QES wallet разчита на комбинация от:

- Trusted List и qualified service identity;
- exact QSCD notification/certificate;
- pinned QTSP/SAM endpoint;
- wallet-originated cryptographic authorization, SAD mapping и SAM enforcement;
- signed transaction receipt;
- independent final validation;
- audit и supervisory controls.

Ако vendor предоставя HSM attestation, тя може да се добави като
defense-in-depth, но не трябва да замества горните доказателства.

## 14. Двупистов assurance и сертификационен план

### 14.1 Четири независими assurance слоя

**УЕП Article 26 assurance**

- УЕП няма QSCD product certificate или автоматичен qualified status;
- оценява се конкретният подписващ процес срещу четирите условия на чл. 26,
  приложимото право и правилата на relying party/use case;
- evidence включва identity/key binding, sole-control controls, exact data
  binding, certificate/status lifecycle, interoperability и independent
  legal/security review;
- ако предоставяме non-qualified trust service, отделно се доказва
  съответствието на организацията и услугата с приложимите изисквания;
- production label „УЕП“ се разрешава само за versioned profile с пълен
  assurance case; останалите конфигурации са отделен basic-signature profile
  или се отказват.

**QSCD product certification**

- определен certification body оценява exact product/configuration спрямо
  Annex II и приложимия Article 30 process;
- сертифицират се конкретни code, binary, hardware, firmware, Security Target,
  interfaces, roles, lifecycle и operational assumptions;
- държавата нотифицира certified device по Article 31;
- валидността е до пет години при vulnerability assessment поне на всеки две
  години; нерешена vulnerability може да прекрати сертификата.

Product certificate/notification идентифицира точния product type и evaluated
configuration. Нашата production инсталация не „получава“ автоматично нов
сертификат; тя трябва доказуемо да съвпада с позволените model, firmware,
software, OS, configuration, HSM link, roles, backup и operational guidance.

Към snapshot-а, докато няма приложим Commission list за remote products,
QTSP-managed remote devices използват alternative process по eIDAS
чл. 30(3)(b), отразен в
[Решение 2016/650](https://eur-lex.europa.eu/eli/dec_impl/2016/650/oj/eng).
EN 419241-2, Common Criteria или EUCC certificate сам по себе си не е Article
30 QSCD conformity certificate.

**QTSP/service qualification**

- юридическото лице, governance и всяка qualified service се оценяват от
  акредитиран CAB;
- изготвя се conformity assessment report;
- подава се notification към КРС;
- supervisory body дава qualified status;
- точната услуга се появява в Trusted List;
- следват периодични assessment, supervision, incident, change и termination
  задължения.

Пълният QTSP conformity audit е най-малко на 24 месеца по eIDAS чл. 20(1).
CIR 2025/2162 добавя годишна surveillance assessment за всяка оценена
qualified trust service.

**EUDI Wallet certification**

- wallet-ът има отделен certification layer по eIDAS чл. 5c;
- wallet certification не заменя QSCD product certification;
- QSCD/QTSP qualification не заменят wallet certification;
- exact mobile AER integration трябва да бъде съгласувана и с wallet
  certification boundary.

Всеки QES компонент получава една, не смесена assurance класификация:

| Компонент | Работна класификация | Кой потвърждава |
|---|---|---|
| Exact remote-QSCD SAM/HSM/software/firmware core | `inside QSCD TOE` според Security Target | QSCD certification body/lab и Article 30 evidence |
| Native wallet/SCA/SAD client и transport | `inside TOE`, `operational-environment objective` или `outside TOE` според продукта — никога по предположение | QSCD body/lab за product scope; CAB за QTSP controls; wallet scheme за wallet scope |
| Custom AER-to-SAD adapter | Certification-critical exception със същата explicit classification | Съответните body/lab/CAB само в собствената им компетентност |
| CA/RA, identity proofing, OCSP/CRL, IAM, operations, DR | Обичайно outside product TOE, inside QTSP conformity boundary | Акредитиран CAB и supervisory process |
| EUDI Wallet app/release | Separate wallet certification boundary | Wallet certification scheme/body |
| УЕП device-signing service и MPC research | Outside first QES TOE | Article 26 assurance/legal/security review |

Certified QSCD продукт не прави оператора автоматично QTSP. QTSP status за
certificate issuance не означава автоматично qualified remote-QSCD management.
Преходният срок по eIDAS чл. 51(3) е приключил на 21.05.2026 г.

### 14.2 Най-нискорисковият КЕП вариант

Най-лесният за сертифициране вариант с достатъчно силна server-compromise
гаранция е:

1. собствено опериран QTSP;
2. купена exact Article 30-certified и Article 31-notified remote-QSCD
   configuration с позволените SAM/HSM/software/firmware версии;
3. SCAL2, при който wallet подписва AER/device authorization и то е
   сертифицирано обвързано към SAD;
4. SAM независимо проверява device participation, SAD и DTBS/R;
5. няма direct HSM или trusted-AS bypass;
6. TEE е извън QSCD TOE;
7. стандартни PAdES/CAdES/XAdES/JAdES profiles и EU DSS validation;
8. собствена transparency и recovery защита около certified core.

Това не е „лесна“ сертификация. То е най-предвидимата, защото не кара
evaluation lab да оценява нов MPC protocol, две mobile OS платформи и TEE
supply chain като част от QSCD още в първата версия.

### 14.3 Assurance deliverables преди implementation

За УЕП преди production implementation са нужни:

- approved use-case/legal matrix и exact Article 26 interpretation;
- Signature Policy/OID, non-qualified certificate profile и CP/CPS;
- identity-to-key enrollment и device eligibility specifications;
- WYSIWYS/ToBeSigned/PAdES profile и negative-test corpus;
- revoke/re-enroll, parallel-issuance transparency и incident policy;
- DPIA/retention, mobile/backend threat model и independent review plan;
- Article 26 control-test-evidence-reviewer traceability.

За КЕП преди RFP/implementation допълнително са нужни:

- legal actor and service map;
- transaction/use-case legal matrix;
- trust boundaries и abuse cases;
- cryptographic architecture и algorithm profile;
- versioned normative-profile/applicability matrix за eIDAS/CIR effective
  dates, ETSI EN 319 401/411-2, TS 119 431-1/119 432, qualified certificate,
  SAD/SCAL, PAdES и validation profiles;
- certification concept с proposed TOE;
- draft Security Target mapping;
- SAM/HSM evaluated-configuration matrix;
- key ceremony, CA hierarchy и certificate policies;
- identity proofing и RA procedures;
- vendor-neutral authorization requirements и direct vendor SCA-to-SAD
  profile; отделни AER specification/mapping само ако exact evaluated scope го
  допуска;
- recovery/revocation/re-key policy;
- administrator role matrix и separation of duties;
- secure development lifecycle и reproducible build plan;
- vulnerability handling и assurance continuity;
- incident, business continuity, disaster recovery и termination plans;
- data protection roles, DPIA и retention schedule;
- validation/evidence profile;
- CAB/QSCD certification body/КРС meeting minutes с потвърдени assumptions.

### 14.4 Roadmap

Сроковете са planning estimates, не обещание от CAB, regulator или vendor.

| Период | Резултат |
|---|---|
| 0–2 месеца | Formal two-service decision; actor/service map; legal/use-case matrix; отделни УЕП/КЕП policy, key, certificate и validation profiles; canonical-doc impact plan |
| 0–3 месеца | Joint workshop с legal, CAB, QSCD body/lab и КРС; УЕП Article 26 assurance plan; QES certification concept; RFI до поне два COTS кандидата |
| 3–6 месеца | Adversarial PoC A: device-key PAdES УЕП; adversarial PoC B: wallet-to-SAM/HSM activation; 2-of-2 P-256 остава отделен research PoC |
| 3–9 месеца | УЕП production hardening: non-qualified CA/TSP policy, attestation tiers, recovery/revocation, interop corpus, mobile/security audit и formal Article 26 gate |
| 6–15 месеца | QES build/pre-assessment: exact two-DC certified composition, qualified CA/RA/rQSCD management, OCSP/CRL, ceremonies, SAD/SAM integration, DR и evidence |
| 12–24 месеца | CAB assessment, corrective actions, qualified-status process, active Trusted List entry и controlled QES launch |
| 18–36+ месеца | Отделен custom threshold-QSCD prototype, certification concept, evaluation и евентуална бъдеща migration decision |

Critical path не е само hardware delivery. Най-рискови са:

- точният native SCA/wallet-to-SAD contract или изрично scoped custom
  AER-to-SAD-to-SAM contract;
- доказуемото затваряне на четирите Article 26 условия за УЕП;
- identity proofing и certificate lifecycle;
- qualified remote-QSCD-management scope;
- evaluated configuration changes;
- evidence, procedures и operational staffing;
- correction cycles след CAB/lab findings.

## 15. Procurement и cost model по пътеки

УЕП production не изисква специализиран хардуер при гражданина извън
съществуващия Secure Enclave/Android TEE и не изисква SAM/QSCD. Нужни са обаче
mobile/backend development, issuer/status инфраструктура, подходяща HSM защита
за CA/seal keys, independent legal/security assessment, interoperability,
monitoring и support. Това е отделен budget workstream, дори когато QES още не
е готов.

КЕП production носи специализирания SAM/HSM procurement и значително по-тежкия
QTSP operational/certification разход. Threshold R&D има отделен бюджет и не
трябва да се скрива в нито една production estimate.

Почти всички SAM/QSCD решения са quote-only. Следващите числа са груби
planning ranges, не оферти и не включват всички данъци/обществени поръчки.
Диапазоните се припокриват, не са additive и не разделят надеждно еднократен
CAPEX от годишен OPEX:

| Разход | Работен диапазон |
|---|---:|
| Четири enterprise HSM за два центъра | €100k–€300k |
| SAM software/appliances, production license и support | €150k–€600k |
| Signing cryptographic core и интеграция | €300k–€1.2m |
| Пълен QTSP launch: CA/RA/TSA/OCSP, CAB, facilities, processes, operations | €1m–€5m+ |
| Custom threshold-QSCD R&D и certification | Отделна многогодишна програма; изисква vendor/lab estimate |

HSM обикновено не е основният total-cost driver. По-големият постоянен разход
е:

- 24/7 operations;
- security и PKI specialists;
- CAB и surveillance assessments;
- vulnerability assessments;
- two-DC resilience;
- secure facilities и ceremonies;
- mobile/server release assurance;
- incident handling и liability;
- certificate status и timestamp capacity;
- helpdesk, enrollment и citizen recovery.

Безплатният граждански режим изисква централизирано финансиране и capacity
model, а не per-signature външна услуга.

### 15.1 Mandatory RFI въпроси

Всеки кандидат трябва да предостави отделно:

- exact Article 30 QSCD conformity certificate/decision;
- exact current Article 31 notification и live expiry/revocation status;
- Common Criteria/EUCC certificate и evaluation report, когато са приложими;
- Article 30 certification report и Security Target;
- exact supported HSM model/firmware и SAM version;
- доказателство как нашият wallet AER/device authorization е обвързан към SAD;
- описание дали trusted Authorization Server може сам да издаде валиден SAD;
- live negative test с compromised backend и AS signing key;
- no-bypass architecture до HSM;
- five-year hardware/software roadmap;
- assurance-continuity и recertification process;
- vulnerability notification SLA;
- SBOM, source escrow и audit rights;
- national/unlimited citizen and signature license;
- self-hosted operation без vendor cloud;
- offline operation без external license server;
- HA/DR topology и two-DC support;
- performance и capacity numbers;
- migration plan без загуба на qualified status;
- exit/export plan за certificates, evidence и audit material.

## 16. Verification и go/no-go критерии

### 16.1 Цел A — production УЕП gate

Преди техническите тестове трябва да са одобрени:

- use-case matrix, която маршрутизира процедурите с изискван КЕП само към цел B;
- versioned УЕП Signature Policy/OID, non-qualified certificate profile и
  identity-proofing/issuance policy;
- formally closed `non-qualified TSP / other role` legal classification and
  evidence for every applicable organizational control;
- traceability от всяко условие на чл. 26 към control, test, evidence и legal
  и security reviewer;
- device eligibility policy: Secure Enclave или доказано Android
  `TrustedEnvironment`/StrongBox, без silent software fallback;
- revoke-and-re-enroll recovery и independently detectable parallel issuance;
- independent legal opinion, mobile/security audit и затворени critical/high
  findings;
- поне EU DSS и още един независим/целеви validator interoperability corpus.

Задължителни тестове:

- backend подава един документ на екрана и друг за signing;
- wallet получава само злонамерен precomputed hash;
- PDF shadow/incremental-update, `ByteRange`, active-content, attachment,
  form/DocMDP и renderer/profile mismatch attacks;
- hash algorithm/profile downgrade;
- wrong RP/audience/purpose;
- expired challenge;
- nonce replay;
- reuse на signature в друга transaction;
- stripping или swapping на citizen signature, operator receipt или timestamp;
- cross-document и cross-receipt binding;
- auth-per-sign bypass;
- forged или downgraded Android key attestation;
- Apple App Attest/signing-key binding substitution;
- stale/revoked attestation root, old patch/TCB, passcode/biometric change,
  root/jailbreak, app reinstall и backup/restore clone;
- downgraded/rollback wallet build, wrong app identity, compromised rollout и
  substituted UI/renderer;
- server-only attempt да подпише като citizen;
- compromised operator-receipt key без citizen signature;
- lost-phone revoke/reissue;
- malicious CA parallel certificate;
- recovery without four-eyes;
- transparency omission/equivocation;
- invalid/expired/revoked certificate;
- OCSP/CRL/TSA outage или stale response, clock rollback и validation-time
  model след revocation;
- DER/raw ECDSA encoding, low-S policy и signature-malleability cases;
- PAdES/DSS/Adobe/national validator interoperability.

Transaction evidence bundle трябва да позволява да се възстановят exact signed
PDF/`ByteRange`/hash, citizen signature и certificate, пълният подписан
transaction/AER object и `human_readable_context_hash`, policy/OID/profile
version, RP/purpose/transaction/nonce, wallet build, renderer/PDF parser и
canonicalization version, enrollment/PoP/issuance evidence reference,
attestation/App Attest evidence и версиите на trust inputs, OCSP/CRL response,
timestamp token, operator receipt, validation report/time model и transparency
inclusion/witness proof. Retention profile пази достатъчно evidence за спор,
без в transparency log да публикува документа, raw identity data или
биометрични данни.

Signature Policy фиксира измерими inclusion timeout, witness quorum,
notification/detection SLA и fail behavior при липсващ transparency
commitment. `Low-S` generation/validation semantics също се пиноват и се
проверяват срещу външните PAdES validators.

### 16.2 Цел A — threshold research gate

Освен горните:

- phone-only signing fails;
- server-only signing fails;
- malicious peer messages;
- DKG participant substitution;
- nonce/precomputation reuse;
- crash във всеки protocol round;
- retry и rollback към snapshot;
- concurrent sessions;
- transcript/session mix-up;
- attestation nonce/key mismatch;
- old measurement/firmware;
- debug TEE;
- revoked attestation chain;
- server backup не може да възстанови phone share;
- iCloud/Android backup restore и клониране на MPC share;
- revoke при активни sessions и неизползвани precomputations;
- repeated malicious-abort leakage и global-abort incident response;
- atomic consume на nonce/precomputation при crash и HA failover;
- memory/side-channel review на iOS и Android;
- protocol differential tests срещу независима implementation;
- load, latency, regional failover и total server outage.

Тези тестове не разрешават автоматично production migration. Нужни са нов
Article 26 assurance review, отделен mobile cryptographic audit, operational
SLO доказателства и формално решение, че threshold намалява общия, а не само
server-side риска.

### 16.3 Цел B — production КЕП/remote-QSCD gate

- direct citizen-key HSM sign извън evaluated activation/SAM path трябва да
  fail-не;
- backend-generated SAD без доказано device participation трябва да fail-не;
- native device-proof/SAD path или scoped custom AER-to-SAD path с променен
  DTBS/R трябва да fail-не;
- replay, wrong key, RP, audience, expiry и count трябва да fail-нат;
- enrollment/QES-public-key/activation-key substitution трябва да fail-не;
- old activation key, rebind without qualified RA decision, implicit second
  wallet и recovery with active old sessions трябва да fail-нат;
- missing/stale device proof, auth-per-sign bypass, rooted/jailbroken или
  downgraded wallet трябва да fail-нат според пинования SCA profile;
- compromised AS signing key не трябва да е достатъчен;
- unsupported hardware/firmware/configuration трябва да е blocked;
- за ново подписване service трябва да има приложим active qualified status;
  при validation се проверява статусът към signing time чрез historical
  Trusted List evidence, а по-късно removal не декласифицира автоматично стар
  подпис;
- signing adapter success без independent validator success не стига до user;
- timestamp/revocation/status outage не се превръща в false success;
- CA/RA parallel issuance е logged, notified и independently detectable;
- remote-QSCD/SAM/HSM failover пази exact evaluated mode;
- two-DC partition/failover пази atomic single-use state, fences in-flight
  sessions и не допуска double signing/replay;
- operator/admin role cannot bypass four-eyes и ceremonies.

Минималният QES evidence pack включва:

- live Article 31 product notification; Article 30 certificate/certification
  decision, Security Target/report и exact evaluated
  SAM/HSM/software/firmware configuration;
- signed mapping от нашия deployment manifest/BOM към notified product и
  evaluated configuration, support lifecycle и certified migration plan;
- vendor/lab/CAB confirmation за wallet/SCA-to-SAD boundary и adversarial test,
  че backend + database + API credentials + Authorization Server key не могат
  да активират QES key;
- HSM policy, network/role matrix и доказателство, че direct
  PKCS#11/admin/batch path за citizen keys е технически блокиран;
- CP/CPS, RA/identity procedures, ceremonies, OCSP/CRL, recovery, backup/DR,
  incident, vulnerability и termination evidence;
- CAB conformity report, supervisory decision и active Trusted List status
  преди ново подписване, плюс historical TL evidence за статуса на всяка
  услуга към signing time;
- PAdES fixtures, independent validation reports и fail-closed status/time/TL
  outage tests;
- DPIA, retention/deletion tests и privacy review на evidence/transparency.

За всяка QES transaction се пазят exact DTBS/R и hash, PAdES/algorithm/policy
profile, native wallet/SCA authorization/SAD или scoped AER mapping, SAM
decision и transaction ID, HSM operation/audit correlation, signature и
qualified certificate, OCSP/CRL/time evidence, historical Trusted List
snapshot/reference към signing time, exact wallet/SAM/HSM release/configuration,
operator receipt и independent validation report. Validator резултатът е
`VALID`, `INVALID` или `INDETERMINATE`, не принудително boolean; текущо TL
removal не променя автоматично historical status.

HA/DR design доказва consistent replay store, idempotency, in-flight session
fencing, certified key replication/backup и migration за всяка HSM единица.
Нито failover, нито restore създават втори accepted SAD или signing operation.

### 16.4 Общ two-service go/no-go

Пътеките имат независими release gates: забавяне на QES certification не
блокира УЕП, ако УЕП assurance case е затворен; ранният УЕП launch не разрешава
QES label. И за двете няма production claim, ако:

- точният legal use-case profile не е одобрен;
- приложимият TSP/non-TSP actor/service статус и organizational controls не са
  формално затворени;
- critical/high security finding е отворен;
- recovery може да заобиколи user cryptography;
- certificate/issuance transparency е само в backlog;
- independent validation не е mandatory.

Допълнително няма production label **„УЕП“**:

- ако някое от четирите условия на чл. 26 няма evidence и независим review за
  exact profile;
- ако device/profile може тихо да downgrade-не към software-backed key;
- ако operator receipt/seal е необходим, за да изглежда citizen signature
  валиден.

Няма production label **„КЕП“**:

- ако CAB/certification assumptions са непотвърдени;
- ако AER/SCA-to-SAD/device-participation path е извън evaluated configuration;
- ако server/AS може да фабрикува activation;
- ако за ново подписване exact QSCD configuration, qualified
  certificate/service и active Trusted List status не са потвърдени;
- ако hardware/firmware lifecycle изтича преди планираната експлоатация.

Никоя пътека не се пуска:

- ако UI, validator или evidence schema може да смеси двата резултата;
- ако QES request може тихо да fallback-не към УЕП;
- ако бъдещо одобрение се опитва ретроактивно да промени статуса на вече
  създадени подписи.

## 17. Основни рискове и решения

| Риск | Влияние | Основна мярка |
|---|---|---|
| Backend може да фабрикува SAD | QES без реално user участие | Native wallet/SCA device authorization или explicitly scoped AER mapping, плюс remote-QSCD adversarial test |
| Targeted malicious wallet release | Злоупотреба с device key или фалшиво QES activation | Reproducible/signed builds, release transparency, independent approvals, anti-rollback и incident revoke |
| CA издава паралелен certificate | Threshold/device protection се заобикаля | Issuance transparency, notification, four-eyes, external witnesses |
| MPC share е достъпен в phone memory | Key extraction/runtime abuse | Hardware wrapping, short lifetime, audit; device-key default |
| Nonce/rollback defect | Private-key compromise | Malicious-secure library, monotonic state, crash testing |
| TEE allowlist е контролиран от backend | Fake/old enclave се приема | Independently signed manifest и transparency witnesses |
| Vendor certificate не покрива нашия wallet | Qualified claim отпада | Written scope confirmation и CAB/lab pre-assessment преди contract |
| HSM generation излиза от support | Recertification и outage | Exact five-year roadmap и certified migration clause |
| EU reference code се приема за production | Security/certification gap | Reference-only classification и independent hardening |
| GPL contamination от mpc-lib | Product licensing risk | License review; differential oracle извън distributed artifact |
| Single TEE vendor | National-scale systemic risk | Evaluate AMD first, plan Intel diversity и portable protocol boundary |
| УЕП и КЕП evidence се смесват | Подвеждащ legal claim | Separate policy OIDs, UI labels, validators и evidence schemas |
| Всичко влиза в TOE | Неподдържаема certification boundary | Exact COTS remote-QSCD core; TEE и УЕП MPC research извън първия QES TOE |
| Free service няма устойчив бюджет | Capacity/availability failure | National funding, capacity model и multi-year operations budget |

## 18. Решения, които още не са взети

Следните въпроси трябва да останат explicit, докато няма одобрен DEC/ADR:

1. Операторът ще бъде ли държавно юридическо лице, отделно дружество или друг
   публичен модел?
2. Кои use cases приемат портфейлния УЕП и кои изискват КЕП?
3. Кой е exact УЕП Signature Policy/OID, identity/certificate profile и
   Article 26 reviewer/evidence owner?
4. Има ли изискване за offline УЕП signing?
5. Формализира ли се „един УЕП device = един key = един certificate“ за v1?
6. Кои exact PAdES Baseline, TSA/time и allowed-PDF profiles се пиноват за УЕП
   и КЕП v1?
7. Коя COTS remote-QSCD configuration преминава native
   SCA/SAD/device-participation или изрично scoped AER-mapping test?
8. Кои CA/RA/TSA/validation услуги ще бъдат qualified и кои вътрешни?
9. Какъв е exact certificate/recovery transparency design без personal-data
   leakage?
10. AMD SEV-SNP достатъчен ли е за УЕП MPC research и при какви evidence gates
    би могъл да стане production dependency?
11. Има ли strategic procurement към Cybernetica/SplitKey?
12. Кой certification body, CAB и legal counsel участват в pre-assessment?
13. Какво е дългосрочното финансиране на безплатната услуга?
14. Кога започва custom threshold-QSCD program и какъв е go/no-go budget?
15. Формализира ли се един active QES activation key, как работи secure rebind
    и кога се изисква нов QES key/qualified certificate?
16. Кои QES algorithm/hash profiles се допускат в RFI и production?

## 19. Препоръчани непосредствени действия

Без да променяме още каноничната архитектура:

1. Провеждаме joint workshop с legal, security, PKI, CAB, QSCD certification
   body и КРС.
2. Изготвяме transaction/legal matrix за първите десет use cases.
3. Фиксираме УЕП Signature Policy/OID, non-qualified certificate/CA profile,
   Article 26 assurance matrix и анализ на non-qualified trust-service scope.
4. Изпращаме RFI до Ascertia, Entrust, Cryptomathic и Monet+ за QES v1, а до
   Cybernetica отделен R&D/strategy RFI.
5. Изискваме пряк vendor-supported evaluated wallet/SCA-to-SAD path; custom
   AER mapping се допуска само с писмено lab/CAB scope confirmation и
   adversarial no-fabrication tests.
6. Правим production-oriented УЕП device-signature PoC и отделен research
   2-of-2 P-256 PoC върху еднакъв PAdES/evidence слой.
7. Използваме cb-mpc само в research prototype; Fireblocks като independent
   reference/test oracle след license review.
8. Прототипираме server MPC share в on-prem AMD SEV-SNP и verified
   wallet-to-TEE channel.
9. Проектираме issuance/recovery transparency преди certificate lifecycle.
10. Избираме два COTS финалиста и изпълняваме compromised-backend/AS PoC.
11. След evidence review вземаме формални решения и чак тогава обновяваме
    architecture, requirements, risks, delivery и traceability.

## 20. Работна препоръка за решение

Ако трябва да изберем посока днес:

- **УЕП production:** Secure Enclave или attested Android
  TrustedEnvironment/StrongBox P-256 citizen signature + отделен
  operator-signed receipt + timestamp + Merkle transparency; software-backed
  fallback не получава УЕП claim.
- **УЕП R&D:** истински 2-of-2 ECDSA P-256 с server share в on-prem TEE
  evaluation, започвайки със SEV-SNP, без recoverable phone share.
- **КЕП production:** собствен QTSP + exact Article 30-certified и Article
  31-notified COTS remote-QSCD configuration +
  vendor-supported evaluated wallet/SCA-to-SAD device-participation path;
  custom AER mapping само ако е изрично приет в exact evaluated scope;
  independent validation.
- **TEE:** извън първия QES QSCD TOE; задължително attested за УЕП MPC pilot.
- **Open source:** DSS за formats/validation; cb-mpc като research starting
  point, subject to independent audit; Fireblocks като comparison oracle; EU
  QTSP code като interop reference.
- **Future:** Cybernetica RFI и/или собствен threshold-QSCD certification
  track след стабилен УЕП MPC pilot.

Това минимизира тежкия специализиран хардуер до малък qualified core. При
компромис, ограничен до application backend/API/database и техните роли,
съществуващият УЕП key не може да бъде използван, а QES activation трябва да
остане невъзможно без wallet participation. App-release, CA/RA/recovery и
remote-QSCD/SAM/HSM остават отделни adversary domains. Получаваме предвидим
път към QES, без да се отказваме от future dual-control threshold архитектура
там, където общият риск и цената я оправдават.

## 21. Източници за следващ review

### Право, надзор и сертификация

- [eIDAS, консолидиран текст](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:02014R0910-20241018)
- [CIR 2024/2979](https://eur-lex.europa.eu/eli/reg_impl/2024/2979/oj/eng)
- [CIR 2025/1567](https://eur-lex.europa.eu/eli/reg_impl/2025/1567/oj/eng)
- [CIR 2025/1570, consolidated](https://eur-lex.europa.eu/eli/reg_impl/2025/1570/2025-07-30/eng)
- [CIR 2025/1572](https://eur-lex.europa.eu/eli/reg_impl/2025/1572/oj/eng)
- [CIR 2025/1566](https://eur-lex.europa.eu/eli/reg_impl/2025/1566/oj/eng)
- [CIR 2025/1943](https://eur-lex.europa.eu/eli/reg_impl/2025/1943/oj/eng)
- [CIR 2025/1945](https://eur-lex.europa.eu/eli/reg_impl/2025/1945/oj/eng)
- [CIR 2025/2160](https://eur-lex.europa.eu/eli/reg_impl/2025/2160/oj/eng)
- [CIR 2025/2162](https://eur-lex.europa.eu/eli/reg_impl/2025/2162/oj/eng)
- [CIR 2025/2462](https://eur-lex.europa.eu/eli/reg_impl/2025/2462/oj/eng)
- [CIR 2025/2530](https://eur-lex.europa.eu/eli/reg_impl/2025/2530/oj/eng)
- [CIR 2026/248](https://eur-lex.europa.eu/eli/reg_impl/2026/248/oj/eng)
- [Decision 2016/650](https://eur-lex.europa.eu/eli/dec_impl/2016/650/oj/eng)
- [КРС — електронни удостоверителни услуги](https://crc.bg/bg/rubriki/560/elektronni-udostoveritelni-uslugi)
- [EU QSCD notification dashboard](https://eidas.ec.europa.eu/efda/browse/notification/qscd-sscd)
- [ENISA QSCD state of the art](https://certification.enisa.europa.eu/publications/security-evaluation-and-certification-qualified-electronic-signatureseal-creation-devices_en)
- [ENISA draft EUDI Wallet scheme](https://certification.enisa.europa.eu/publications/draft-candidate-eudiw-scheme-v04614-public-review_en)
- [ETSI TS 119 431-1](https://www.etsi.org/deliver/etsi_ts/119400_119499/11943101/01.03.01_60/ts_11943101v010301p.pdf)
- [ETSI TS 119 432](https://www.etsi.org/deliver/etsi_ts/119400_119499/119432/01.03.01_60/ts_119432v010301p.pdf)

### Mobile hardware и TEE

- [Apple Secure Enclave P-256 signing](https://developer.apple.com/documentation/cryptokit/secureenclave/p256/signing/privatekey)
- [Android Keystore и StrongBox](https://developer.android.com/privacy-and-security/keystore)
- [AWS Nitro concepts](https://docs.aws.amazon.com/enclaves/latest/user/nitro-enclave-concepts.html)
- [AWS Nitro attestation root](https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html)
- [AMD SEV-SNP](https://www.amd.com/en/developer/sev.html)
- [Intel TDX](https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/documentation.html)

### Threshold, EU code и продукти

- [Coinbase cb-mpc](https://github.com/coinbase/cb-mpc)
- [Fireblocks mpc-lib](https://github.com/fireblocks/mpc-lib)
- [RFC 9591 FROST](https://www.rfc-editor.org/rfc/rfc9591.html)
- [Zcash Foundation FROST](https://github.com/ZcashFoundation/frost)
- [EU DSS](https://github.com/esig/dss)
- [EUDI wallet-driven QTSP reference](https://github.com/eu-digital-identity-wallet/eudi-srv-web-walletdriven-rpcentric-signer-qtsp-java)
- [RIA Smart-ID scheme](https://www.ria.ee/sites/default/files/documents/2024-12/Smart-ID-skeemi-kirjeldus-2024.pdf)
- [Smart-ID as QSCD](https://www.smart-id.com/e-service-providers/smart-id-as-a-qscd/)
- [Smart-ID SecureZone certificate](https://www.skidsolutions.eu/wp-content/uploads/2025/03/9803UE.pdf)
- [Smart-ID mobile TSE report](https://www.skidsolutions.eu/wp-content/uploads/2024/11/9266BE.pdf)
- [Cybernetica SplitKey](https://cyber.ee/products/splitkey/)
- [Ascertia certification report](https://www.commoncriteriaportal.org/files/epfiles/cr_adss_sam_702_v1.0_en.pdf)
- [Ascertia Security Target v12](https://www.commoncriteriaportal.org/files/epfiles/st_mnt_adss-sam-v.7.0.2_v12.pdf)
- [Entrust QSCD certificate](https://www.a-sit.at/wp-content/uploads/2026/03/VIG-25-090_QSCD-Certificate_Entrust-Final_sig_HL.pdf)
- [Cryptomathic QSCD certificate](https://www.a-sit.at/wp-content/uploads/2025/12/VIG-25-033_QSCD-Certificate_Cryptomathic_Signer-v48-FP8-Update-1_Finalv2_sig_HL.pdf)
- [Monet+/ProID QSCD certificate](https://www.a-sit.at/wp-content/uploads/2023/01/VIG-21-092_Certificate_QSCD_Monetplus_ProID-SAM-1-0-Update-1_Final_signed.pdf)

## 22. Review бележки

- Всички дати, сертификати и evaluated configurations се re-check-ват преди
  RFI shortlisting и преди contract award.
- Legal section минава през Bulgarian counsel.
- Product classification минава през CAB и QSCD certification body.
- Cryptographic recommendation минава през независим MPC expert.
- TEE recommendation минава през platform/firmware threat review.
- След одобрение материалът се разделя на DEC/ADR, requirements, risks,
  acceptance tests, procurement specification и certification plan.
