# Драфт: две имплементации за УЕП и КЕП

> **Статус:** SUPERSEDED FOR ACTIVE ARCHITECTURE — DESIGN HISTORY ONLY
>
> **Версия:** 0.4
>
> **Snapshot:** 20.07.2026 г.
>
> **Исторически обхват:** първоначална препоръка за един production EUDI
> Wallet с отделни УЕП и КЕП услуги, собствен QTSP и remote QSCD; текущите
> release разрези и gates вече са само в canonical страниците по-долу

[← Работни драфтове](README.md)

> [!WARNING]
> **Неканонична и заменена за active architecture.** Тази страница пази
> design history и не определя текущ release, ownership, qualified status или
> production claim. Каноничните и развиващи се източници са
> [QES и signing architecture](../architecture/qes.md),
> [QTSP architecture](../architecture/qtsp.md) и
> [QTSP implementation plan](../delivery/qtsp-implementation-plan.md).
> При конфликт те и controlled governance/baseline artefacts имат предимство;
> own-QTSP остава future gated target, не V1 dependency.

Този документ пази първоначалната работна препоръка от проведеното проучване.
Тя е заменена за active architecture от staged V1-A/V1-B/V2/V3 модела.
Оставащите open decisions се затварят чрез DEC/ADR и controlled artefacts, не
чрез повторно активиране на текста в този design-history файл.

Това не е правно становище, Security Target, certification verdict или
доказателство, че проектът вече предоставя УЕП, КЕП или сертифициран EUDI
Wallet.

Документът умишлено не съдържа календарни оценки, бюджетни диапазони или
headcount. Реализацията е AI-agent-driven и се управлява чрез последователни
machine-checkable gates. Нормативните дати се поддържат в controlled
compliance/change-watch artefacts, а не като оценка на проекта.

## 1. Финално решение

Изграждаме **един български EUDI Wallet с две отделни подписващи услуги още в
първия production и certification-candidate profile**:

1. **Портфейлен УЕП — AdES/QC**: гражданинът подписва със собствен
   non-exportable P-256 ключ в Secure Enclave или attested Android
   hardware-backed Keystore. Подписът е усъвършенстван електронен подпис,
   базиран на отделно квалифицирано удостоверение QCP-n, без QSCD indication.
2. **Портфейлен КЕП — QES**: квалифицираният signing key е в собствено
   оперирана QTSP инфраструктура върху exact Article 30-certified и Article
   31-notified remote-QSCD configuration. Wallet-ът дава еднократно,
   document-bound криптографско разрешение, което се налага от SAM преди HSM
   signing.

И двете услуги са безплатни за гражданина. Ние оперираме signing
инфраструктурата и qualified services; доставчикът на сертифицираните
SAM/HSM/rQSCD компоненти не предоставя външна per-signature услуга.

### 1.1 Фиксирани продуктови решения

| | Портфейлен УЕП | Портфейлен КЕП |
|---|---|---|
| Правен резултат | AdES по eIDAS чл. 26, базиран на qualified certificate | QES по eIDAS чл. 3(12) и чл. 25(2) |
| Citizen signing key | Един key за един wallet device в mobile secure hardware | Един key в exact certified/notified remote-QSCD configuration |
| Certificate profile | QCP-n, без QSCD indication | QCP-n-qscd |
| User authorization | Fresh OS-mediated biometric/PIN за всяка операция | Отделен activation key и evaluated qesApproval/SAD-to-SAM path |
| Документ | Остава на телефона; server получава само минимално evidence/status traffic | Остава на телефона; QTSP получава DTBS/R hash и authorization data |
| v1 signature format | PAdES-B-LT, ECDSA P-256/SHA-256 | PAdES-B-LT, ECDSA P-256/SHA-256 |
| Server-compromise claim | Backend не може да подпише със съществуващия device key | Backend/AS не може да подпише без fresh wallet authorization |
| Validation | Стандартен PAdES/X.509/OCSP/CRL/TSA validation | Стандартен PAdES/QES/EU Trusted List/OCSP/CRL/TSA validation |
| Recovery | Revoke и ново LoA High enrollment с нов key/certificate | Revoke/reissue/rebind чрез qualified lifecycle; без server-only activation |

УЕП и КЕП не са „слаб“ и „силен“ режим на един ключ. Те имат отделни:

- private keys и certificate policies;
- issuer/signing cryptographic domains;
- enrollment, activation, recovery и revocation lifecycle;
- UI labels и consent actions;
- validation policies и evidence schemas;
- legal claims и assurance dossiers.

Няма silent fallback между тях. QES request никога не завършва като УЕП, а
УЕП резултат никога не се представя като КЕП.

### 1.2 Критичен security invariant

> Компромис, ограничен до wallet application backend, API, database,
> Authorization Server и техните обикновени administrator roles, не позволява
> създаване на валиден нов подпис с вече регистрирания граждански key без
> криптографско участие на wallet-а.

За УЕП това следва от device-held private key. За КЕП то се налага от
SAM/rQSCD, който валидира wallet-originated authorization независимо от
application backend-а.

## 2. Термини

| Термин | Значение в този документ |
|---|---|
| Electronic signature | Общата eIDAS категория |
| УЕП / AdES | Подпис, който покрива четирите условия на eIDAS чл. 26 |
| AdES/QC | УЕП, базиран на qualified certificate, но несъздаден чрез QSCD |
| КЕП / QES | AdES, създаден чрез QSCD и базиран на qualified certificate |
| QTSP | Доставчик с qualified status за конкретните вписани trust services |
| QSCD | Сертифицирана signature-creation device/configuration по Annex II |
| Remote QSCD | QSCD, управлявано дистанционно от QTSP от името на подписващия |
| HSM | Хардуерен модул, който защитава и използва signing keys |
| SAM | Evaluated authorization/policy boundary пред HSM |
| SAD | Signature Activation Data според evaluated remote-signing protocol |
| qesApproval | Wallet-originated, document-bound approval по избрания стандартен/evaluated profile |
| WSCA/WSCD | Wallet secure cryptographic application/device за EUDI wallet critical assets |
| Mobile secure hardware | Apple Secure Enclave или Android hardware-backed Keystore |

SAM не е задължително отделна физическа кутия. Той може да е software
component или appliance, но за КЕП е част от точна evaluated configuration:
version, настройки, HSM binding, protocol, operational guidance и permitted
signing paths.

## 3. Архитектура

~~~mermaid
flowchart LR
    D["PDF документ"] --> W["Wallet: локален WYSIWYS и DTBS/R"]

    W -->|"УЕП"| UA["Fresh biometric/PIN"]
    UA --> MH["Mobile secure hardware"]
    MH --> US["PAdES-B-LT УЕП"]

    W -->|"КЕП"| QA["Signed qesApproval"]
    QA --> SAM["SAM: direct authorization validation"]
    SAM --> RQ["Certified rQSCD/HSM"]
    RQ --> QS["PAdES-B-LT КЕП"]

    US --> V["Independent standards-based validation"]
    QS --> V
~~~

Общите компоненти са:

- document intake и local secure storage;
- hardened PDF parser/renderer;
- WYSIWYS и human-readable context;
- PAdES preparation и assembly;
- trust, timestamp и revocation clients;
- independent validation engine;
- local transaction dashboard;
- privacy, release provenance и evidence tooling.

Signing keys, certificate profiles и activation paths не са общи.

## 4. Портфейлен УЕП

### 4.1 Key и certificate profile

- Wallet-ът генерира ECDSA P-256 key в mobile secure hardware.
- Private key е non-exportable.
- Един wallet device има един отделен УЕП key и един QCP-n certificate.
- Второ устройство получава нов key и certificate.
- Certificate-ът не съдържа QSCD indication и никога не се представя като
  QCP-n-qscd.
- Enrollment включва LoA High identity binding, proof of possession и
  проверка на device/app integrity.
- Няма backup, escrow, migration или server-side recovery на private key.

Qualified certificate подобрява стандартната идентификация и validation, но
не превръща подписа автоматично в КЕП. УЕП продължава самостоятелно да доказва
всички условия на eIDAS чл. 26.

### 4.2 Device eligibility

Production baseline е:

- Android 10/API 29 или по-нов;
- Android key attestation с security level TRUSTED_ENVIRONMENT или STRONGBOX;
- verified boot, одобрена OS/patch/TCB policy и валидни attestation roots;
- iOS 17 или по-нов върху устройство със Secure Enclave;
- App Attest за app-instance integrity, отделно от signing-key proof of
  possession и binding;
- OS-mediated authentication за всяко подписване без grace period;
- anti-rollback и signed release verification.

StrongBox е приемлив и предпочитан hardware security level, но
TRUSTED_ENVIRONMENT покрива минималния Android profile. Software-backed key не
получава УЕП claim.

Устройство, което не покрива сертифицирания profile, не активира production
Wallet Unit или signing capability. Не се предоставя по-слаб скрит режим.
Държавните и частните услуги запазват алтернативни канали извън wallet-а.

### 4.3 Signing flow

1. Wallet-ът получава целия PDF и проверима RP/purpose информация.
2. Документът се пази и обработва локално.
3. Hardened parser проверява PDF structure, incremental updates, attachments,
   active content, forms, DocMDP и ByteRange.
4. Wallet-ът визуализира exact content и ясно показва „Подпиши с УЕП“.
5. Signature creation application формира PAdES signed attributes и exact
   ToBeSigned.
6. Wallet-ът независимо проверява ToBeSigned срещу визуализирания документ.
7. Потребителят извършва fresh biometric/PIN authorization.
8. Mobile secure hardware подписва ToBeSigned.
9. Qualified TSA получава само document/signature hash и връща timestamp.
10. Wallet-ът добавя certificate chain, OCSP/CRL и timestamp evidence и
    сглобява PAdES-B-LT.
11. Независим validator проверява крайния PDF преди success.

Няма operator receipt, custom signature OID или transparency commitment,
необходими за валидността на гражданския подпис.

### 4.4 Article 26 assurance

Assurance dossier доказва:

| eIDAS чл. 26 | Основни доказателства |
|---|---|
| Uniquely linked | LoA High enrollment, one-device-one-key, proof of possession и certificate binding |
| Capable of identifying | QCP-n certificate, verified identity и certificate policy |
| Sole control with high confidence | Non-exportable hardware key, auth-per-sign, attestation, app integrity, no server signing path |
| Detectable document changes | PAdES signed attributes, ByteRange checks, approved algorithms и independent validation |

УЕП няма отделен универсален европейски „сертификат за УЕП“. Нужни са
Article 26 legal mapping, CP/CPS, threat model, mobile security assessment,
format conformance, interoperability evidence и независим legal/security
review.

### 4.5 Residual risk

Компрометиран backend не може да използва съществуващия device key.

Напълно компрометиран телефон обаче може потенциално:

- да предизвика използване на key-а;
- да подмени WYSIWYS UI или document representation;
- да създаде подпис извън нормалния wallet flow;
- да изтрие или манипулира локалната transaction history.

Secure Enclave/TEE защитава key-а и authentication policy, но не доказва
абсолютно човешкото намерение при компрометиран runtime. Това е приетият
residual risk за УЕП и причината КЕП да остане отделната high-assurance услуга.

## 5. Портфейлен КЕП

### 5.1 Собствен QTSP

Проектът предоставя и оперира:

- qualified certificate services за QCP-n и QCP-n-qscd;
- CA/RA и identity-proofing procedures;
- qualified timestamp service;
- OCSP и CRL;
- qualified remote-QSCD management;
- SAM/rQSCD/HSM signing core в отделни fault domains;
- CSC API v2 integration boundary;
- audit, monitoring, incident response, key ceremonies и disaster recovery;
- independent validation.

Wallet Provider и QTSP са отделни accountable service roles с отделни IAM,
cryptographic domains, policies, privileged administration и audit stores.
Данните им не се комбинират за profiling.

Купуваме exact Article 30-certified и Article 31-notified COTS
SAM/rQSCD/HSM configuration. Не разработваме собствен HSM firmware, собствен
QSCD или custom SAM за първата production архитектура.

### 5.2 Enrollment и activation key

- QES enrollment е отделен от Wallet Unit activation и от УЕП enrollment.
- Wallet-ът генерира отделен non-exportable QES activation key.
- УЕП signing key не се използва за QES activation.
- Activation key се bind-ва към конкретния QES key/certificate чрез qualified
  RA и evaluated remote-signing procedure.
- Само един активен binding се приема според lifecycle policy.
- Recovery не може да бъде одобрено единствено от application backend.
- Rebind/recovery оттегля стария binding и изисква ново high-assurance
  identification/authorization.

### 5.3 Signing flow

1. Wallet-ът получава целия документ и RP/purpose context.
2. Документът се проверява, визуализира и хешира локално.
3. Wallet-ът формира exact DTBS/R за PAdES profile.
4. Потребителят избира „Подпиши с КЕП“ и извършва fresh biometric/PIN
   authorization.
5. Wallet-ът създава еднократно qesApproval, което криптографски обвързва:
   - DTBS/R и hash algorithm;
   - QES key и qualified certificate;
   - RP/audience и purpose;
   - transaction ID;
   - nonce и кратка валидност;
   - signature format и policy;
   - permitted signature count.
6. qesApproval се пренася чрез vendor-native evaluated SCA/SAD protocol.
7. SAM валидира wallet signature, binding, nonce, freshness, DTBS/R, key,
   audience, policy и replay state.
8. Само след PASS SAM разрешава една HSM/rQSCD signing operation.
9. HSM връща raw signature, без да разкрива private key.
10. Wallet-ът сглобява PAdES-B-LT.
11. Backend validator проверява signature, qualified certificate, historical
    Trusted List status, revocation, time и format.
12. Wallet-ът независимо проверява PDF wrapper, ByteRange и exact hash.
13. Success се показва само когато и двете проверки са успешни.

Не използваме project-defined AER в enforcement path. Използва се
vendor-supported evaluated qesApproval/SAD flow. Backend-generated bearer
token, OTP или Authorization Server JWT никога не е достатъчен за activation.

### 5.4 Забранени bypass пътища

- direct PKCS#11 signing с citizen QES keys;
- admin или support signing;
- batch signing извън evaluated SAM policy;
- server-generated SAD без wallet proof;
- recovery override, който активира key;
- reuse на authorization за друг hash, key, RP или transaction;
- silent failover към УЕП;
- работа с unsupported HSM firmware/configuration;
- success преди independent final validation.

### 5.5 Security claim

При компромис на application backend, API, database, Authorization Server и
техните обикновени administrative credentials атакуващият не може да създаде
валиден нов КЕП, защото не може да произведе fresh wallet-originated
authorization, което SAM приема.

Отделни trust domains са:

- wallet runtime и mobile secure hardware;
- app release/signing pipeline;
- CA/RA и recovery;
- SAM/rQSCD/HSM;
- privileged QTSP operations;
- device/platform supply chain.

Компромис на wallet runtime може да злоупотреби с user authorization path, но
всяка QES операция остава в независим SAM/HSM audit. Компромис или collusion
вътре в SAM/rQSCD/HSM boundary е core security failure и води до suspension,
incident response и applicable revocation.

## 6. Формат, validation и revocation

### 6.1 Един v1 format

И двете услуги създават PAdES-B-LT с:

- ECDSA P-256 и SHA-256;
- deterministic и versioned PDF preparation rules;
- qualified timestamp;
- embedded certificate chain;
- embedded OCSP/CRL evidence;
- exact signature policy/profile identifier от приложимия standard profile;
- independent final validation report.

PAdES-B-T е междинно състояние по време на assembly, не крайният production
output. PAdES-B-LTA и qualified preservation са отделен lifecycle/service
извън този v1 signing scope.

### 6.2 Стандартна validation инфраструктура

Получателят не зависи от wallet API, custom receipt или project validator.
Подписите се проверяват чрез стандартните:

- PDF/PAdES signature validation;
- X.509 path validation;
- OCSP и CRL;
- trusted time;
- EU Trusted List и historical service status за КЕП;
- qualified-certificate semantics.

Server validator и wallet validator са отделни implementation boundaries.
Резултатът е VALID, INVALID или INDETERMINATE; outage или stale status никога
не се превръща във false success.

### 6.3 Оттегляне

При загубено или компрометирано устройство:

1. Потребителят използва независим канал за authentication и revocation.
2. Wallet Unit attestation и засегнатите certificates/bindings се оттеглят.
3. Status се публикува чрез приложимите privacy-preserving wallet mechanisms
   и стандартни OCSP/CRL услуги.
4. Новото устройство преминава ново LoA High enrollment.
5. Генерират се нови keys и certificates.

Оттеглянето не изтрива подписи и не действа със задна дата. Validator-ът
оценява certificate/service status към доказаното signing time. PAdES-LT
вгражда evidence, за да не се разчита на бъдеща достъпност на всеки endpoint.

## 7. Privacy, traceability и transparency

### 7.1 Local-first wallet

Само на устройството остават:

- PID и EAA credentials;
- wallet private keys;
- УЕП private key и QES activation key;
- local pseudonyms;
- transaction history;
- документите за подписване.

Централно не се съхраняват:

- кой гражданин пред коя RP какво е представил;
- full credentials или attribute values след issuance;
- stable cross-RP subject identifier;
- document archive;
- consent payload history;
- raw analytics, session replay или device fingerprinting;
- ЕГН или негов hash в публичен log.

Wallet presentation telemetry и QTSP signing audit са логически и
operationally разделени и не се join-ват.

### 7.2 Transaction logs

Wallet instance пази криптиран локален журнал на успешните и неуспешните
wallet transactions, включително signing. Той съдържа само нормативно и
функционално необходимите metadata и не пази биометрични данни.

Provider access до local history се предоставя само когато е необходим за
wallet service и след explicit prior user consent. Support export е
user-initiated, ограничен и auditable.

QES неизбежно има protected QTSP audit. Минималният record съдържа:

- key/certificate reference;
- DTBS/R hash;
- transaction correlation;
- authorization и SAM decision reference;
- signing time и outcome;
- HSM operation reference;
- validation/status evidence.

Документът и credential-presentation history не се пазят в QTSP audit.

### 7.3 Публична прозрачност

Публикуваме:

- wallet application source code;
- нашия custom backend и integration code;
- signed releases и source-to-binary provenance;
- SBOM;
- threat model, data-flow map и architecture decisions;
- security advisories;
- conformance results и independent audit summaries;
- public certification report.

Не изграждаме public identity/signature ledger, per-transaction blockchain или
собствен witness network. Прозрачността е за системата и release-ите, не за
поведението на гражданите.

## 8. Общ EUDI Wallet certification scope

Първият certification-candidate profile включва едновременно:

- Android и iOS wallet;
- LoA High onboarding;
- PID issuance, binding, lifecycle и revocation;
- WUA/WIA/KA и WSCA/WSCD;
- online, proximity и приложимия offline presentation;
- RP registration, authentication и purpose/attribute checking;
- selective disclosure;
- wallet-to-wallet capability;
- local encrypted pseudonyms;
- local transaction dashboard;
- portability и GDPR actions;
- trust, status и incident mechanisms;
- УЕП и КЕП capabilities;
- accessibility;
- software/update supply-chain controls;
- privacy и operational processes.

Wallet source code и custom project code са open source. Proprietary
SAM/HSM/rQSCD internals, production secrets и live topology не се публикуват.

## 9. Assurance и сертификация

### 9.1 Отделни assessment domains

| Domain | Задължителен резултат |
|---|---|
| EUDI Wallet | Certification на wallet solution и underlying eID scheme по national scheme и CAB assessment |
| QTSP | Conformity assessment и qualified status за всяка qualified certificate, timestamp и remote-QSCD-management service |
| Remote QSCD | Article 30 certification и Article 31 notification на exact product/configuration |
| УЕП | Article 26 assurance dossier и независим legal/security/interop review |
| Българска държава | Предоставяне, mandate или recognition и приложимото EU notification |

Wallet certification не заменя QTSP qualification. QSCD component certificate
не заменя wallet certification. Qualified certificate не превръща
device-held УЕП в КЕП.

### 9.2 Exact configuration rule

Кандидатът за SAM/rQSCD/HSM се приема само ако предостави:

- валиден Article 30 certificate и Article 31 notification;
- exact hardware, firmware, software и configuration identifiers;
- Security Target/certification report и operational guidance;
- evaluated SAM-to-HSM binding;
- evaluated wallet/SCA-to-SAD authorization path;
- доказателство, че citizen key няма direct admin/PKCS#11/batch path;
- lifecycle, support, patch и certified migration process;
- възможност за independent adversarial testing;
- съвместимост с избрания CSC/PAdES/algorithm profile.

Това е binary procurement gate, а не архитектурен избор между различни
security модели.

### 9.3 Външни институционални prerequisites

Проектът не може сам да се обяви за EUDI Wallet, QTSP или QES provider.
Необходими са:

- български scheme owner и приложима national certification scheme;
- определен и акредитиран CAB;
- определени Wallet Provider, PID Provider, registrar и supervisory roles;
- КРС qualified-status и Trusted List procedures;
- state provision, mandate или recognition;
- европейско notification/publication след certification.

Тези prerequisites не променят избраната архитектура, но са задължителни за
legal production claims.

## 10. AI-agent-driven изпълнение

Реализацията следва
[agent-driven execution модела](agent-implementation-and-automation-plan.md):
един manager, отделни worker/reviewer worktrees и Markdown/Git като durable
state и recovery boundary.

AI агентите изпълняват:

- requirement decomposition и traceability;
- architecture и interface specifications;
- mobile, backend и infrastructure implementation;
- test fixtures, fuzzing и adversarial tests;
- compliance/evidence generation;
- documentation и change impact analysis;
- remediation на review и assessment findings.

Човешко решение остава задължително само когато е нужна формална власт,
независима оценка или физическа отговорност:

- scheme owner и product accountability;
- legal approval и независимо DPO становище;
- CAB, certification body и КРС decisions;
- приемане на exact certified components;
- key ceremonies и privileged role assignment;
- production incident и suspension authority.

### 10.1 Последователни gates

| Gate | PASS резултат |
|---|---|
| G0 — Governance | Приет DEC/ADR, actor map, owners, certification profile и exact TOE |
| G1 — Contracts | Пиновани legal, protocol, cryptographic, privacy и data-flow contracts |
| G2 — Components | Приета device matrix и exact certified/notified SAM/rQSCD/HSM configuration |
| G3 — Adversarial PoC | УЕП device signing и QES wallet-to-SAM tests доказват security invariants |
| G4 — Implementation | Всички controlled capabilities са имплементирани без silent fallback |
| G5 — Verification | Conformance, interop, security, privacy, recovery, DR и supply-chain suites са PASS |
| G6 — Independent evidence | Няма open Critical/High findings; CAB/QTSP/QSCD evidence pack е complete |
| G7 — Production activation | Всички legal labels, statuses, certificates, notifications и operational controls са активни |

Никой gate не се затваря с narrative assertion. PASS се основава на
machine-readable test results, signed evidence, independent review или
формално authority decision според вида на изискването.

## 11. Mandatory acceptance criteria

### 11.1 УЕП

- device key е non-exportable и hardware-backed;
- software-backed downgrade е невъзможен;
- one-device-one-key-one-certificate lifecycle е доказан;
- exact document/ByteRange/ToBeSigned binding е доказан;
- fresh authentication се изисква за всяка signature;
- backend-only signing attempt fail-ва;
- malicious PDF/parser/renderer cases fail-ват;
- invalid, stale или revoked certificate/status не дава success;
- lost-device revoke/re-enroll flow е доказан;
- резултатът се валидира от EU DSS, Adobe и още един независим validator;
- всяко условие на Article 26 има control, test, evidence и reviewer.

### 11.2 КЕП

- citizen key никога не напуска rQSCD/HSM;
- direct PKCS#11/admin/batch signing fail-ва;
- backend/AS-generated authorization без wallet participation fail-ва;
- replay, wrong hash, wrong key, wrong RP, expired approval и count mismatch
  fail-ват;
- SAM проверява wallet-originated qesApproval по evaluated path;
- unsupported configuration или firmware е blocked;
- independent validator е mandatory;
- qualified certificate, QSCD notification, service status, revocation и time
  са валидни;
- failover не допуска replay, double signing или bypass;
- recovery не активира key без high-assurance rebind;
- full application-backend compromise test не може да произведе QES.

### 11.3 Общи

- UI и evidence не могат да смесят УЕП и КЕП;
- QES никога не fallback-ва към УЕП;
- няма Critical/High security finding;
- няма централен presentation graph или document archive;
- logs не съдържат raw credentials, documents или biometric data;
- signed releases, SBOM, provenance, update verification и rollback
  protection са доказани;
- wallet, certificate и service revocation са standards-based и fail-closed;
- incident, suspension, recovery и disaster-recovery exercises са PASS;
- accessibility и алтернативният non-wallet service channel са проверени.

## 12. Изрично изключени механизми

Не влизат в production baseline:

- MPC или threshold citizen signing;
- Coinbase cb-mpc или Fireblocks mpc-lib в signing path;
- server TEE като trust anchor или certification dependency;
- УЕП signature като prerequisite за QES activation;
- reuse на УЕП key като QES activation key;
- собствен HSM firmware, QSCD или SAM;
- project-defined AER в QES enforcement path;
- operator receipt, нужен за валидността на citizen signature;
- custom certificate/transaction OID, нужен на recipient validator;
- public blockchain, identity/signature ledger или per-transaction Merkle log;
- central document archive;
- private-key backup или escrow;
- software-key fallback;
- custom validator/API, от който recipient зависи.

Smart-ID/SplitKey остава полезен precedent за distributed signing, но е
самостоятелно оценен trust-service product, не reusable certification или
drop-in implementation за този проект.

## 13. Текуща repository реалност

Към snapshot-а:

- този документ е concrete recommendation, но не е canonical DEC/ADR;
- [QES архитектурата](../architecture/qes.md) все още описва integration с
  existing/external QTSP и трябва да бъде синхронизирана след приемане;
- [conformance profile](../../baseline/conformance-profile.md) е PENDING и
  NOT_ASSESSED;
- [gap assessment](../compliance/gap-assessment.md) не отчита product
  implementation или certification evidence;
- controlled requirements, risks, capabilities и acceptance tests още не
  активират двете production signing услуги.

До canonical adoption документът не разрешава production claims или реални
identity/signing integrations.

## 14. Promotion към canonical документация

След formal adoption промяната се пренася атомарно:

1. DEC/ADR фиксира двете services и изключените механизми.
2. Architecture документите се синхронизират към собствен QTSP и standard
   qesApproval/SAD-to-SAM enforcement.
3. Release profile включва едновременно УЕП и КЕП.
4. Requirements и risks получават отделни УЕП/КЕП controls.
5. Acceptance criteria от раздел 11 стават machine-checkable scenarios.
6. Conformance profile пинова exact standards, algorithms, device policy и
   certification scope.
7. Evidence структурата разделя wallet, УЕП, QTSP и QSCD dossiers.
8. Старите AER, receipt, Merkle, MPC и server-TEE dependencies се премахват
   от canonical contracts.

## 15. Източници за review

### Право, EUDI Wallet и сертификация

- [eIDAS, консолидиран текст](https://eur-lex.europa.eu/eli/reg/2014/910/2024-10-18/eng)
- [CIR 2024/2979 — core wallet functions](https://eur-lex.europa.eu/eli/reg_impl/2024/2979/oj/eng)
- [CIR 2024/2981 — wallet certification](https://eur-lex.europa.eu/eli/reg_impl/2024/2981/oj/eng)
- [CIR 2024/2982 — protocols and interfaces](https://eur-lex.europa.eu/eli/reg_impl/2024/2982/oj/eng)
- [CIR 2025/849 — certified-wallet notification](https://eur-lex.europa.eu/eli/reg_impl/2025/849/oj/eng)
- [CIR 2025/1567 — qualified remote-QSCD management](https://eur-lex.europa.eu/eli/reg_impl/2025/1567/oj/eng)
- [CIR 2025/1570 — QSCD notification](https://eur-lex.europa.eu/eli/reg_impl/2025/1570/2025-07-30/eng)
- [CIR 2025/1943 — qualified certificates](https://eur-lex.europa.eu/eli/reg_impl/2025/1943/oj/eng)
- [CIR 2025/1945 — signature validation](https://eur-lex.europa.eu/eli/reg_impl/2025/1945/oj/eng)
- [CIR 2025/2162 — QTSP conformity assessment](https://eur-lex.europa.eu/eli/reg_impl/2025/2162/oj/eng)
- [КРС — електронни удостоверителни услуги](https://crc.bg/bg/rubriki/560/elektronni-udostoveritelni-uslugi)
- [КРС — Trusted List](https://crc.bg/bg/statii/1653/doveritelen-spisyk-trusted-list)
- [EU QSCD notification dashboard](https://eidas.ec.europa.eu/efda/browse/notification/qscd-sscd)
- [Български проект на закон за EUDI Wallet](https://www.strategy.bg/bg/public-consultations/12172)

### Standards и implementation references

- [ETSI TS 119 431-1](https://www.etsi.org/deliver/etsi_ts/119400_119499/11943101/01.03.01_60/ts_11943101v010301p.pdf)
- [ETSI TS 119 432](https://www.etsi.org/deliver/etsi_ts/119400_119499/119432/01.03.01_60/ts_119432v010301p.pdf)
- [Cloud Signature Consortium API](https://cloudsignatureconsortium.org/resources/download-api-specifications/)
- [EU Digital Signature Services](https://github.com/esig/dss)
- [EUDI wallet-driven QTSP reference](https://github.com/eu-digital-identity-wallet/eudi-srv-web-walletdriven-rpcentric-signer-qtsp-java)
- [Apple Secure Enclave P-256 signing](https://developer.apple.com/documentation/cryptokit/secureenclave/p256/signing/privatekey)
- [Android Keystore и StrongBox](https://developer.android.com/privacy-and-security/keystore)

## 16. Review граници

- Legal и use-case claims се одобряват от Bulgarian counsel.
- Wallet certification profile и TOE се одобряват от scheme owner и CAB.
- QTSP/QSCD claims се одобряват от съответните CAB, certification body и КРС.
- Cryptographic и mobile-security профилът се проверява независимо.
- Exact certificates, notifications, standards и product configurations се
  re-check-ват преди controlled adoption и production activation.
- Промяна на фиксирано решение изисква нов DEC/ADR и impact analysis; не се
  въвежда чрез implementation shortcut.
