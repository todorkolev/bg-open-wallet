# Електронно подписване, КЕП, seal граница и preservation

[← Потоци](journeys.md) · [Архитектура](README.md) · [Wiki начало](../README.md) · [Интерфейси](interfaces.md)

Тук е каноничният architecture profile за портфейлно подписване: active
synthetic device-signing път без правна квалификация, бъдещ device-held AdES
candidate, natural-person QES и ясно отделената граница към qualified
seal/preservation. Визуалните user flows остават в
[потоците](journeys.md#qualified-electronic-signature), а точните
нормативни и protocol pins се управляват от
[controlled baseline](../../baseline/conformance-profile.md).

Target секциите не декларират, че УЕП, QES или собствен QTSP са активни.
Active synthetic route е изрично отделен от тези legal categories.
Съществуващите controlled IDs и
[signing release-profile overlay](release-profiles.md#signing-release-profile-overlay)
остава authoritative за scope и claims. Release
labels по-долу описват signing-specific dependency order; те не enable-ват
capability, не затварят Q-11/Q-18/Q-20 и не създават production или qualified
claim.

<a id="signing-release-slices"></a>

## TARGET и release разрези

**TARGET** е един Wallet с два type-separated signing paths:

- future device-held AdES candidate с отделен non-exportable key; target AdES/QC вариантът
  използва QCP-n certificate от изрично одобрен qualified-certificate issuer;
- QES с отделен qualified key в remote QSCD и wallet-originated authorization,
  което се налага от evaluated SAM path преди signing.

Keys, certificate policies, enrollment, authorization, recovery, UI labels,
validation policies и evidence не се reuse-ват между device signing и QES. QES
request не fallback-ва към synthetic/lower-assurance signing и никой
non-qualified result не се представя като qualified signature или AdES.
Full target включва собствен, организационно отделен QTSP по
[own-QTSP target архитектурата](qtsp.md), но първите release разрези не зависят
от изграждането или qualification-а му.

| Label | Signing scope | Задължителна граница и claim |
|---|---|---|
| **V1-A — `SYNTHETIC_SIGNING_ONLY`** | Само `synthetic-device-signing-v1`; всички external-QES/AdES/QC adapters, credentials и entry points са executable-disabled. Certificate lifecycle е изцяло в isolated `synthetic-signing-ca-v1` по `CTR-044`. | Само `SYNTHETIC TEST` PAdES Baseline B-B mechanics result. Няма УЕП/AdES, QC/QCP-n, QES, legal-effect, qualified-service, certification или production claim. |
| **V1-B — `EXTERNAL_QES`** | Бъдещ V1-A extension с QES през provider-neutral boundary, активиран само при поне двама независимо допуснати външни QTSP/rQSCD providers и изричен неутрален избор от потребителя. | Нужни са Q-11/Q-18/Q-20, еднакви admission criteria, qualified status за всеки provider, entitlement и contractually testable evaluated SAD/SAM enforcement. Няма privileged/preselected provider, automatic switching или QES-to-synthetic/lower-assurance downgrade. Sandbox result не е production evidence. |
| **V2 — `OWN_QTSP_CANDIDATE`** | Wallet се свързва към project-operated QTSP candidate с отделни CA/RA, status, TSA и signing domains и exact candidate SAM/rQSCD/HSM configuration. | Certification/qualification candidate; не твърди qualified production service, notification или Trusted List status. |
| **V3 — `OWN_QTSP_PRODUCTION`** | V2 плюс получени applicable conformity, certification, qualification, notification и operational approvals. | Production activation е разрешено само за exact assessed configuration и реално активните qualified-service statuses. |

### Точен synthetic device-signing profile

За `SYNTHETIC_E2E_V1` `V1-A` не е само етикет „без QES“. Активният
technical slice е `synthetic-device-signing-v1` със следните immutable
semantics:

- потребителят преглежда и подписва generated synthetic PDF;
- output е PAdES Baseline B-B с ECDSA P-256/SHA-256;
- signed manifest избира точно една от две несмесваеми lanes и runtime fallback
  между тях е забранен. Physical-device lane използва отделен от
  PID/WIA/KA/QES keys hardware-backed non-exportable key и fresh OS-mediated
  user authentication за всяка операция; това е само physical-device test
  evidence. Synthetic-adapter lane използва opaque test-key handle, който е
  non-exportable through the contract, и deterministic fresh test authorization;
  той носи `assurance_claim: NONE` и production admission винаги го отхвърля;
- certificate-ът е 30-дневен synthetic non-qualified X.509 от
  `synthetic-signing-ca-v1` по `CTR-044`; test root-ът е забранен в production
  artefact. Wallet-ът подписва fresh-key PKCS#10 CSR и еднократен 256-bit
  challenge с TTL 5 минути чрез exact `bgow-project-wire-v1` target-key compact
  JWS, bound към domain, `profile_id`, raw-DER `csr_sha256`, `request_id`,
  `run_id` и exact `certificate_challenge`. Replay state се пази
  24 часа; exact same binding връща същия idempotent result, а conflicting
  binding се отхвърля. Wallet-ът проверява returned SPKI, identity-free subject,
  random 128-bit serial, `digitalSignature`-only KeyUsage, липса на QCStatements
  и validity ≤30 дни;
- renewal при ≤7 оставащи дни използва fresh key/CSR. Terminal unit или explicit
  test action revoke-ва leaf-а; signed CRL v2 се публикува до 15 минути с
  `nextUpdate` ≤60 минути. Revoked status е `INVALID`, stale/unknown е
  `INDETERMINATE`, а teardown revoke-ва/purge-ва test hierarchy;
- преди success final PDF/signature/certificate минават typed validation.
  При server-assisted test document-ът е encrypted, no-backup и се изтрива
  до 15 минути; няма report storage по подразбиране;
- timestamp, QCP-n/QC, QES, qualified-service, Article 26/legal-effect и
  production claims са забранени.

Този profile доказва единствено signing mechanics, key separation, WYSIWYS и
failure behavior. Той не обявява резултата за УЕП/AdES или за подпис с правен
ефект; такъв claim
изисква нов exact legal/security/certificate/interoperability profile.

V1-A е default release scope, не transaction fallback. Ако външен provider не
покрие V1-B gate-овете, release-ът остава V1-A; вече започната QES операция
никога не се преобразува в synthetic или lower-assurance signing.

Бъдещ external issuer dependency за отделен, неактивен device-AdES/QC profile е ограничена до
издаване/lifecycle на QCP-n, status и евентуален timestamp profile. Тя не дава
на issuer-а remote signing key и не активира QES/SAM/rQSCD path. Ако такъв
issuer не е договорен и independently validated, AdES/QC profile-ът остава
disabled. Този future profile не е вариант или sub-profile на V1-A; active
V1-A остава само synthetic PAdES mechanics без УЕП/AdES claim.

## Бъдещ портфейлен AdES/УЕП candidate (target AdES/QC)

УЕП path-ът е архитектурно отделен от QES:

- wallet генерира отделен ECDSA candidate key в одобреното mobile secure
  hardware; private key е non-exportable и няма server-side recovery;
- след отделна future device-AdES/QC activation одобрен certificate issuer —
  external QTSP или own QTSP само във V3 — издава QCP-n certificate, който не
  съдържа QSCD indication и не се представя като QCP-n-qscd; тази activation не
  променя и не разширява V1-A;
- exact document, ByteRange и ToBeSigned се формират и проверяват локално;
- всяка операция изисква fresh OS-mediated user authentication;
- success се показва само след standard signature/certificate/status/time и
  final-document validation;
- software-key downgrade, silent QES fallback и reuse на УЕП key като QES
  activation key са забранени.

Qualified certificate сам по себе си не превръща този path в QES. Без такъв
certificate не се използва AdES/QC label. Article 26 mapping, device
eligibility, certificate policy, platform-specific assurance и independent
legal/security review остават gates преди УЕП claim. Ако документът
по profile остава само на device, full PDF/ByteRange validation също остава на
device; `SVC-VAL` не получава мълчаливо document upload. Всеки разрешен
transient server-validation mode изисква отделен reviewed data/retention
contract.

## QES transaction invariant

Production QES authorization се определя от exact provider/evaluated profile,
не от project-defined token name. Wallet-ът създава еднократно,
document-bound authorization върху DTBS/R, key/certificate, audience, purpose,
nonce, validity, policy и permitted signature count. Provider-supported
SAD/SCAL mapping пренася тези semantics, а SAM ги валидира непосредствено преди
една rQSCD/HSM operation. Bearer token, OTP или application-backend JWT сам по
себе си никога не е достатъчен.

```mermaid
sequenceDiagram
    participant U as User
    participant W as Wallet
    participant A as Provider-neutral boundary
    participant Q as External or own QTSP / SAM / rQSCD
    participant V as Validation service
    U->>W: Explicit signing action
    W->>U: WYSIWYS context
    U->>W: Authorize transaction
    W->>W: Bind one-time provider-profile authorization
    W->>A: DTBS/R + evaluated SAD inputs
    A->>Q: Contract-profile authorization for direct SAM enforcement
    Q-->>A: Signature + optional assurance receipt
    A-->>W: Standard signature result + optional evidence
    W->>V: Mandatory independent standard validation
    V-->>W: Machine-readable signature validation report
    alt Signature, certificate, service status and time validate
        W-->>U: Confirm successful QES
    else Any final validation check fails
        W-->>U: Failure; no QES success result
    end
```

QES success не се връща към RP/user и не се записва като successful,
докато отделният validation boundary не потвърди signature, certificate
chain и qualified-service status, revocation/time, timestamp и format/profile.
Custom receipt, AER или project evidence не е условие за стандартната валидност
или legal effect на signature-а и не се подава като mandatory input към
standard validator. Optional authorization/audit evidence се проверява в
отделен assurance result по [Q-20](../governance/decision-register.md#q-20),
без да преобразува standard validation outcome. Този validator
не е signing adapter-ът и връща доклад по
[SRV-011](../requirements/services.md#srv-011); exact pass/fail outcome е
[ACC-009](../requirements/acceptance-criteria.md#acc-009).

## Бъдещ път при отделно активиран QES profile

При active V1-A QES path-ът е disabled и има negative/gate evidence за
липса на QES или own-QTSP/own-qualified-service claim. Device-AdES/QC/QCP-n
също е отделен future profile и не е част от V1-A.
Бъдещото V1-B е **remote QES чрез изрично избран от потребителя
съществуващ QTSP/rQSCD**, интегриран през CSC API v2 и приложим
ETSI/provider profile. Provider catalog-ът има поне два independently
accepted profiles преди activation.
Портфейлът не генерира и не държи квалифицирания signing key; той осигурява user
authentication, intent confirmation и exact transaction authorization.

V2/V3 запазват същия wallet-facing semantic contract, но provider boundary
сочи към project-operated QTSP от [целевата архитектура](qtsp.md). Смяната на
operator-а не разрешава reuse на credentials, enrollment state или
authorization между external и own-QTSP profiles.

Production EUDI Wallet за физически лица трябва да предоставя възможност за QES
по подразбиране и безплатно. Държавата членка може да определи пропорционално
ограничение за безплатната употреба до непрофесионални цели. Q-11/Q-13 определят
funding, entitlement и евентуалната граница; те не отменят production
задължението. При избран технически QES pilot sandbox/pre-production endpoint е
допустим само като ясно означена integration evidence; той не е evidence за
изпълнено production entitlement или qualified production service.

QES enrollment:

- е отделен от wallet activation;
- започва само след изрично действие на потребителя;
- показва QTSP, условия, certificate lifecycle и приложимия free-QES entitlement;
- не се повтаря автоматично при всяко ново wallet device;
- има отделни suspend/revoke/re-enroll процеси.

## Qualified seal не е QES alias

Qualified electronic seal е conditional legal-entity flow по `WAL-035` и
`J-25`, не преименуван подпис на holder-а. Wallet Unit остава на natural person
и изисква отделно проверими represented legal entity, representative capacity,
mandate, qualified-seal credential/certificate, provider/service status,
DTBS/R-bound authorisation и independent validation. Holder QES credential/key
никога не се reuse-ва като seal credential/key. Текущият `CTR-012` покрива
typed V1-B external path през `ADP-QTSP`/`EXT-QTSP`; V2/V3 не го наследяват
мълчаливо и изискват отделно controlled contract allocation. Във всеки path
profile, credential role, legal effect, errors и evidence са разделени.

Long-term qualified preservation е отделен conditional external service по
`SRV-032`, `J-26` и `CTR-041`. Той започва само след успешна independent
signature/seal validation и одобрена lawful-basis/retention policy, поддържа
renewal/status/verifiable export и не превръща `OPS-EVIDENCE` в qualified trust
service или общ document archive.

## Multi-QTSP модел

Active V1-A не излага external-QES provider catalog, enrollment или
signing entry point. Бъдещото V1-B използва capability-driven provider
catalog и не hardcode-ва provider в wallet business logic. V2/V3 регистрират
own-QTSP profile през същата typed wallet-facing boundary, но това не
превръща own-QTSP trust domain в external adapter или автоматичен failover
target. Каталогът съдържа:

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

За V1-B activation трябват поне два реални provider endpoints,
покрили еднакви admission, contract, trust-status и conformance gates.
Simulator-ът е допълнителен тестов target, но не се брои като втори
provider. Wallet-ът показва неутрален изричен избор без privileged,
sponsored или preselected provider. External provider failover изисква
отделно enrollment, certificate/lifecycle и legal profile; network retry никога
не сменя provider или key мълчаливо и не downgrade-ва QES към synthetic,
lower-assurance или отделен device-AdES path.
Production profile изисква договорно решение по Q-11 и Q-18.

## Силен SCAL2 профил

Production инвариантът е evaluated provider SAD/SCAL authorization, което се
проверява от SAM, а не наличието на project-defined AER. Профилът трябва да
обвързва най-малко:

```text
profile/version
wallet or activation-key binding (opaque)
qualified key/certificate reference
DTBS/R hash + hash algorithm
signature format/profile
transaction nonce
QTSP and endpoint audience
human-readable context hash
created_at / expires_at
user-authentication method class
wallet/app version and policy version
permitted signature count
optional profile-approved device-attestation reference
```

Provider/evaluated authorization:

- използва profile-approved proof от non-exportable activation key;
- е еднократно, audience-bound и краткоживеещо;
- се проверява локално преди request-а и от SAM/authorization component преди
  HSM signing по одобрен contract и pinned profile;
- се hash-bind-ва към signature transaction evidence;
- не съдържа document content или излишни personal attributes;
- не може да бъде заменено от bearer access token, backend assertion или
  reusable session authorization.

**Authorization Evidence Record (AER)** остава legacy/project evidence
кандидат до `DEC-020`. То може да служи за synthetic fixtures, dispute/audit
evidence или mapping experiment, но не е самостоятелен production activation
mechanism, не замества SAD и не доказва SAM enforcement. Production profile не
може да изисква recipient, standard validator или QTSP да разбира custom AER.
`DEC-020` може да приеме exact standard/provider representation за отделни
audit/interoperability цели, но custom AER никога не е activation,
recipient-validation или signature-validity prerequisite.

## Влагане на authorization evidence

До `DEC-020` се оценяват два legacy/evidence representation режима, без да се
приписва production enforcement:

1. **Standard-profile embedding** — authorization evidence или негов
   hash/reference се включва само ако exact standard/provider profile е
   пинован, независимите валидатори го разбират и baseline format не се нарушава.
2. **Detached evidence package** — legacy AER, provider receipt, timestamp и
   signature hash могат да се пакетират като project evidence object за audit и
   тестове, без recipient dependency.

Текущият selection/default между тези режими и enablement състоянието се
поддържат само в [Q-20](../governance/decision-register.md#q-20). Representation не доказва provider
enforcement; production gate-ът се поддържа само в
[Q-18](../governance/decision-register.md#q-18), а проверимите резултати са
[ACC-009](../requirements/acceptance-criteria.md#acc-009) и
[ACC-010](../requirements/acceptance-criteria.md#acc-010). Тези IDs управляват
evaluated authorization и optional legacy evidence; те не разрешават custom
AER като production activation или validity path.

## Формати и validation longevity

Активният non-production ред е exact `synthetic-device-signing-v1`: generated
PDF → PAdES Baseline B-B, без timestamp или legal/AdES/QES claim. Няма одобрен
production signing profile. Future candidate matrix:

| Вход | Резултат при подписване | Long-term upgrade |
|---|---|---|
| PDF | candidate PAdES Baseline B-T | mandatory format family; exact profile/test approval pending; `SVC-VAL`/preservation service може да надгради до B-LT/B-LTA |
| XML | `DISABLED`; XAdES candidate | enable само след одобрен use case, exact profile и conformance tests |
| произволни бинарни данни | `DISABLED`; CAdES/ASiC candidate | enable само след одобрен use case, exact profile и conformance tests |

Не се обещава автоматично LTA за всяко подписване. LT/LTA изисква validation
material, timestamps и preservation policy; това е отделна услуга/операция.
Нито един candidate формат не се активира от implementation agent, преди
[conformance profile](../../baseline/conformance-profile.md) да бъде одобрен.

## WYSIWYS и user intent

Преди activation wallet показва:

- име/тип на документа или транзакцията;
- източник/RP;
- ясен human-readable summary;
- hash/identifier и размер;
- signature type/legal effect и certificate issuer/QTSP, когато е приложимо;
- signature format;
- правно предупреждение;
- expiry на authorization challenge.

За machine-generated XML или непрегледаем payload wallet трябва да покаже
canonical rendering или да откаже „подпис на сляпо“, освен ако user flow
изрично е класифициран и одобрен.

## Модел „злонамерен сървър“

| Способност | Контрол | Остатъчен риск |
|---|---|---|
| подпис без user authorization | evaluated wallet authorization + direct SAM enforcement + HSM policy + protected audit | compromised device/WSCD или certified component defect |
| подмяна на DTBS/R | hash binding, audience, nonce, WYSIWYS, validator evidence | compromised rendering/device can mislead user |
| паралелен QES certificate | RA/CA governance, certificate lifecycle, notification и protected audit | identity-wide detection и applicable provider cooperation остават външни зависимости |
| отказ от подписване | bounded retry/idempotency, explicit provider state и clear errors | няма offline QES; provider/legal failover изисква отделен enrollment |
| фалшив application result | independent standard validation и SAM/HSM audit reconciliation | collusion или compromise вътре в assessed trust boundary остава core failure |

Public commitment, Merkle log или operator receipt не е условие за валидността
на citizen signature. Ако conditional transparency profile бъде избран, той е
отделна assurance capability и не заменя SAM enforcement, standard validation
или QTSP audit. Release-manifest transparency остава отделен supply-chain gate.

## Допълнителни контроли

- user-configurable signing limits;
- risk-based step-up, но не hidden scoring без explanation;
- optional second-channel notification без document payload, disabled освен ако
  `DEC-011` по [Q-11](../governance/decision-register.md#q-11) го enable-не;
- per-transaction audit/evidence export, който не е recipient validity dependency;
- immediate QTSP credential suspension shortcut;
- no background signing;
- no direct admin/PKCS#11 signing и no batch signing извън exact evaluated
  profile, UX и legal policy;
- device integrity signals са risk input, не доказателство за user intent.
