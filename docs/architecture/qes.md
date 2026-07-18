# Квалифициран електронен подпис, seal граница и preservation

[← Потоци](journeys.md) · [Архитектура](README.md) · [Wiki начало](../README.md) · [Интерфейси](interfaces.md)

Тук е каноничният project profile за natural-person QES и ясно отделената
граница към qualified seal/preservation. Визуалните user flows остават в
[потоците](journeys.md#qualified-electronic-signature), а точните
нормативни и protocol pins се управляват от
[controlled baseline](../../baseline/conformance-profile.md).

Това е target specification, не декларация, че QES е включен във всеки pilot
release. `CAP-034`/`CAP-035` са conditional: flow-ът по-долу се изпълнява само
при избран QES profile и одобрени Q-11/Q-18/Q-20 gates. Ако profile-ът не е
избран, adapter, provider credentials и user entry points остават disabled и
acceptance evidence доказва липса на qualified claim.

```mermaid
sequenceDiagram
    participant U as User
    participant W as Wallet
    participant A as QTSP adapter
    participant Q as QTSP / SAM / rQSCD
    participant V as Validation service
    U->>W: Explicit signing action
    W->>U: WYSIWYS context
    U->>W: Authorize transaction
    W->>W: Create signed AER
    W->>A: DTBS/R + AER
    A->>Q: Contract-profile authorization
    Q-->>A: Signature + receipt
    A-->>W: Evidence package
    W->>V: Mandatory independent final validation
    V-->>W: Machine-readable validation report
    alt Signature, certificate, timestamp and evidence validate
        W-->>U: Confirm successful QES
    else Any final validation check fails
        W-->>U: Failure; no QES success result
    end
```

QES success не се връща към RP/user и не се записва като successful,
докато отделният validation boundary не потвърди signature, certificate
chain и qualified-service status, revocation/time, timestamp, format/profile и
приложимата evidence representation, одобрена чрез [Q-20](../governance/decision-register.md#q-20). Този
validator не е signing adapter-ът и връща доклад по
[SRV-011](../requirements/services.md#srv-011); exact pass/fail outcome е
[ACC-009](../requirements/acceptance-criteria.md#acc-009).

## Пилотен път при избран QES profile

Когато QES profile-ът е избран, основният път е **remote QES чрез съществуващ
QTSP/rQSCD**, интегриран през CSC API v2 и приложим ETSI profile. Портфейлът не
генерира и не държи квалифицирания signing key; той осигурява user
authentication, intent confirmation и signature activation evidence.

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
никога не се reuse-ва като seal credential/key. `CTR-012` е общата typed
transport boundary, но profile, credential role, legal effect, errors и
evidence са разделени.

Long-term qualified preservation е отделен conditional external service по
`SRV-032`, `J-26` и `CTR-041`. Той започва само след успешна independent
signature/seal validation и одобрена lawful-basis/retention policy, поддържа
renewal/status/verifiable export и не превръща `OPS-EVIDENCE` в qualified trust
service или общ document archive.

## Multi-QTSP модел

Wallet използва capability-driven provider catalog. Не се hardcode-ва един
доставчик. Каталогът съдържа:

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

Ако QES е избран за pilot release-а, integration slice трябва да има един реален
или qualified pre-production provider endpoint и втори simulator/adapter
conformance target. Ако не е избран, зеленото evidence е disabled/gate test, а
не фиктивна provider интеграция. Production profile изисква договорно решение
по Q-11 и Q-18.

## Силен SCAL2 профил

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
- за production се проверява и от SAM/authorization component преди HSM signing по одобрен contract и pinned profile;
- се hash-bind-ва към signature transaction evidence;
- не съдържа document content или излишни personal attributes;
- не може да бъде заменено от bearer access token.

## Влагане на authorization evidence

Поддържат се два interop режима:

1. **Standard-profile embedding** — AER или негов hash/reference се включва в стандартизирано/договорено signed attribute само ако профилът е пинован, валидаторите го разбират и не нарушава baseline format.
2. **Detached evidence package** — AER, QTSP receipt, timestamp и signature hash се пакетират като подписан evidence object, който `SVC-VAL` може да верифицира независимо.

Текущият selection/default между тези режими и enablement състоянието се
поддържат само в [Q-20](../governance/decision-register.md#q-20). Representation не доказва provider
enforcement; production gate-ът се поддържа само в
[Q-18](../governance/decision-register.md#q-18), а проверимите резултати са
[ACC-009](../requirements/acceptance-criteria.md#acc-009) и
[ACC-010](../requirements/acceptance-criteria.md#acc-010).

## Формати и validation longevity

Няма одобрен production signing profile. Candidate matrix:

| Вход | Резултат при подписване | Long-term upgrade |
|---|---|---|
| PDF | candidate PAdES Baseline-B-T | mandatory format family; exact profile/test approval pending; `SVC-VAL`/preservation service може да надгради до B-LT/B-LTA |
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
- избран QTSP и certificate;
- signature format;
- правно предупреждение;
- expiry на authorization challenge.

За machine-generated XML или непрегледаем payload wallet трябва да покаже
canonical rendering или да откаже „подпис на сляпо“, освен ако user flow
изрично е класифициран и одобрен.

## Модел „злонамерен сървър“

| Способност | Контрол | Остатъчен риск |
|---|---|---|
| подпис без user authorization | AER + SAM + HSM policy + transaction evidence | compromised device/WSCD или certified component defect |
| подмяна на DTBS/R | hash binding, audience, nonce, WYSIWYS, validator evidence | compromised rendering/device can mislead user |
| паралелен QES certificate | QTSP governance, certificate transparency commitment, notification, audit | identity-wide detection и QTSP cooperation са външни зависимости |
| отказ от подписване | multi-provider design, retry/idempotency, clear errors | няма offline QES; provider/legal failover may require new enrollment |
| фалшив transaction log | QTSP receipt + project commitment + witnesses/independent evidence | collusion across trust roots remains possible |

## Допълнителни контроли

- user-configurable signing limits;
- risk-based step-up, но не hidden scoring без explanation;
- optional second-channel notification без document payload, disabled освен ако
  `DEC-011` по [Q-11](../governance/decision-register.md#q-11) го enable-не;
- per-transaction receipt export;
- immediate QTSP credential suspension shortcut;
- no background signing;
- no batch signing, освен ако profile, UX и legal policy го разрешат изрично;
- device integrity signals са risk input, не доказателство за user intent.
