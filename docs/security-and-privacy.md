# Сигурност и поверителност

[← Потоци](user-journeys.md) · [Wiki начало](README.md) · [Изпълнение →](delivery-and-assurance.md)

## Security теза

Системата не твърди „zero trust“. Тя описва кой е доверен, за какво, с кои
ключове и как се открива злоупотреба. Критичните решения се защитават чрез
device-bound keys, изолирани service identities, HSM/rQSCD, policy enforcement,
signed evidence и независими checkpoints.

```mermaid
flowchart LR
    Intent[Изрично user intent] --> Device[Device-bound authorization]
    Device --> Policy[Policy / SAM verification]
    Policy --> Key[HSM / rQSCD key use]
    Key --> Evidence[Signed result + evidence]
    Evidence --> Monitor[Audit / transparency / witness]

    Supply[Reviewed source] --> Build[Reproducible build]
    Build --> Provenance[SBOM + provenance]
    Provenance --> Attest[Approved measurement]
    Attest --> Policy
```

## Data residency

```mermaid
flowchart TB
    subgraph Device[Само на устройството]
        Cred[PID / EAA credentials]
        Hist[Transaction history]
        Keys[Wallet private keys]
    end

    subgraph Services[Минимални service records]
        Unit[Wallet-unit lifecycle]
        RP[RP registration и policies]
        Stat[Compact status]
        Audit[Protected security audit]
    end

    subgraph Public[Публични artefacts]
        Trust[Trust lists]
        Releases[Release hashes]
        Commit[Privacy-reviewed commitments]
        Check[Checkpoints]
    end

    subgraph External[Външни оператори]
        Source[Authoritative PID source]
        QTSP[QES certificate / transaction]
    end

    Source -->|transient issuance| Services
    Services -->|credential delivery| Cred
    Services -->|без raw PID attributes| Commit
    Commit --> Check
    Keys -. non-exportable .-> Device
    QTSP -->|minimum reference| Services
```

> [!CAUTION]
> `Opaque`, pseudonymous или hashed не означава автоматично „не е personal
> data“. Commitments, destination tokens, request IDs и evidence references се
> третират консервативно като potentially personal/linkable, докато Q-08/Q-14
> и DPIA не определят classification, lawful basis, access и retention. Никой
> публичен artefact не съдържа raw PID attributes или low-entropy identity
> identifier.

До изрично институционално разрешение и одобрена DPIA всички identity-bearing
test flows използват synthetic identities и synthetic source records.

### Забранени централни данни

- кой гражданин пред коя RP какво е представил;
- cross-RP stable subject identifier;
- централен consent-history payload;
- full credential copies след issuance;
- QES document archive по подразбиране;
- user analytics profile;
- ЕГН или негов hash/salted hash в публичен append-only log;
- token, QR, NFC или attestation debug dumps.

## Класификация

| Клас | Примери | Основно правило |
|---|---|---|
| D0 Public | trust list, RP profile, release hash | publish след integrity review |
| D1 Operational | health и доказано non-user metrics | кратка retention; opaque request IDs остават D3 по подразбиране, докато DPIA не установи друго |
| D2 Security-sensitive | key ID, attestation, admin audit | encryption, strict RBAC, limited retention |
| D3 Personal | PID attributes, contacts, registrations | purpose limitation, encryption, access logging |
| D4 Secret | private keys, recovery secrets, HSM credentials | non-exportable или secret manager; никога plaintext logs/backups |

## Transparency: три различни гаранции

| Цел | Доказва | Не доказва |
|---|---|---|
| Binary transparency | одобрен release/measurement е публикуван | че потребителят изпълнява точно този build без attestation |
| Request-correlated issuance/signing | конкретна наблюдавана issuance или signing заявка има commitment/receipt | че няма друго паралелно издаване или неподписана/неотчетена операция извън наблюдавания flow |
| Identity-wide detection | всяко издаване за една legal identity се открива | остава нерешено без privacy-safe design по Q-08 |

Log-gating и witnesses правят omission/equivocation откриваеми в определения
модел, но не правят split view математически невъзможен и не заместват DPIA,
governance или законов контрол.

## Ключове и trusted computing base

| Актив | Място | Забрана |
|---|---|---|
| Wallet unit private key | WSCD / platform secure hardware | export, backup или server generation |
| Wallet/issuer/RP service keys | HSM или одобрен key service | shared operator keys и unlogged admin use |
| QTSP signing key | certified rQSCD/HSM под QTSP control | wallet backend custody |
| Build/release signing key | отделна protected release identity | същият actor да build-ва и еднолично да approve-ва |
| Transparency signing key | log service protected key | PII-bearing entries |

TEE/remote attestation е defense-in-depth само за избрани key-bearing или gating
services. При липса се използва HSM + hardened runtime + signed provenance +
network/workload controls и изрично deviation; не се симулира assurance.

## Threat model minima

Всеки компонент трябва да разглежда поне:

- compromised/mobile-rooted device и malicious app;
- malicious or compromised service/QTSP/operator;
- parallel issuance и enrollment abuse;
- replay, downgrade, status bypass и RP overasking;
- supply-chain compromise и unsigned dependencies;
- log omission, split view и witness collusion;
- PII leakage чрез logs, traces, crash data или backups;
- denial of service, recovery abuse и insider/admin override.

## Fail behavior

Trust, issuer, RP certificate, status, authorization evidence и release
measurement failures са fail-closed за чувствителната операция. Локалното
четене на вече съхранени данни и несекретните UX функции остават достъпни,
когато това не увеличава риска.

## Security exit gate

Release е блокиран при unresolved Critical/High finding, private-key export,
presentation без валидно consent/RP policy, PII в logs, status bypass,
non-idempotent duplicate issuance, QES без валидно SAD по пинования SCAL
profile или без приложимия project AER evidence, unpinned production dependency
или липсващ recovery/rollback test. AER не се приема за SAD или за
certification evidence без одобрен Q-20 mapping и verifier contract.

Подробности: [Data и transparency](reference/specification-v0.2.md#8-данни-поверителност-и-transparency),
[Security архитектура](reference/specification-v0.2.md#9-security-архитектура) и
[QES архитектура](reference/specification-v0.2.md#10-архитектура-за-квалифициран-електронен-подпис).
