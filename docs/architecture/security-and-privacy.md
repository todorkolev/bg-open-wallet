# Сигурност и поверителност

[← Потоци](journeys.md) · [Архитектура](README.md) · [Wiki начало](../README.md) · [Изпълнение →](../delivery/README.md)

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
| D1 Operational | service health и доказано non-user aggregate metrics | кратка retention; без връзка към subject |
| D2 Security-sensitive | key ID, attestation, admin audit | encryption, strict RBAC, limited retention |
| D3 Personal/linkable | PID attributes, contact destination, registration records и request/transaction IDs до DPIA доказване на unlinkability | purpose limitation, encryption, access logging и approved retention |
| D4 Secret | private keys, recovery secrets, HSM credentials | non-exportable или secret manager; никога plaintext logs/backups |

## Data location contract

| Данни | Място |
|---|---|
| PID/EAA credentials | само в wallet secure storage, освен transient issuance processing и изрично поискан от потребителя, end-to-end encrypted TS10 export package по одобрен migration profile; export не съдържа или прави exportable wallet/QES private keys |
| Transaction history | само локално в wallet по подразбиране |
| RP registration | `SVC-RPREG`; mandatory records се пазят 10 години |
| Wallet unit lifecycle | `SVC-WP`, минимален state record |
| Credential/unit status | `SVC-STATUS` в privacy-preserving representation |
| QES certificate/transaction reference | QTSP и локален wallet record; adapter-ът пази само минимално необходимото |
| Document to be signed | не се съхранява от wallet backend; QTSP получава само допустимия DTBS/R или документа според профила и договора |
| Security audit | отделен protected audit store без payload |
| Transparency commitments | `SVC-TLOG`, без raw identity или low-entropy identifier |

## Local history и GDPR действия

Wallet dashboard пази локално всички завършени и незавършени транзакции през
wallet unit. Този раздел е единственият project contract за семантиката на
local-history records; exact wire names, multiplicities и version pin идват от
controlled ARF/TS10/TS8 baseline, а не от implementation-specific model.

Всеки record има точно един type-specific payload и следния общ envelope:

| Поле | Правило |
|---|---|
| `transactionIdentifier` | Локален opaque identifier; не е stable subject identifier. |
| `time` | ISO 8601 дата/час на опита. |
| `transactionType` | Само тип от пинования TS10 enum; project-specific event е `OtherTransaction`, не тихо разширение на друг type. |
| `transactionResult` | Пинованият TS10 enum `Completed` или `NotCompleted`; `Completed` означава само че локалната wallet операция за конкретния type е завършила. При external hand-off не означава recipient delivery/action или completed erasure. При `NotCompleted` се пази причината в type-specific mapping-а. |

Type-specific payload-ът пази целия минимален набор, а не само display summary:

| Тип | Задължителна семантика |
|---|---|
| `Presentation` | RP identifiers, type, name и contact/country; intermediary flag и неговите identifier/name/contact, когато има; registrar URL; intended purposes и privacy-policy references; supervising DPA name/country/contact; credential types и отделни lists на requested и presented claim identifiers; non-completion reason. Attribute values не се пазят. Transactional-data value се пази само ако пинованата attestation-specific TS изрично го изисква. |
| `W2WPresentationRequest` / `W2WPresentation` | Local role (`Verifier` или `Holder`), credential types и отделни requested/presented claim identifiers, както и non-completion reason за presentation. Никога attribute values или WIA/KA на другия wallet. |
| `CredentialIssuance` / `CredentialReissuance` | Provider identifiers/type/name/contact, requested и issued counts, requested/issued credential types, user-triggered flag, registrar URL и non-completion reason. |
| `CredentialDeletion` | Credential type и issuer identifier/name; това е local deletion record, не issuer revocation. |
| `PseudonymGeneration` / `PseudonymDeletion` | Пинованият pseudonym object (`value`, optional user alias) остава local-only и linkability-sensitive. |
| `PseudonymPresentation` | RP identifier/type/name, избрания pseudonym object и non-completion reason; не се добавят identity attributes. |
| `CertificateIssuance` / `CertificateDeletion` | Provider identifier/type/name/contact и certificate identifier; при deletion се пази issuer identifier/name. |
| `SigningSealing` | Provider identifier/type/name/contact, signing transaction identifier, certificate identifier, DTBS/R и optional file identifier/name/size; не се създава backend document archive. |
| `DataDeletionRequest` | RP identifier/name и claim identifiers, за които се иска изтриване; destination channel/contact и local dispatch state се пазят само в одобрения TS7 mapping. Hand-off state не е RP acknowledgement или completed erasure. |
| `DPAReport` | DPA name/country, channel (`web`, `email` или `phone`) и точния URL/e-mail/phone, използван за initiation; machine-readable excerpt за RP/intermediary identity и requested claim identifiers; local dispatch state и optional recipient acknowledgement/evidence reference. |
| `OtherTransaction` | Human-readable description и само одобрени project fields; не се използва за заобикаляне на пинован type. |

За enabled TS12 SCA profile, `Presentation` payload-ът добавя точно
изисканите attestation-specific local fields за всеки успешен или неуспешен
опит: `transaction_data.payload.transaction_id` и transaction-type name; за
payment — `payee.name` и optional `pisp.legal_name`; за login/risk — optional
`service`; за account access — optional `aisp.legal_name`; за e-mandate —
optional nested payment `payee.name`/`pisp.legal_name`. Това е device-local
transaction record по пинования TS12/TS10 mapping, не разрешение за central
account/payment history, factor secrets или допълнителни transaction values.

Когато ARF semantic field няма еднозначно място в избраната TS10
schema, capability-то остава disabled до изричен profile pin; agent не
измисля proprietary field.

### DPA recipient и доказателство

По подразбиране recipient е DPA, който надзирава RP. Contact source
order-ът е registration certificate, access certificate, след това
lookup в RP Registry. Ако тази DPA и contact-ът ѝ не са налични,
единственият default fallback е DPA на региона, в който е установен
Wallet Provider. Exact fallback authority/contact се пинова в controlled
profile; wallet не го отгатва по домейн или език. User може да
избере и друг DPA от одобрения directory.

TS10 `transactionResult=Completed` при external browser, mail или phone
hand-off означава само, че wallet успешно е предал контрола към пинования
channel. User-facing/domain status-ът е `HANDOFF_INITIATED`, никога `SENT`,
`DELIVERED` или `ERASURE_COMPLETED` само от този факт. Recipient acknowledgement
се показва единствено при локално запазен response/receipt, обвързан с
recipient, destination, original transaction/report identifier и time. Local
evidence reference е project extension и не дублира credential, claim value
или document payload.

Dashboard-ът:

- позволява export/download и остава достъпен независимо от външния доставчик;
- позволява на user да изтрие всеки transaction, включително преди minimum retention period, след предупреждение за последствията;
- не позволява на друг actor да изтрива history; единственото пиновано изключение е неизбежно capacity/size-driven изтриване, което предупреждава предварително и дава export instructions;
- инициира TS7 Article 17 erasure request към пинования RP `supportURI`; access/complaint requests са отделен optional controlled profile;
- поддържа DPA report дори когато presentation-ът е блокиран преди disclosure и пази локално initiation/result/evidence;
- различава **„external hand-off е иницииран“** от отделно доказани
  **„получателят потвърди receipt/action“** и никога не показва completed
  erasure/DPA action само от hand-off-а.

## Transparency граница

Трите различни гаранции, event schema, log-gating state machine и witness
правилата имат единствен каноничен дом в [Transparency](transparency.md).
Transparency не заменя DPIA, governance, status/revocation или local history.

## Trusted Computing Base

Минималният TCB включва:

- wallet application и пинованите wallet libraries;
- mobile OS и secure hardware/WSCD implementation;
- issuer/QTSP trust anchors и status mechanisms;
- Wallet Provider/PID Provider signing keys;
- RP registration authority и access-certificate chain;
- selected cryptographic libraries;
- CI signing/provenance keys;
- при активен TEE profile — CPU vendor attestation root, firmware/TCB и verifier policy;
- measurement/release governance.

TEE не се нарича „суверенен“ или еквивалентен на сертифициран HSM/QSCD.

## Обхват на атестирана услуга

TEE/confidential-computing profile е задължителен само за high-assurance
key-bearing или gate-enforcing компоненти, когато инфраструктурата го поддържа:

- `SVC-WP` attestation signer и state transition authority;
- `SVC-PID` issuance signer/gate;
- `SVC-RPREG` registry/policy-record signer; CA signing keys остават зад отделните adapters;
- `SVC-TLOG` checkpoint signer;
- optional authorization policy layer пред QTSP.

Той не е задължителен за public read-only trust mirror, static documentation,
frontend assets, отделени stateless validation workers и test/simulator
environments. При липса на одобрена TEE среда pilot profile използва HSM/KMS,
hardened workloads, measured boot/provenance и separation of duties с записано
deviation.

## Remote attestation protocol

Remote attestation се валидира при първа secure session, при изтичане на TTL,
при промяна на endpoint/certificate/measurement/policy version, преди
privileged operation при stale evidence и след incident/recovery marker.

| Параметър | Pilot value |
|---|---|
| standard session TTL | 15 минути |
| privileged issuance/signing-gate TTL | 2 минути |
| maximum clock skew | 60 секунди |
| stale evidence | hard failure за issuance/signing; warning/cache policy за public read-only data |

Verifier-ът проверява measurement allowlist, TCB status, nonce, workload
identity, key binding, policy version и expiry. Allowlist-ът е подписан и
versioned; wallet не съдържа hardcoded вечен списък.

## Управление на ключове

| Актив | Място | Забрана |
|---|---|---|
| Wallet unit private key | WSCD / platform secure hardware | export, backup или server generation |
| Wallet attestation issuer key | HSM или одобрена enclave-bound key | ротация с overlap и trust-list update |
| PID issuer key | HSM/qualified profile според изискването | overlap, published key history, emergency revoke |
| RP access certificate CA key | HSM | отделна root/intermediate policy; four-eyes issuance |
| Trust-list signing key | HSM/offline root + online delegated key | ceremony, archival evidence, emergency procedure |
| Transparency checkpoint key | HSM/enclave | key-transition entry, witness approval, no silent replacement |
| CI/release signing key | protected signing service | short-lived identity where possible; provenance transparency |
| Service TLS/workload keys | automated workload identity | кратък живот и автоматична ротация |

Private key material е забранен в environment variables, container images,
source control, CI logs и generic backups.

## Задължителен threat model

| ID | Нападател/събитие | Основни контроли |
|---|---|---|
| THR-01 | откраднат или malware-компрометиран телефон | WSCD/non-exportable keys, PIN/biometric rate limits, device integrity risk signals, revocation, minimal local exposure |
| THR-02 | злонамерена или компрометирана RP | registration/access certificate, signed request, anti-overasking, selective disclosure, user consent |
| THR-03 | злонамерен PID/attestation issuer | authoritative-source provenance, log commitments, user-visible issuer, monitoring, independent audit |
| THR-04 | злонамерен/компрометиран QTSP | device-bound authorization, SAM policy, transaction evidence, second channel, contractual audit/transparency |
| THR-05 | паралелно издаване на credential/certificate | issuer controls, public commitments, notification; identity-wide detection остава ограничена до Q-08 |
| THR-06 | supply-chain compromise | pinned dependencies, SBOM, signed provenance, reproducible verification, binary transparency |
| THR-07 | malicious operator/insider | separation of duties, workload identity, HSM/TEE, four-eyes, immutable security audit, no support override |
| THR-08 | log equivocation/split view | signed checkpoints, consistency proofs, witnesses, gossip, independent archives |
| THR-09 | downgrade/replay/relay | protocol state binding, nonce, audience, transaction hash, version policy, anti-relay controls |
| THR-10 | denial of service | rate limits, multi-AZ deployment, cached trust/status, provider failover where legally valid |
| THR-11 | privacy correlation | pairwise pseudonyms, no central history, uniform status responses, no subject identifiers in logs |
| THR-12 | compromised build/release authority | N-of-M release approval, protected branch, provenance verification in clients |
| THR-13 | clock manipulation | trusted time sources, max skew, signed timestamps for critical evidence |
| THR-14 | backup leakage | encrypted backups, no exportable wallet/QES private keys, tested restore and access audit |

Всеки component threat model описва assets, trust boundaries, entry points,
attacker capabilities, abuse cases, mitigations, residual risk и test
references.

## Supply-chain и release security

Всеки release има exact source revision, pinned build inputs, SPDX/CycloneDX
SBOM, vulnerability triage, signed provenance, license report, artifact и
deployment-manifest hashes, transparency entry, approval record и
rollback/migration plan. Android има independently reproducible verification
procedure. За iOS се изискват source reproducibility, dependency locks, CI
provenance, notarization/signing evidence и binary transparency; byte-for-byte
App Store reproducibility не се твърди.

## Fail-open / fail-closed матрица

| Условие | Поведение |
|---|---|
| RP certificate invalid/unknown/revoked | fail closed; няма presentation |
| Issuer trust/status unknown за online issuance | fail closed |
| Credential status temporarily unavailable при online high-risk use | fail closed |
| Credential status unavailable при offline verification | verifier policy според freshness; wallet показва ограничението |
| Attestation stale за privileged issuance/signing gate | fail closed и refresh |
| Transparency log unavailable след accepted commitment | преди artifact failure-ът се затваря `ABORTED_AFTER_COMMIT`; след artifact остава `FINALIZATION_PENDING` и допуска само exact-hash retry; няма success преди `LOG_FINALIZED`, а conflict/hash mismatch става `SECURITY_INCIDENT` |
| Witness unavailable, но log consistency е валидна | ограничен режим според quorum policy; аларма, без фалшива success декларация |
| Notification provider unavailable | подписът не се отменя автоматично; локален record + retry + warning |
| Local transaction history corrupt | credentials не се изтриват; history се quarantine-ва и се предлага recovery/export evidence |
| Analytics unavailable | няма ефект; analytics не е critical dependency |

## Security exit gate

Pilot release е блокиран при:

- unresolved Critical/High vulnerability;
- known private-key export path;
- RP bypass или presentation without consent;
- unsigned/unpinned production dependency;
- PII in logs/transparency entries;
- status/revocation bypass;
- non-idempotent issuance that can create unintended duplicates;
- production QES signing без exact, valid and contractually testable evaluated SAD/SCAL authorization, verified directly by SAM;
- custom/legacy AER като activation, recipient-validation или signature-validity prerequisite, или QES flow с false production sole-control claim; `DEC-020` управлява само optional evidence disposition;
- missing rollback/recovery test;
- unreviewed legal/profile deviation.

Свързани канонични страници: [Transparency](transparency.md),
[QES](qes.md), [Operations](../delivery/operations.md) и
[cross-cutting requirements](../requirements/cross-cutting.md).
