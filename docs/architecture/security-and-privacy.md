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
> третират консервативно като potentially personal/linkable. `DEC-014` допуска
> в active profile само generated non-personal `SYN-*` data, а `DEC-008`
> забранява identity-adjacent public commitments. Всеки real-data profile се
> връща към DPIA, classification, lawful basis, access и retention admission.
> Никой публичен artefact не съдържа raw PID attributes или low-entropy identity
> identifier.

До изрично институционално разрешение и одобрена DPIA всички identity-bearing
test flows използват synthetic identities и synthetic source records.

### Забранени централни данни

- кой гражданин пред коя RP какво е представил;
- cross-RP stable subject identifier;
- централен disclosure-authorization-history payload;
- full credential copies след issuance;
- QES document archive по подразбиране;
- user analytics profile;
- ЕГН или негов hash/salted hash в публичен append-only log;
- token, QR, NFC или attestation debug dumps.

## Privacy properties и adversarial observers

Privacy целта не се ограничава до липса на payload в application log. Всеки
profile и component inventory разглежда като потенциално colluding observers
RP/verifier-и и intermediaries, issuer/status/trust оператори, public edge/CDN/WAF,
network и DNS доставчици, mobile OS/backup оператори, notification/support
processors, platform/SIEM/evidence administrators и public transparency
observers. „Opaque“, encrypted и separate tenant не са доказателство за
unlinkability, ако размер, време, endpoint, certificate, request/trace ID или
друг protocol metadata остава стабилен.

Следните свойства са release invariants:

- **Use-case-specific presentation linkability:** online identity lane съзнателно
  разкрива избраните PID identity claims и приема документирания residual от
  disclosed values/format-specific credential material, но не добавя stable
  wallet-, device-, key-, attestation- или session handle. Proof-of-age lane
  използва one-time predicate grant и distinct single-use credential/device
  key/status index; допустимият остатък е само disclosed boolean плюс shared
  signer/coarsened batch cohort. Nonce, holder binding и response encryption са
  transaction-bound; никоя lane не прави абсолютна unlinkability claim срещу
  value, което самата тя разкрива.
- **No phone home:** получаването или обработката на presentation request,
  wallet disclosure authorization, local-history view/export и offline verification не
  задейства lookup/telemetry към Wallet Provider, RP registry, issuer, status,
  trust или друг project control plane. Signed registry/trust/status artefacts се
  refresh-ват предварително, по schedule/bucket и независимо от RP, subject,
  credential и use event. Direct external status fetch в presentation path е
  забранен във всеки profile; бъдещ profile може само да pin-не различен
  use-independent scheduled/batched prefetch/cache механизъм със същите oracles.
  Active token-status numeric `ttl=900`/HTTP cache е само refresh trigger; JWT
  `exp=iat+2678400` и hard age са до 31 дни. LOW/ELEVATED cache/presentation
  freshness остава отделно 24 часа/1 час; stale/unknown material fail-ва closed.
- **Metadata separation:** public-edge, service, audit и business identifiers са
  различни hop-local namespaces. Caller-supplied request/trace ID не се
  препредава; IP, user agent, TLS fingerprint, path/query, точен timestamp и
  payload size са field-allowlisted, coarsened или dropped и не се join-ват в
  person/RP graph. Account/recovery, Wallet Unit, credential/status,
  presentation, notification/support и evidence stores нямат общ natural-person
  или installation key.
- **Local confidentiality:** mobile cloud/device backup и default sync са
  изключени за credentials, history, protocol state, caches и plaintext export
  material. User-requested export изисква fresh authorization, selected scope и
  authenticated encryption; plaintext temporary/share/cache file е забранен и
  encrypted artefact-ът има bounded expiry/deletion.
- **Verifiable deletion:** всяко authoritative record family описва active
  store, projections, indexes, queues/dead letters, caches, exports, backups и
  processors. Restore прилага deletion marker или crypto-erasure state преди
  record-ът да стане readable. Handoff, queue acceptance или local deletion не
  се показват като processor/RP/controller completion без bound receipt.
- **Authorization is not lawful basis:** wallet disclosure authorization и
  user authorization за export или hand-off се записват отделно от controller
  purpose, lawful-basis reference, приложим GDPR consent, mandatory/optional
  collection и rights disposition.
  Synthetic RP policy използва explicit `NOT_APPLICABLE_SYNTHETIC`, показан
  като test marker, а не като правно основание.
  Отказ или withdrawal не се преобразува в друга цел или basis по подразбиране.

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
| Credential/unit status | `SVC-STATUS` в type-separated 16 384-entry signed lists: 1-bit WIA/KA/PoA и 2-bit PID formats, CSPRNG unused indices/decoys/no reuse; mapping-ите се изтриват ≤24h след teardown, а non-identity tombstone/list/trust остава до maximum referenced expiry. |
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
| `SigningSealing` | Provider identifier/type/name/contact, signing transaction identifier, certificate identifier, DTBS/R и optional file identifier/name/size; не се създава backend document archive. Active synthetic signing записва `SYNTHETIC TEST`, test certificate reference/status and typed final-validation outcome and never records an УЕП/AdES/QES/QC/qseal/timestamp/legal-effect claim. |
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

### Exact local-history export wire

Active `synthetic-history-export-v1` не е generic archive/migration format.
След fresh user reauthentication Wallet export-ва само изрично избраните
local-history record identifiers със следния затворен contract:

| Част | Exact правило |
|---|---|
| Container | RFC 7516 compact JWE: точно пет base64url/no-padding segments. |
| Algorithms | `alg=PBES2-HS256+A128KW`, `enc=A128GCM`; `p2c=600000`; `p2s` е base64url/no-padding encoding на точно 16 OS-CSPRNG octets; IV е 96 bits, authentication tag е 128 bits. PBES2 salt input е UTF-8 ASCII `alg`, един `00` octet и decoded `p2s`, точно по RFC 7518 §4.8.1.1; PBKDF2-HMAC-SHA256 извежда 16-octet key. |
| Password | След NFC се броят 14–128 Unicode scalar values и се encode-ват като най-много 512 UTF-8 bytes. Invalid UTF-8, NUL, C0 или C1 control character се reject-ва. |
| Protected header encoding | RFC 8785 JCS, UTF-8, no BOM. Точно полетата `alg`, `enc`, `p2s`, `p2c`, `typ`, `crit`, `profile_id`, `schema_version`, `created_at`, `scope_digest`; unknown или unprotected header се отхвърля. |
| Header constants | `typ=application/vnd.bg-open-wallet.synthetic-history-export.v1+jwe`; `crit` е точно `[profile_id,schema_version,created_at,scope_digest]`; `created_at` е RFC 3339 UTC seconds с `Z`. |
| Scope binding | `scope_digest` е lowercase-hex SHA-256 върху RFC 8785 JCS UTF-8 object с точно `domain` и `selected_record_ids`; `domain=BGOW_HISTORY_EXPORT_SCOPE_V1`. Има 1–10,000 unique UTF-8-lexicographically ascending IDs, всеки само ASCII visible и 1–128 octets. |
| Plaintext | RFC 8785 JCS UTF-8/no-BOM object с точно `schema_version`, `profile_id`, `created_at`, `selected_record_ids`; protected/plaintext metadata трябва да съвпада. Protected header е ≤4,096 bytes, plaintext ≤1,048,576 bytes и целият compact JWE file ≤2,097,152 bytes. |
| Prohibited content/residue | Credential bytes, attribute values и private keys са забранени. Няма plaintext temporary/share artefact или residue при success, cancellation или failure. |

Import/decrypt първо проверява file-size limit и точно пет segments, после
decode-ва и валидира bounded protected header и exact alg/enc/p2c/p2s/IV/tag,
преди password prompt или PBKDF2. Decryption е streamed към bounded memory без
temporary file. Non-canonical/unknown header, wrong `typ`/`crit`, invalid UTF-8,
duplicate/unsorted/out-of-scope ID, scope/metadata mismatch, wrong salt/
iteration/IV/tag/password, oversize или resource-limit failure се reject-ва
преди PBKDF2, когато може да се установи дотогава, и не оставя residue. Exact
interoperability fixture е password UTF-8 hex
`636f727265637420686f727365206261747465727920737461706c65`, decoded `p2s`
hex `000102030405060708090a0b0c0d0e0f`, salt-input hex
`50424553322d48533235362b413132384b5700000102030405060708090a0b0c0d0e0f`
и derived-key hex `bb450600eef5dab9fd561d6ee79d8dd2`. Този export не
активира отделния TS10 migration `CAP-030`.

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

- позволява selected-scope export/download и остава достъпен независимо от
  външния доставчик; export-ът изисква fresh user authorization, генерира само
  authenticated-encrypted artefact без plaintext temp/share/cache copy, не
  включва private keys и се изтрива при cancel/expiry според одобрения profile;
- позволява на user да изтрие всеки transaction, включително преди minimum retention period, след предупреждение за последствията;
- не позволява на друг actor да изтрива history; единственото пиновано изключение е неизбежно capacity/size-driven изтриване, което предупреждава предварително и дава export instructions;
- инициира TS7 Article 17 erasure request към пинования RP `supportURI`; access/complaint requests са отделен optional controlled profile;
- поддържа DPA report дори когато presentation-ът е блокиран преди disclosure и пази локално initiation/result/evidence;
- различава **„external hand-off е иницииран“** от отделно доказани
  **„получателят потвърди receipt/action“** и никога не показва completed
  erasure/DPA action само от hand-off-а.

Controller-scoped access, rectification, restriction, objection, portability и
deletion orchestration следват [J-27](journeys.md#j-27) и `CTR-042`. Wallet или
self-care може да пази локален receipt index, но няма central rights service,
който събира identity, credential, RP, presentation и processor records. Всеки
controller удостоверява requester-а за собствения си scope и връща отделен
machine-readable disposition, включително retained fields, legal/assurance
reason и expiry, когато изтриването не е допустимо.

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

По `DEC-009` TEE/confidential computing е optional deployment-specific
defence in depth. Domain correctness, authorization, trust decisions и key
ownership никога не зависят от TDX, SEV-SNP или друг TEE. Всеки deployment
manifest задава `tee_required`; само при `true` missing/stale/invalid quote
отказва admission без downgrade.

Key-bearing operations използват versioned provider-neutral KMS/HSM/test-key
boundary, workload identity, least privilege, four-eyes и signed provenance.
`SYNTHETIC_E2E_V1` използва отделен test key provider и липсата на TEE не е
deviation. Production HSM/TEE model, hosting, sovereignty и DR остават G5/G6
promotion evidence.

## Remote attestation protocol

Когато exact deployment profile има `tee_required: true`, remote attestation се
валидира при първа secure session, при изтичане на TTL, при промяна на
endpoint/certificate/measurement/policy version, преди privileged operation
при stale evidence и след incident/recovery marker. При `false` тези параметри
не се превръщат в domain/API dependency.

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
| Wallet unit private key | Physical profile: platform secure hardware; synthetic profile: exact `SYNTHETIC_TEST` adapter with no assurance claim | export, backup, server generation or runtime fallback between profiles |
| Active synthetic-signing lane selector | Signed manifest selects exactly one lane for the run. | unsigned/multiple-lane configuration, dynamic selection or runtime fallback |
| Physical-device synthetic-signing key | Separate Android hardware-backed Keystore/StrongBox-when-available or iOS Secure Enclave P-256 non-exportable key; fresh OS-mediated authentication for every operation; physical-device test evidence only | reuse of credential/unit key, export/backup, stale/silent authorization or any assurance/legal/production inference |
| Synthetic-adapter signing key | Opaque test-key handle, non-exportable through the contract; deterministic fresh test authorization, `assurance_claim: NONE` and mandatory production-admission reject | raw/private key crossing the contract, reusable authorization, production inclusion or fallback to/from the physical lane |
| `CTR-044` certificate challenge | One-time 256-bit, five-minute challenge; exact `bgow-project-wire-v1` target-key compact JWS is domain-separated and bound to `profile_id`, raw-DER `csr_sha256`, `request_id`, `run_id` and the exact `certificate_challenge`; replay state 24 hours; same binding returns same result and conflicting binding is rejected | replay after first result, cross-profile/CSR/request/run/challenge substitution, non-canonical JWS, conflict overwrite or ambiguous duplicate |
| Wallet attestation issuer key | HSM или одобрена enclave-bound key | ротация с overlap и trust-list update |
| PID issuer key | HSM/qualified profile според изискването | overlap, published key history, emergency revoke |
| RP access certificate CA key | HSM | отделна root/intermediate policy; four-eyes issuance |
| Trust-list signing key | HSM/offline root + online delegated key | ceremony, archival evidence, emergency procedure |
| Transparency checkpoint key | HSM/enclave | key-transition entry, witness approval, no silent replacement |
| CI/release signing key | protected signing service | short-lived identity where possible; provenance transparency |
| Service TLS/workload keys | automated workload identity | кратък живот и автоматична ротация |

Runtime keys, salts, nonces, challenges, opaque identifiers, certificate serials,
mdoc `IssuerSignedItem.random` и status indices идват само от unseeded/unrecorded
OS CSPRNG. Fixed seed се допуска само в изрично non-deployable pure-oracle или
non-security fixture; deterministic crypto provider/artefact не минава runtime
admission.

Private key material е забранен в environment variables, container images,
source control, CI logs и generic backups.
Backend synthetic signing/test keys use the dedicated `DEC-009` test provider;
production HSM/KMS admission remains separate and test roots never cross into a
production artefact or configuration.

## Задължителен threat model

| ID | Нападател/събитие | Основни контроли |
|---|---|---|
| THR-01 | откраднат или malware-компрометиран телефон | WSCD/non-exportable keys, PIN/biometric rate limits, device integrity risk signals, revocation, minimal local exposure |
| THR-02 | злонамерена или компрометирана RP | registration/access certificate, signed request, anti-overasking, selective disclosure and wallet disclosure authorization; issuer-metadata images are never rendered and a bundled placeholder prevents remote-image tracking |
| THR-03 | злонамерен PID/attestation issuer | authoritative-source provenance, user-visible issuer/status, monitoring and independent audit; typed log commitments only if the matching `CAP-050` profile is explicitly enabled |
| THR-04 | злонамерен/компрометиран QTSP | device-bound authorization, direct evaluated SAD/SAM enforcement, transaction evidence, independent final validation and contractual audit; second channel only if `DEC-011` enables it, and typed transparency only if the matching `CAP-050` profile is enabled |
| THR-05 | паралелно издаване на credential/certificate | issuer-local controls, request-correlated receipts and notification where applicable; `DEC-008` disables public identity commitments and the active profile makes no identity-wide detection claim |
| THR-06 | supply-chain compromise | pinned dependencies, SBOM, signed provenance, reproducible verification, binary transparency |
| THR-07 | malicious operator/insider | separation of duties, workload identity, HSM/TEE, four-eyes, immutable security audit, no support override |
| THR-08 | log equivocation/split view | signed checkpoints, consistency proofs, witnesses, gossip, independent archives |
| THR-09 | downgrade/replay/relay | protocol state binding, nonce, audience, transaction hash, version policy, anti-relay controls |
| THR-10 | denial of service | rate limits, multi-AZ deployment, cached trust/status, provider failover where legally valid |
| THR-11 | privacy correlation | use-case-specific disclosed-value residual, single-use PoA grant/credential/key/status, pairwise pseudonyms where enabled, no central history, uniform status responses and no subject identifiers in logs |
| THR-12 | compromised build/release authority | 2-of-3 distinct release witness domains, protected branch, provenance verification in clients and no emergency quorum bypass |
| THR-13 | clock manipulation | trusted time sources, max skew, signed timestamps for critical evidence |
| THR-14 | backup leakage | encrypted backups, no exportable wallet/QES private keys, tested restore and access audit |
| THR-15 | colluding RP/verifier/intermediary links presentations through transcript, holder/device proof, certificate, response size or timing | per-session randomness and key binding, RP-scoped identifiers, no stable protocol metadata, intermediary zero-persistence, distinct proof-of-age credentials and format/use-case-specific collusion tests with explicit PID disclosed-value and PoA cohort residuals |
| THR-16 | network, DNS, edge, issuer or status observer correlates a presentation/use event with wallet activity | no-phone-home transaction path, scheduled/bucketed signed-artefact refresh, no per-use lookup, hop-local metadata and packet-capture/timing-independence tests |
| THR-17 | status endpoint becomes a subject/credential enumeration or activity oracle | type-separated 1-/2-bit cacheable bulk lists, 16 384 entries, decoys, random-unused indices/no reuse, multiple lists/75% rollover, no stable subject query, fixed TTL-vs-exp semantics, uniform errors and scheduled-use-independent refresh tests |
| THR-18 | mobile OS backup, cloud/device transfer, share sheet, export temp, crash/support artefact or screen snapshot leaks local wallet data | explicit Android/iOS backup exclusions, strongest available file protection, fresh-authorized authenticated-encrypted export, no plaintext temp, capture protection and forensic backup/export tests |
| THR-19 | deleted/expired record reappears from projection, index, queue, dead letter, snapshot, backup, evidence or external processor | complete data inventory, teardown invalidation of every allocated WIA/KA/PID/PoA index, subject/index deletion≤24h, non-identity tombstone/list/trust retention through maximum referenced expiry, restore-before-serve reconciliation and end-to-end deletion/restore drill |
| THR-20 | account, Wallet Unit, credential/status, self-care or entitlement metadata is joined into a central identity/activity graph | separate stores, keys, roles and identifier namespaces; purpose-bound short-lived handles; no natural-person cross-service key; graph-reconstruction tests |
| THR-21 | notification/support provider correlates destination or case with wallet, credential, RP or lifecycle activity | generic allowlisted templates, provider-scoped one-time references, adapter/class separation, no payload/activity history, short retention and processor exit/deletion evidence |
| THR-22 | audit, evidence or identity transparency becomes a durable public/privileged correlation or membership oracle | minimised evidence, no identity search index and `CAP-050` identity-adjacent event types executable-disabled by `DEC-008`; future enablement requires a new decision, DPIA and independent membership/linkability/observer tests |
| THR-23 | crash/retry reuses a single-use proof-of-age credential or leaks DOB through derivation | one-time five-minute predicate-only grant without DOB/identity handles; atomic `AVAILABLE→RESERVED→CONSUMING→CONSUMED`, commit before first byte, post-byte/ambiguous/crash terminal consumption and only pre-consuming release |

Всеки component threat model описва assets, trust boundaries, entry points,
attacker capabilities, abuse cases, mitigations, residual risk и test
references.

## Supply-chain и release security

Всеки release има exact source revision, pinned build inputs, SPDX/CycloneDX
SBOM, vulnerability triage, signed provenance, license report, artifact и
deployment-manifest hashes, transparency entry, approval record и
rollback/migration plan. Android има independently reproducible verification
procedure. За iOS се изискват source reproducibility, dependency locks, CI
provenance, code-signing/provisioning evidence, App Store
submission/review/delivery receipts и binary transparency; byte-for-byte App
Store reproducibility не се твърди. `notarytool` не е iOS distribution gate.

## Fail-open / fail-closed матрица

| Условие | Поведение |
|---|---|
| RP certificate invalid/unknown/revoked | fail closed; няма presentation |
| Issuer trust/status unknown за online issuance | fail closed |
| Credential status temporarily unavailable при online high-risk use | fail closed |
| Credential/trust/time input при active LOW offline age check е над 24h, unknown, invalid, revoked, липсва или clock skew е над ±5m | hard reject; нула network calls и няма warning-to-success или false-online claim |
| RP access или mdoc DS CRL е stale/unknown, или `nextUpdate` е над 24h | hard reject преди disclosure; няма presentation-time network fallback |
| Proof-of-age wallet state е `CONSUMING` след crash/timeout/disconnect/ambiguous send | recover като terminal `CONSUMED`; credential retry е забранен |
| Offline policy е `ELEVATED`/`HIGH` | `ELEVATED` приема само ≤1h fresh material; `HIGH` се отказва offline и изисква отделна online transaction |
| Attestation stale за deployment с `tee_required: true` | fail closed и refresh; при `tee_required: false` TEE evidence не е dependency |
| Transparency log unavailable след accepted commitment | преди artifact failure-ът се затваря `ABORTED_AFTER_COMMIT`; след artifact остава `FINALIZATION_PENDING` и допуска само exact-hash retry; няма success преди `LOG_FINALIZED`, а conflict/hash mismatch става `SECURITY_INCIDENT` |
| Един release witness е unavailable, но остават две валидни distinct domains | 2-of-3 може да продължи с alarm и incident review; duplicate domain не се брои |
| Release witness quorum е под 2, key е stale/unknown, tree е inconsistent или има split view | release се блокира; няма emergency bypass или false-success declaration |
| Notification provider unavailable | подписът не се отменя автоматично; локален record + retry + warning |
| Local transaction history corrupt | credentials не се изтриват; history се quarantine-ва и се предлага recovery/export evidence |
| Use-triggered status/trust/registry refresh или telemetry е необходим за presentation | flow-ът не стартира network lookup; използва approved fresh local artefact или fail-ва/risk-gate-ва без false-online claim |
| Export не може да бъде създаден без plaintext temporary material | export-ът fail-ва; не се създава downgrade/plaintext fallback |
| Deletion propagation или processor receipt е incomplete/unknown | показва се `PENDING`/`PARTIAL`/retention exception; никога `COMPLETED` |
| `CAP-050` identity-adjacent event type | `DEC-008` държи producer route executable-disabled; domain flow не вика, не чака, не queue-ва и не precompute-ва substitute event |
| Analytics unavailable | няма ефект; analytics не е critical dependency |

## Security exit gate

Pilot release е блокиран при:

- unresolved Critical/High vulnerability;
- known private-key export path;
- RP bypass или presentation without wallet disclosure authorization;
- unsigned/unpinned production dependency;
- PII in logs/transparency entries;
- status/revocation bypass;
- fixed-seed/deterministic runtime key, salt, nonce, challenge, identifier,
  certificate serial, mdoc random или status index;
- non-idempotent issuance that can create unintended duplicates;
- active synthetic signing, който не използва generated PDF/PAdES Baseline B-B
  mechanics, signed-manifest exactly-one lane и no-fallback policy: physical
  hardware-backed non-exportable P-256 key с fresh OS authentication за всяка
  operation или synthetic-adapter opaque non-exportable-through-contract test
  key с deterministic fresh test authorization, `assurance_claim: NONE` и
  production reject;
- `CTR-044` certificate request без one-time 256-bit/five-minute exact
  `bgow-project-wire-v1` target-key JWS challenge proof, exact
  `domain+profile_id+csr_sha256+request_id+run_id+certificate_challenge`
  binding, 24-hour replay state, same-binding/same-result и
  conflicting-binding/reject semantics, или synthetic signing без synthetic
  non-qualified certificate/root и final typed validation;
- active synthetic result, който твърди timestamp, УЕП/AdES/QC, QES, qseal,
  legal effect, qualified service or production status;
- production QES signing без exact, valid and contractually testable evaluated SAD/SCAL authorization, verified directly by SAM;
- custom/legacy AER като activation, recipient-validation или signature-validity prerequisite, или QES flow с false production sole-control claim; `DEC-020` управлява само optional evidence disposition;
- missing rollback/recovery test;
- unreviewed legal/profile deviation.

Свързани канонични страници: [Transparency](transparency.md),
[QES](qes.md), [Operations](../delivery/operations.md) и
[cross-cutting requirements](../requirements/cross-cutting.md).
