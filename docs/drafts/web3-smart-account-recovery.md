# Драфт: Web3 smart account и безопасно възстановяване

> **Статус:** WORKING DRAFT — NOT ADOPTED; не е controlled requirement,
> архитектурно решение, smart-contract specification, правно становище или
> разрешение за production crypto service
>
> **Версия:** 0.1
>
> **Snapshot:** 19.07.2026 г.
>
> **Предмет:** recoverable EVM smart account за Web3 вход и държане на
> crypto-assets, УЕП/КЕП-assisted recovery, delayed signer rotation,
> old-device challenge, privacy, custody граница и използване на съществуващата
> EUDI Wallet инфраструктура
>
> **Извън обхват:** избор на production chain, token listing, exchange/swap,
> bridge, staking, fiat on/off-ramp, investment advice, окончателен MiCA/CASP
> анализ, deployment на contract, mainnet средства и промяна на текущите
> `WAL-*`/`SRV-*` изисквания

[← Работни драфтове](README.md) ·
[УЕП и КЕП](signing-architecture-and-certification.md) ·
[Self-care](../components/app-selfcare.md) ·
[Wallet Provider](../components/svc-wp.md) ·
[Validation service](../components/svc-val.md)

Този документ записва candidate design, за да не се смесват три различни
въпроса: Web3 authentication, държане/прехвърляне на crypto-assets и
възстановяване след загубено или компрометирано устройство. Той не добавя
crypto capability към сертифицирания EUDI Wallet scope и не разрешава
използване на real identities, real signatures или mainnet assets. Преди
приемане са необходими отделни product, security, privacy/DPIA, legal/MiCA,
smart-contract audit, certification-scope и operational-resilience решения.

## 1. Candidate решение в едно изречение

За обикновения потребител създаваме **ERC-4337-compatible smart account с
постоянен on-chain адрес и сменяем active signer**, при който загубата на
телефон не възстановява стария private key, а след силно удостоверена,
privacy-preserving и time-delayed recovery процедура smart contract-ът заменя
стария public signer `K1` с новия `K2`, като запазва същия адрес, активи и
Web3 account identity.

Основната продуктова теза е:

> Recovery не е backup на private key. Recovery е контролирана промяна на
> правото кой нов ключ може да управлява непроменения smart account.

Contract-ът никога не получава private key. Той получава само нов public
signer/address, bounded recovery authorization и приложимите quorum proofs.

## 2. Продуктова цел и граници

### 2.1 Целеви потребителски резултат

Потребителят трябва да може:

1. да създаде Web3 account без задължително ръчно записване на seed phrase;
2. да използва account-а за `Sign-In with Ethereum` и съвместими Web3 сайтове;
3. да получава, вижда и изпраща активи с human-readable confirmation;
4. да блокира изгубено/откраднато устройство през независим канал;
5. да активира нов телефон и нов non-exportable signer;
6. да запази същия smart-account адрес, средства и Web3 account binding;
7. да оспори злонамерена recovery заявка чрез старото устройство, ако още го
   контролира;
8. да завърши enhanced recovery дори ако нападателят контролира стария ключ и
   се опитва да блокира законната подмяна.

UX може да се доближи до банково приложение чрез passkey/biometric approval,
скрита или спонсорирана gas механика, address book, transaction simulation,
ясни суми/получатели/такси и assisted recovery. Това не създава банкови
гаранции: потвърдена blockchain транзакция обичайно е необратима, няма
автоматичен chargeback или deposit guarantee и smart-contract/token рискът не
изчезва чрез по-добър UX.

### 2.2 Нецели за първата версия

- пълна MetaMask feature parity;
- множество EVM chains и автоматична cross-chain recovery синхронизация;
- seed import/export като default onboarding;
- provider custody или централен master key;
- exchange, swap, bridge, staking, on/off-ramp или portfolio advice;
- on-chain PID, име, ЕГН, certificate, УЕП/КЕП document или reusable identity
  identifier;
- reuse на PID, WIA/KA, УЕП, КЕП или QES activation key като crypto owner key;
- твърдение, че contract-ът сам определя правния статус на УЕП/КЕП;
- silent linking на гражданска идентичност към публичен blockchain адрес.

## 3. Непроменими security и privacy правила

1. **Отделни ключови домейни.** Crypto owner, session, recovery, PID,
   attestation, УЕП и КЕП activation/signature keys са отделни ключове с
   отделни purpose labels, policies и lifecycle.
2. **Без private-key transfer.** Нито smart contract, нито `SVC-WP`,
   `APP-SELFCARE`, `SVC-VAL`, support или audit получава crypto private key.
3. **Без едностранен provider recovery.** Един project backend, HSM key,
   administrator или recovery service не може сам да прехвърли control към
   нов signer.
4. **Без PII on-chain.** On-chain recovery event не съдържа certificate,
   signature container, PID attributes, civil identifier или deterministic
   hash върху low-entropy identity data.
5. **Fail-closed при спор.** Оспорена recovery заявка блокира asset outflow и
   преминава към enhanced resolution; не се приема автоматично нито старият,
   нито новият signer.
6. **Challenge, не вечен veto.** Старият signer може да предизвика dispute, но
   не може безкрайно да предотвратява enhanced recovery, ако е компрометиран.
7. **Точно binding.** Всяко разрешение е еднократно и обвързано поне с chain,
   smart account, recovery epoch, new signer, nonce, policy, срок и contract.
8. **Visible consequence.** Потребителят подписва разбираем recovery intent,
   който показва account, ново устройство, effect, delay и challenge outcome.
9. **No hidden upgrade bypass.** Upgrade/admin път не може да заобиколи
   recovery quorum, delay или owner separation.
10. **Една chain за MVP.** Multi-chain се активира само след доказана
    consistent owner/recovery state стратегия за всяка chain.

## 4. Защо smart account, а не обикновен EOA

При Ethereum externally owned account (`EOA`) адресът е криптографски свързан
с един secp256k1 private key. Ако ключът бъде изгубен без backup, account-ът не
може да смени owner. Ако ключът бъде компрометиран, няма native механизъм за
отнемането му преди нападателят да премести активите.

При smart account asset address-ът е contract address, а разрешените signers и
validation policy са contract state. Това позволява:

- ротация `K1 → K2`, без промяна на asset/account адреса;
- passkey/P-256 или друг approved signature scheme;
- threshold recovery и guardians;
- spending limits, delayed high-value transfer и session keys;
- sponsored gas/paymaster;
- batch execution и atomic approval+action;
- ERC-1271 verification за off-chain Web3 signatures.

[ERC-4337](https://eips.ethereum.org/EIPS/eip-4337) определя account
abstraction execution чрез `UserOperation`, EntryPoint, bundlers и paymasters.
[ERC-1271](https://eips.ethereum.org/EIPS/eip-1271) определя как contract
account потвърждава off-chain signature. [ERC-7579](https://eips.ethereum.org/EIPS/eip-7579)
е candidate modular-account interface, но exact account implementation и
module framework остават отделно решение след audit и compatibility review.

## 5. Концептуална архитектура

```mermaid
flowchart TB
    U["Потребител"] --> W["APP-AND / APP-IOS<br/>Web3 account UX"]
    U --> SC["APP-SELFCARE<br/>independent recovery channel"]

    W -->|"owner/session signatures"| SA["Smart Account<br/>assets + signer policy"]
    W -->|"WalletConnect / provider"| D["Web3 dApp"]
    D -->|"SIWE / transaction request"| W

    SC --> ID["Approved identity proofing<br/>account-bound recovery"]
    ID --> VAL["SVC-VAL<br/>УЕП/КЕП + policy validation"]
    VAL --> RA1["Recovery authority A"]
    RF["User-controlled recovery factor<br/>passkey / guardian / second device"] --> RA2["Recovery authority B or direct proof"]
    WP["SVC-WP<br/>unit hold/revoke/replacement"] --> RA1
    ND["New attested device + K2"] --> RA1

    RA1 -->|"bounded permit"| RM["Recovery module"]
    RA2 -->|"independent proof"| RM
    RM --> SA
    OLD["Old signer K1"] -->|"challenge"| RM

    NOTIF["Independent notification"] <-->|"alert / receipt"| SC
    RM --> OBS["On-chain events + privacy-safe audit"]
```

### 5.1 Trust граници

| Граница | Може | Не може |
|---|---|---|
| Mobile wallet | да генерира/използва owner и session keys; да показва intent | да export-ва ключ по подразбиране или да reuse-ва identity key |
| Smart account | да пази assets и signer/recovery policy | да интерпретира civil identity или правен статус самостоятелно |
| Recovery module | да приложи quorum, delay, challenge и signer rotation | да приема един service/admin като достатъчен root of control |
| `APP-SELFCARE` | да стартира strong recovery сесия независимо от стария device | да вижда wallet contents, private keys или Web3 history |
| `SVC-WP` | да управлява opaque device/account lifecycle и hold/replacement | да custody-ва crypto key или да подписва asset transfer |
| `SVC-VAL` | да валидира exact УЕП/КЕП evidence и policy | да взема сам business/recovery решение или да пази evidence по подразбиране |
| Recovery authorities | да издадат bounded on-chain permit след policy success | една authority да може сама да смени signer |
| `OPS-KEYS` | да пази service permit keys в отделни domains | да пази user asset owner key или universal recovery key |

## 6. Key и account модел

| Обект | Роля | Местоположение | Recovery поведение |
|---|---|---|---|
| `SmartAccount` | постоянен Web3/account/asset адрес | on-chain contract | адресът не се променя при device loss |
| `K1` | текущ active owner signer | старото device secure hardware | deauthorize след final recovery; не се копира |
| `K2` | candidate new owner signer | новото device secure hardware | генерира се локално и се активира след recovery |
| session key | ограничени dApp/session права | device-local | кратък срок; revoke при recovery |
| recovery factor | независимо user доказателство | passkey, второ устройство, hardware key или guardian | не трябва да е достъпно само през изгубения телефон |
| УЕП key | отделен AdES signing key/profile | според одобрения УЕП design | device-bound УЕП на изгубения телефон не е достатъчен за initiation |
| КЕП key | отделен QES key в approved remote-QSCD | QTSP boundary | може да участва само ако auth/recovery е независимо от изгубения unit |
| recovery-authority key | permit signature, не asset key | отделен HSM/admin domain | rotation/quorum; никога едностранен control |

`K1` и `K2` са logical public signers. Exact implementation може да използва
P-256 public key, secp256k1 address, passkey/WebAuthn verifier или audited
account module, но format-ът се избира чрез отделен chain/account ADR.

## 7. Роля на УЕП и КЕП

### 7.1 Какво може да провери contract-ът

Candidate УЕП profile-ът използва P-256. След Ethereum Fusaka mainnet има
`P256VERIFY` precompile на `0x100` по
[EIP-7951](https://eips.ethereum.org/EIPS/eip-7951); редица L2 среди използват
съвместим interface. Това позволява contract-ът евтино да провери:

> даденият P-256 public key е създал валиден ECDSA signature върху exact hash.

Тази проверка **не установява сама**, че резултатът е УЕП или КЕП, че
certificate-ът е бил валиден, че издателят е trusted/qualified, че status или
timestamp са приемливи или че подписващият е правилният recovery subject.

### 7.2 Защо пълният УЕП/КЕП не се валидира on-chain

Legal/technical validation включва signature container/profile, X.509 chain,
EU/national trusted lists, certificate/service qualification, OCSP/CRL,
timestamp, algorithm policy и validation time. Тези входове се променят,
могат да дадат `INDETERMINATE` и не са подходящи за неизменимо публикуване и
парсване в general-purpose smart contract.

[EU Digital Signature Service](https://ec.europa.eu/digital-building-blocks/DSS/webapp-demo/doc/dss-documentation.html)
е candidate validation engine input за `SVC-VAL`; exact policy и version
трябва да бъдат пиновани. По eIDAS КЕП е УЕП, създаден чрез QSCD и базиран на
qualified certificate; произволен валиден ECDSA signature не получава този
статус. [Regulation (EU) No 910/2014](https://eur-lex.europa.eu/eli/reg/2014/910/oj/eng)

### 7.3 Circular dependency при загубен телефон

Текущият УЕП candidate държи non-exportable device key на конкретния телефон.
При истинска загуба този key не е наличен и не може да бъде единственият
recovery initiator. Той е полезен за challenge/cancellation, когато законният
потребител все още контролира старото устройство, но не решава lost-device
recovery самостоятелно.

Primary recovery трябва да включва поне един factor, независим от изгубения
unit:

- remote КЕП с независимо от стария unit authentication/rebind;
- предварително регистриран recovery passkey или hardware security key;
- второ независимо устройство;
- user-chosen guardian;
- assisted high-assurance identity proofing с отделен quorum.

Новоиздаден УЕП върху `K2` може да участва само след независимо доказана
identity/account binding. Не трябва recovery да се обосновава кръгово с УЕП,
който е издаден единствено защото recovery вече е приет.

### 7.4 Candidate verification pipeline

1. Wallet/self-care създава exact human- и machine-readable `RecoveryIntent`.
2. Потребителят го подписва чрез приложим approved УЕП/КЕП или independent
   recovery factor.
3. `SVC-VAL` проверява exact signature profile, certificate/service,
   revocation/time, intent binding и policy.
4. `SVC-WP` проверява opaque account association, lost-device hold и new-device
   activation/attestation prerequisites.
5. Отделни recovery authorities подписват bounded `RecoveryPermit`.
6. Contract-ът проверява quorum/direct user proof, nonce/epoch, deadlines и
   policy hash; той не получава underlying identity evidence.

Ако бъде избрана директна P-256 proof схема, contract-ът може да провери
отделен предварително регистриран recovery public key. Не се публикува
certificate или reusable civil-identity key без отделна unlinkability оценка.

## 8. RecoveryIntent и on-chain permit

Следващите структури са semantic candidate, не wire contract.

### 8.1 User-facing `RecoveryIntent`

| Поле | Правило |
|---|---|
| `intentVersion` | exact supported schema/policy version |
| `smartAccount` | address, който ще запази assets и identity |
| `chainId` | exact target chain; няма implicit multi-chain effect |
| `recoveryEpoch` | текущ monotonic account recovery generation |
| `newSigner` | `K2` public signer/address; private key никога не се включва |
| `newDeviceEvidenceRef` | bounded opaque/one-time reference; не е PII on-chain |
| `reason` | typed reason, например `LOST_DEVICE` или `COMPROMISED_DEVICE` |
| `effect` | ясно: `K1` ще бъде invalidated, `K2` ще стане active signer |
| `challengePeriod` | candidate delay и consequences при challenge |
| `issuedAt` / `expiresAt` | кратък validity interval |
| `nonce` | fresh single-use value |
| `policyHash` | exact reviewed recovery policy |

Wallet-ът показва всички security-relevant полета преди УЕП/КЕП/recovery
подпис. Няма blind signing на opaque bytes.

### 8.2 On-chain `RecoveryPermit`

Permit-ът съдържа само необходимото за contract enforcement:

```text
RecoveryPermitV1 {
  chainId,
  recoveryModule,
  smartAccount,
  recoveryEpoch,
  newSigner,
  nonce,
  validAfter,
  expiresAt,
  policyHash,
  authorizationId
}
```

`authorizationId` е random/opaque identifier. Той не е hash на ЕГН,
certificate, e-mail, phone или друг лесно проверим identity input. Underlying
evidence и detailed validation report остават off-chain под approved minimal
retention и access policy.

Permit-ът се подписва чрез EIP-712-style domain separation или еквивалентен
exact contract encoding. [EIP-712](https://eips.ethereum.org/EIPS/eip-712)
не осигурява replay protection сам, затова contract-ът налага single-use
`nonce`, monotonic `recoveryEpoch`, exact chain/contract binding и expiry.

## 9. Recovery state machine

```mermaid
stateDiagram-v2
    [*] --> ACTIVE_K1
    ACTIVE_K1 --> RECOVERY_PENDING: valid quorum permit for K2
    RECOVERY_PENDING --> ACTIVE_K1: expire / approved cancellation
    RECOVERY_PENDING --> DISPUTED: K1 challenges in T1
    RECOVERY_PENDING --> ACTIVE_K2: T1 passes + finalize
    DISPUTED --> ACTIVE_K1: authorities resolve for current owner
    DISPUTED --> ENHANCED_PENDING: higher quorum resolves for K2
    ENHANCED_PENDING --> ACTIVE_K2: T2 passes + finalize
    ENHANCED_PENDING --> DISPUTED: enhanced proof expires/fails
    ACTIVE_K2 --> [*]
```

### 9.1 State semantics

| State | Asset operations | Допустими security операции |
|---|---|---|
| `ACTIVE_K1` | normal policy | initiate recovery при valid proofs |
| `RECOVERY_PENDING` | fail-closed: receive allowed; outgoing asset operations paused или силно ограничени според approved policy | `challenge`, approved `cancel`, `finalize` след `T1`, `expire` |
| `DISPUTED` | frozen; нито `K1`, нито `K2` прехвърля assets | submit enhanced evidence, resolve, expiry handling |
| `ENHANCED_PENDING` | frozen | challenge evidence review; finalize след `T2` |
| `ACTIVE_K2` | normal policy с `K2` | старите owner/session permissions са invalidated |

`T1` и `T2` са policy values, не фиксирани тук. Работен пример е `T1` между
48 и 72 часа и по-дълъг `T2` при dispute, но точните стойности зависят от
fraud, support, chain-finality, user-harm и legal analysis.

### 9.2 Защо pending state ограничава transfers

Ако `K1` е откраднат, challenge период без asset freeze дава на нападателя
време да изведе средствата. Ако recovery request е злонамерен, freeze създава
временен denial of service за законния owner. Candidate design приема
ограничения, но намалява DoS риска чрез high-assurance permit, един pending
request на epoch, кратък `T1`, notification, prompt challenge и строги
rate/idempotency rules.

Точният баланс между full freeze, daily limit и allowlisted emergency actions
остава отделно решение. Няма silent default, който позволява unrestricted
outflow през recovery delay.

## 10. Основни recovery потоци

### 10.1 Загубено устройство без challenge

```mermaid
sequenceDiagram
    actor U as User
    participant S as APP-SELFCARE
    participant WP as SVC-WP
    participant V as SVC-VAL / Recovery authorities
    participant N as New wallet K2
    participant C as Smart account recovery module

    U->>S: Report lost device + start recovery
    S->>WP: Authenticated hold/recovery initiation
    WP->>WP: Hold old unit; bind opaque account and case
    U->>N: Activate new attested device; generate K2
    U->>V: Sign exact RecoveryIntent / complete independent factor
    V->>V: Validate identity, signature, status, policy and K2 binding
    V-->>C: Quorum RecoveryPermit for K2
    C->>C: RECOVERY_PENDING; freeze/limit outgoing operations
    C-->>U: On-chain request + T1 deadline
    Note over U,C: Independent notifications; no valid K1 challenge
    U->>C: Finalize after T1
    C->>C: Activate K2; increment epoch; revoke K1/session keys
```

### 10.2 Злонамерена recovery заявка, законният owner има `K1`

1. Recovery quorum/authority compromise или identity fraud създава request за
   attacker key `K2x`.
2. Account влиза в `RECOVERY_PENDING`; independent notification достига user.
3. Законният `K1` подписва `challenge` върху exact recovery ID/hash.
4. Account влиза в `DISPUTED` и остава frozen.
5. Recovery authorities оттеглят/отхвърлят request след investigation.
6. Contract връща `ACTIVE_K1`, увеличава anti-replay case counter и прилага
   cooldown/risk controls.

### 10.3 Законна recovery заявка, но нападателят контролира `K1`

1. Законният user преминава recovery и предлага `K2`.
2. Нападателят използва компрометирания `K1`, за да challenge-не.
3. Contract преминава в `DISPUTED`; `K1` не може да премества assets.
4. User преминава enhanced recovery: по-висок identity/signature profile,
   допълнителен independent factor и higher authority quorum.
5. След по-дълъг `T2` contract-ът активира `K2` независимо от повторен `K1`
   veto за същия epoch.
6. `K1` и всички derived session permissions се invalidated terminally.

Старият signer има право да предизвика проверка, но не и permanent censorship.

## 11. Candidate contract/module interface

Имената са илюстративни и не разрешават implementation:

```solidity
interface IRecoveryModuleCandidate {
    function startRecovery(
        RecoveryPermit calldata permit,
        bytes[] calldata quorumProofs
    ) external;

    function challengeRecovery(
        bytes32 recoveryId,
        bytes calldata currentSignerProof
    ) external;

    function cancelRecovery(
        bytes32 recoveryId,
        bytes[] calldata resolutionProofs
    ) external;

    function authorizeEnhancedRecovery(
        EnhancedRecoveryPermit calldata permit,
        bytes[] calldata higherQuorumProofs
    ) external;

    function finalizeRecovery(bytes32 recoveryId) external;
    function expireRecovery(bytes32 recoveryId) external;
}
```

### 11.1 Contract invariants

1. `newSigner != currentSigner` и `newSigner` е валиден за exact account
   signature module.
2. Един `recoveryEpoch` има най-много един active recovery request.
3. Permit за друг chain, contract, account, epoch, signer или policy се
   отхвърля.
4. Used/expired nonce никога не се приема отново.
5. `finalizeRecovery` преди applicable deadline fail-ва.
6. Ordinary finalization при `DISPUTED` fail-ва.
7. Enhanced finalization изисква различим higher quorum/policy, не reuse на
   ordinary permit.
8. Challenge е bound към exact request и current active signer epoch.
9. Pending/disputed state налага одобрения asset-operation restriction във
   всички execution entry points, не само в wallet UI.
10. След success всички old owner/session/module permissions, които policy
    маркира като device-derived, стават невалидни atomically.
11. Recovery event не съдържа PII или raw validation evidence.
12. Upgrade, guardian rotation и recovery-authority rotation имат равен или
    по-силен delay/quorum от owner recovery.
13. Bundler/paymaster outage не променя authorization semantics; user има
    documented alternative submission path.
14. Reorg/idempotent retry не може да активира два signers или да пропусне
    challenge window.

### 11.2 Direct P-256 proof candidate

Ако approved account module използва `P256VERIFY`, той проверява canonical hash,
P-256 `(r,s)` bounds, public key и signature result по EIP-7951. Application
policy трябва допълнително да реши signature malleability, canonical `s`,
WebAuthn/DER-to-raw conversion и exact signed bytes. Generic валиден P-256
signature не се label-ва автоматично като УЕП/КЕП.

## 12. Challenge и dispute governance

### 12.1 Challenge не е cancellation

Самостоятелен `K1` challenge доказва контрол върху current signer, но не
доказва, че `K1` не е откраднат. Поради това той:

- незабавно спира ordinary finalization;
- замразява asset outflow;
- задейства independent notification и fraud case;
- изисква resolution, вместо автоматично да връща пълен control на `K1`;
- не може да се повтаря безкрайно за същия request/epoch.

### 12.2 Resolution за `K1`

Връщане към `ACTIVE_K1` изисква resolution proofs, например оттегляне на
recovery authorization от необходимия quorum и потвърждение, че заявката е
fraud/error. Един compromised service не може сам да restore-не account-а.

### 12.3 Resolution за `K2`

Override на challenge изисква enhanced permit с отделен policy/version,
higher quorum, допълнителен user-controlled factor и `T2`. Старият key няма
втори veto върху същия resolved epoch. Това е необходимо срещу stolen-key DoS.

### 12.4 Неразрешен policy въпрос

Ако enhanced resolution не може да бъде достигнат, fail-safe behavior може да
заключи средства за продължителен период. Автоматично връщане към `K1` е опасно
при stolen key; автоматично преминаване към `K2` е опасно при identity/recovery
fraud. Production policy трябва изрично да избере authority, срок, evidence и
правен route за този terminal dispute. Драфтът не прикрива проблема с
неограничен administrator override.

## 13. Използване на съществуващата инфраструктура

| Съществуваща capability | Candidate reuse | Необходима промяна/ограничение |
|---|---|---|
| `APP-SELFCARE` independent channel | lost-device report, strong session, receipts | отделен crypto recovery UX; без balances/keys/history в portal |
| `SVC-WP` account/unit registry | opaque mapping, hold/revoke/replacement, new-device prerequisites | crypto account mapping е logically separated и purpose-limited |
| `ADP-IDPROOF` | high-assurance fresh identity proof | не публикува stable identity към chain/recovery authorities |
| `APP-AND`/`APP-IOS` secure key facade | `K1`/`K2` generation and user presence | отделен crypto key purpose/profile от PID/УЕП/КЕП |
| `SVC-VAL` | УЕП/КЕП/certificate/status/time validation report | нов exact recovery policy; no boolean-only acceptance |
| `ADP-QTSP` | remote КЕП authorization, ако approved и independently available | КЕП signing и recovery decision остават отделни; няма silent equivalence |
| `ADP-NOTIF` | independent recovery alerts | no address, balance, asset или signature payload в notification |
| `SVC-INCIDENT` | disputed recovery, deadlines, response coordination | не взема on-chain owner decision извън approved authority |
| `OPS-KEYS` | recovery-authority service keys in separate HSM domains | никога user owner key; no universal unilateral recovery key |
| `OPS-OBS`/`OPS-EVIDENCE` | privacy-safe security audit and policy evidence | без wallet address↔civil identity graph в general telemetry |

Текущият [self-care boundary](../components/app-selfcare.md) вече е независим
от изгубения Wallet Unit и забранява key/credential exposure. Текущият
[Wallet Provider](../components/svc-wp.md) вече има opaque account/unit records,
hold, revocation и replacement без key-transfer semantics. Това са подходящи
семантични building blocks, но crypto recovery е нов regulated/security domain
и не се активира чрез implicit reuse на `CTR-024` или `CTR-001`.

## 14. Нови компоненти и външни зависимости

Преди implementation са необходими отделни component/integration decisions за:

- audited smart-account factory и account implementation;
- audited recovery и signature-validation modules;
- ERC-4337 EntryPoint version, bundler и fallback submission;
- paymaster funding, abuse controls и outage behavior;
- EVM RPC/node, chain finality/reorg и event indexing;
- transaction simulation, token/approval decoding и phishing/risk inputs;
- WalletConnect wallet integration и desktop EIP-1193/EIP-6963 provider;
- ERC-1271/SIWE compatibility tests;
- independent recovery-authority/quorum operators;
- smart-contract audit, reproducible deployment, source verification,
  bytecode/codehash allowlist и emergency policy;
- chain-specific P-256/EIP-7951 support and negative tests.

Нито bundler, paymaster, RPC provider, block explorer, WalletConnect relay,
indexer, simulator, token metadata source или recovery authority се приема за
trusted само защото е широко използван.

## 15. Web3 authentication compatibility

Default recoverable account трябва да използва smart-account address за Web3
login, за да запази същата identity binding след `K1 → K2`. SIWE verifier-ът
трябва да поддържа ERC-1271 за contract accounts според
[ERC-4361](https://eips.ethereum.org/EIPS/eip-4361).

Реални dApps могат погрешно да приемат само EOA `ecrecover`. Затова
compatibility matrix трябва да различава:

- standards-compliant SIWE + ERC-1271;
- generic EIP-1193 connection;
- legacy EOA-only login;
- typed-data signatures;
- transaction submission/account abstraction support.

Legacy EOA mode не наследява recovery гаранциите на smart account и трябва да
е advanced/explicit режим с отделно предупреждение. Не се представя като
еквивалентен recoverable account.

## 16. Privacy и data model

### 16.1 On-chain допустими данни

- smart account и new public signer;
- random recovery ID, nonce и monotonic epoch;
- policy hash/version;
- timestamps/deadlines;
- `PENDING`, `CHALLENGED`, `RESOLVED`, `FINALIZED`, `EXPIRED` events;
- recovery-authority public keys или verifier modules, ако profile-ът ги
  изисква.

### 16.2 Забранени on-chain данни

- име, ЕГН, birth date, PID/EAA attribute;
- X.509 certificate или serial number;
- УЕП/КЕП/PAdES/CAdES/JAdES container;
- e-mail/phone/contact destination;
- deterministic identity hash или certificate hash, който позволява лесно
  външно correlation;
- support case ID, internal account ID или validation report;
- reason details, които разкриват лични/incident данни.

### 16.3 Off-chain separation

Civil-identity↔smart-account mapping е personal/linkable D3/D4-adjacent
security data и се държи в отделен purpose-limited recovery domain. То не се
комбинира с PID content, RP presentations, full transaction history или
portfolio analytics. Wallet Provider не получава централен graph на dApps,
balances и transfers. DPIA трябва да разгледа публичната наблюдаемост на
on-chain recovery event и възможното timing correlation с self-care actions.

## 17. Custody и regulatory граница

MiCA включва в custody/control анализа пазенето или контрола върху средства за
достъп до crypto-assets, включително private cryptographic keys. Ако project
operator или един негов backend/HSM key може едностранно да смени owner,
изпрати transfer или заобиколи recovery policy, product-ът не трябва да се
представя като чист self-custody без отделно правно становище.

[Regulation (EU) 2023/1114](https://eur-lex.europa.eu/eli/reg/2023/1114)
е задължителен legal input, но този драфт не прави окончателна qualification.
Допълнително трябва да се анализират transfer service, paymaster, gas funding,
token/payment functionality, AML/TFR, consumer protection, outsourcing,
liability и Bulgarian competent-authority expectations.

Candidate non-custodial safety property е:

> Нито Wallet Provider, нито identity validator, нито recovery authority,
> нито infrastructure administrator може самостоятелно да създаде достатъчен
> on-chain proof за signer rotation или asset transfer.

Организационно отделени services под един и същ ultimate administrator не са
автоматично независим quorum. Separation трябва да се доказва чрез отделни
keys, admin roles, approval domains, operators/guardians и adversarial tests.

## 18. Threat model

| Заплаха | Candidate control | Остатъчен риск/gate |
|---|---|---|
| Изгубен телефон | independent self-care, hold, `K2`, delayed rotation | user трябва да има независим recovery route |
| Откраднат и отключен `K1` | immediate pending freeze, challenge→dispute, enhanced override | attacker може да причинява DoS до resolution |
| Fraudulent identity recovery | УЕП/КЕП policy validation, independent factor, quorum, delay, notice | recovery authorities/identity sources могат да грешат |
| Compromised recovery backend | no unilateral permit; threshold authorities/direct user factor | common admin/supply-chain compromise |
| Compromised mobile release | signed/reproducible release, transaction display, key attestation | targeted UI/signature substitution |
| New-signer substitution | exact intent/permit binding към `K2` и device evidence | compromised display/validator path |
| Replay/cross-chain attack | chain/account/module/epoch/nonce/expiry binding | multi-chain state divergence |
| Old signer drains during delay | contract-enforced restriction, не UI-only freeze | malicious token/module execution paths |
| Permanent malicious veto | challenge creates dispute; higher quorum override | terminal dispute policy still open |
| Malicious upgrade/admin | immutable/timelocked module; equal-or-stronger quorum | governance key compromise |
| Paymaster/bundler outage | alternative submission and fee route | ordinary user may need assisted execution |
| RPC/indexer lies | multiple sources/full validation where required | UX freshness and reorg confusion |
| Public identity correlation | no PII/cert hash on-chain; separate recovery data | timing/address correlation remains |
| Contract defect | independent audits, formal properties, fuzzing, invariant tests | immutable loss/lock risk cannot be zero |

## 19. Verification и negative-test matrix

Минималният PoC/acceptance corpus трябва да включва:

1. legitimate loss: `K2` activates after `T1`, address/assets unchanged;
2. recovery cannot export, reconstruct or reveal `K1`;
3. wrong account, chain, module, epoch, nonce, signer или policy fail-ва;
4. expired/replayed permit fail-ва;
5. finalization before deadline fail-ва;
6. outgoing transfer through every execution path fails in frozen state;
7. legitimate `K1` challenge prevents malicious ordinary finalization;
8. compromised `K1` challenge cannot permanently block valid enhanced
   recovery;
9. insufficient ordinary или enhanced quorum fail-ва;
10. one recovery authority/backend/HSM compromise cannot rotate owner;
11. invalid, revoked, expired, wrong-policy или `INDETERMINATE` УЕП/КЕП never
    produces accepted permit;
12. new signer substitution between WYSIWYS, validation, permit and chain
    fail-ва;
13. P-256 malformed point, `r/s`, encoding и malleability fixtures fail-ват
    according to exact profile;
14. reorg, duplicate submission, bundler retry и concurrent finalize preserve
    single active signer/epoch;
15. authority/module/implementation upgrade cannot bypass delay/quorum;
16. ERC-1271 SIWE continues to validate for same smart-account address after
    `K1 → K2`, while old signatures/sessions obey exact revocation policy;
17. notification outage is visible and applies approved delay/degraded policy;
18. logs, events, telemetry и support contain no prohibited identity,
    certificate, signature or portfolio payload;
19. recovery-authority outage has documented safe liveness behavior;
20. chain/RPC/paymaster outage cannot silently report recovery success.

Property-based/fuzz tests, formal invariant review, independent smart-contract
audit и public testnet adversarial exercise са mandatory promotion gates.
Mainnet deployment с synthetic value не заменя audit; audit не заменя runtime
monitoring и incident response.

## 20. Поетапен rollout

### R0 — решение и threat model

- legal/MiCA/certification-scope workshop;
- choose one EVM chain candidate;
- exact smart-account/recovery standards and implementation review;
- define custody safety property, quorum actors и terminal dispute authority;
- privacy/DPIA model за civil identity↔public address;
- define whether УЕП, КЕП, passkey или guardian участва и как е независимо от
  lost device.

### R1 — isolated local/testnet PoC

- synthetic users, synthetic УЕП/КЕП validator и valueless testnet account;
- `K1 → K2`, freeze, challenge, dispute и enhanced override;
- ERC-1271 SIWE;
- no production recovery authority, PII or real assets.

### R2 — adversarial pilot

- pinned audited account/module candidate;
- independent validators/guardians;
- physical-device loss/theft fixtures;
- bundler/paymaster/RPC outage and reorg drills;
- external contract audit and privacy/security review;
- capped synthetic/test assets only.

### R3 — bounded production decision

- canonical requirements, components, interfaces, risks, acceptance,
  operations and evidence are updated atomically;
- competent legal/regulatory and certification-scope conclusions are recorded;
- audited exact bytecode, deployment, admin/quorum, chain and asset limits are
  approved;
- incident, support, freeze, dispute, loss/liability and exit procedures are
  operationally tested;
- production remains disabled until every release gate is evidenced.

## 21. Отворени решения

1. Smart account ERC-4337 implementation, factory и upgrade model.
2. ERC-7579 или друг recovery-module interface и exact audited version.
3. MVP chain и P-256/EIP-7951 behavior на нея.
4. Owner signer scheme: P-256 passkey, secp256k1 или dual-module profile.
5. Recovery factor, достъпен независимо от изгубения phone.
6. Допустим ли е wallet УЕП като factor и по кой exact non-qualified
   certificate/signature policy.
7. Може ли remote КЕП да бъде използван независимо от изгубения Wallet Unit и
   как се избягва circular rebind.
8. Ordinary и enhanced quorum composition и доказана operator independence.
9. `T1`, `T2`, notification prerequisites и degraded behavior.
10. Pending-state asset policy: full freeze, limits или allowlist.
11. Terminal dispute authority и safe outcome при недостижим quorum.
12. Direct P-256 proof срещу off-chain validation/oracle permit и privacy
    tradeoff.
13. Paymaster funding, abuse, user fees и alternative submission.
14. Multi-chain address/state/recovery strategy след MVP.
15. ERC-1271 compatibility target и legacy EOA policy.
16. Central data classification, retention, DPIA и user notices.
17. MiCA/CASP, TFR/AML, payment, consumer-protection и liability conclusion.
18. Certification impact върху EUDI Wallet binary, source, processes и trust
    mark; companion app срещу logically separated module.
19. Emergency module/authority rotation без unilateral asset-control backdoor.
20. Exit/migration path към друг wallet/account implementation.

## 22. Promotion към каноничната архитектура

Този draft не променя `WAL-*`, `SRV-*`, `CTR-*`, component catalog, release
profile или technology baseline. Ако концепцията бъде одобрена, промяната
трябва атомарно да добави поне:

- governance decision/ADR за product, chain, custody и recovery model;
- нови controlled wallet/service/security/privacy requirements;
- smart-account, Web3 connector, chain/RPC, bundler/paymaster и recovery
  component/integration dossiers;
- versioned contracts за `RecoveryIntent`, validation report и permit;
- journeys за onboarding, SIWE, transfer, loss, challenge и disputed recovery;
- risks, acceptance criteria, traceability и evidence owners;
- separate data-flow/DPIA и certification-scope assessment;
- immutable version pins за chain fork, EntryPoint, account implementation,
  modules, bytecode, WalletConnect/provider protocol и validation policies;
- work packages, independent audits и production-disable gates.

До тогава единствено документация, isolated synthetic fixtures и valueless
testnet research са допустими. Draft status или successful PoC не означава
`IMPLEMENTED`, `VERIFIED`, `COMPLIANT`, self-custodial, certified или legally
approved.

## 23. Reference snapshot

Технически и правни inputs към 19.07.2026 г.:

- [ERC-4337 — Account Abstraction Using Alt Mempool](https://eips.ethereum.org/EIPS/eip-4337)
- [ERC-1271 — Standard Signature Validation Method for Contracts](https://eips.ethereum.org/EIPS/eip-1271)
- [ERC-7579 — Minimal Modular Smart Accounts](https://eips.ethereum.org/EIPS/eip-7579)
- [EIP-7951 — P-256 verification precompile](https://eips.ethereum.org/EIPS/eip-7951)
- [EIP-712 — Typed structured data hashing and signing](https://eips.ethereum.org/EIPS/eip-712)
- [ERC-4361 — Sign-In with Ethereum](https://eips.ethereum.org/EIPS/eip-4361)
- [EU Digital Signature Service documentation](https://ec.europa.eu/digital-building-blocks/DSS/webapp-demo/doc/dss-documentation.html)
- [Regulation (EU) No 910/2014 — eIDAS](https://eur-lex.europa.eu/eli/reg/2014/910/oj/eng)
- [Regulation (EU) 2023/1114 — MiCA](https://eur-lex.europa.eu/eli/reg/2023/1114)

Тези links не са immutable project version pins. Преди promotion exact EIP
status, chain activation, contract implementations, EU/national law,
standards, trusted-list/signature policies и regulatory guidance се записват
в controlled baseline и се проверяват от съответните reviewers.
