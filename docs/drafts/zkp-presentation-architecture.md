# Драфт: privacy-preserving ZKP presentation архитектура

> **Статус:** CONCRETE RECOMMENDATION — NOT ADOPTED
>
> **Версия:** 0.2
>
> **Snapshot:** 03.09.2026 г. (0.1: 20.07.2026 г.)
>
> **Обхват:** общ wallet-side prover / verifier-side verification framework,
> capability negotiation, versioned allowlisted proof profiles и age-over-18
> first slice
>
> **Извън обхват:** одобряване на production/EUDI profile, произволни RP
> circuits, server-side custody/proving, промяна на `CAP-031` pilot status и
> compliance/certification verdict

[← Работни драфтове](README.md)

Този документ предлага конкретна engineering посока за обсъждане. Той не е
приет DEC/ADR, normative standard, production configuration, правно становище,
DPIA, certification verdict или доказателство за съответствие. Не активира
[`CAP-031`](../architecture/capabilities.md#cap-031), не променя
[`WAL-031`](../requirements/wallet.md#wal-031) и не отменя текущия
`DISABLED` pilot state в
[release profiles](../architecture/release-profiles.md).

### Промени в 0.2 спрямо 0.1

Проверка на upstream към 03.09.2026 г. срещу живите EU/Google/OWF
repositories, не срещу локалните копия. Архитектурата не се променя; променят
се фактите, пиновете и един implementation source:

- **Няма „одобрена“ EUDI ZKP схема.** TS4 1.0.1 (2026-01-30, final) остава
  assessment без избор; TS13 1.0.1 (2026-01-30) и TS14 1.0 (2026-02-27) са
  exploratory и се предават на ETSI; ARF 3.0.0 (2026-07-23) няма ZKP промяна.
  Единственият конкретен EU избор е Age Verification Annex B (обновен 07/2026):
  ECDSA Anonymous Credentials = Longfellow върху mdoc. AV blueprint (08/2026)
  обявява ZKP за „preferred presentation method“, не задължителен.
- **Longfellow пинове:** `google/longfellow-zk` v0.9 (2026-03-31), circuits
  версия 7 (от v0.8.6, 2026-01-13), circuits 3/4 deprecated (v0.8.5), breaking
  API за CBOR-encoded attribute values (v0.8.2); libzk е
  `draft-google-cfrg-libzk-02` (2026-07-22). Три външни review-а са затворени:
  Trail of Bits (2025-08-18), ISRG (2025-10-17), Ligero (2025-12-15).
- **Поправен Android/JVM implementation source.**
  `av-lib-android-zkp-age-icao` е ICAO ePassport circuit (RSA-PSS SOD,
  RSA-3072 DSC), не mdoc; EU AV Android app-ът на `main` няма ZKP зависимост.
  Кандидатът за Android prover **и** за JVM verifier в `SVC-VAL` е
  OpenWallet Foundation **Multipaz `multipaz-longfellow`** 0.100.0 (2026-07-08;
  Longfellow 0.9 с bundled circuits от 0.99.0), Kotlin Multiplatform с JVM 17,
  Android, iOS, JS/Wasm targets. iOS остава `av-lib-ios-longfellow-zkp`
  v0.15.0 (2026-07-09), Multipaz-built `MdocZK.xcframework`.
- **Ново verifier изискване (`ZKP-D-023`):** circuit hash се проверява веднъж
  при старт и се кешира — finding от Trail of Bits review-а.
- **Standardisation timing:** ETSI TS 119 476 (parts 2/3) — stable draft
  2026-11-30, публикация 2027-02-28. ARF изискване за „само стандартизирани
  алгоритми“ не може да бъде изпълнено преди 2027; production gate-ът остава.

## 1. Финално предложение

Изграждаме **един общ Privacy-Preserving Proof Framework**, но всеки допустим
predicate се реализира чрез отделен, immutable и независимо прегледан
`ProofProfile`. Не изграждаме универсален език, чрез който relying party (RP)
може да изпрати произволен circuit или израз към телефона.

Архитектурата е следната:

1. Оторизиран issuer издава стандартен PID или attestation credential.
2. Credential-ът и неговите private/holder-binding inputs остават в wallet-а.
3. RP изпраща integrity-protected presentation request по approved
   OpenID4VP/DC API profile с ordered alternatives от предварително разрешени
   proof profiles.
4. Wallet-ът локално избира точен общ profile според credential-а, policy-то,
   платформата и текущия execution context.
5. Телефонът генерира нов randomized и request-bound proof за всяка сесия.
6. `SVC-VERIFIER` управлява RP policy, request, nonce, domain/audience и
   краткоживеещата сесия.
7. `SVC-VAL` проверява proof-а с profile-compatible, deployment-allowlisted
   verifier implementation и връща structured findings, а не само Boolean.
8. RP получава само минималния резултат, например „условието навършени 18
   години е изпълнено“, без дата на раждане и без reusable credential artefact.

Първият experimental profile е `AgeAtLeast18V1` върху отделен age-only mdoc с
issuer-derived `age_over_18=true`. Текущият Longfellow/ECDSA подход е
най-подходящият кандидат за spike, защото може да работи върху вече издаден
ECDSA mdoc без смяна на issuance cryptography. Той не се приема автоматично за
production dependency.

Age profile-ът доказва архитектурата, но framework-ът е общ за бъдещи
equality, set-membership, range, validity, status и composite profiles. Всеки
от тях има собствена семантика, circuit, privacy target, bindings и evidence.
Следователно решението е „общ engine + тесни профили“, а не „един circuit за
всички проверки“.

### 1.1 Решения, които v1 фиксира

| Въпрос | Предложено решение |
|---|---|
| Кой издава ZKP? | Никой не „издава“ presentation proof. Issuer-ът издава credential; wallet-ът генерира fresh proof; verifier-ът го проверява. |
| Къде е prover-ът? | На телефона, в `APP-AND`/`APP-IOS`. Native CPU/RAM изпълняват circuit-а; secure hardware пази и използва holder/device key според profile-а. |
| Има ли backend prover? | Не в production архитектурата. Backend prover би получил witness/credential/use context и би създал custody, correlation и availability boundary. Допустим е само synthetic development harness. |
| Общ ли е framework-ът? | Да. Proof profiles са отделни и allowlisted; няма arbitrary RP predicates. |
| Използва ли се на всеки телефон? | Само ако точният profile е разрешен и може да се изпълни в текущия platform/execution context. |
| Как се договаря? | Чрез exact `profile_id + version + proof-system parameters + circuit digest`, обвързани с integrity-protected request. `supports_zkp=true` не е достатъчно. |
| Какъв е fallback-ът? | `ZKP_REQUIRED`, `ZKP_PREFERRED` или `ZKP_DISABLED`. По-разкриваща алтернатива никога не се изпълнява тихо и изисква ново consent. |
| Какво въвеждаме от самото начало? | Engine interfaces, profile contract, negotiation, lifecycle, disabled gates и test fixtures. Конкретната cryptography остава feature-gated до evidence closure. |

## 2. Privacy цел и граници на твърдението

Целта не е само да скрием raw атрибута. Целта е presentation-ът да постигне
едновременно:

- **data minimisation** — RP научава само резултата от разрешения predicate;
- **issuer authenticity** — резултатът произлиза от credential на допустим
  issuer;
- **holder possession** — доказващият контролира допустимия holder/device
  binding без да разкрива stable cross-RP key;
- **freshness и anti-replay** — proof-ът е валиден само за конкретната
  request/session;
- **verifier-to-verifier unlinkability** — различни RP не получават стабилен
  криптографски artefact, чрез който да свържат две представяния;
- **issuer/verifier unlinkability, когато profile-ът го обещава** — issuer или
  status service не участва online във всяка presentation транзакция;
- **explicit residual leakage** — issuer group, credential type, profile,
  predicate result и други публични inputs са предварително описани.

Това е по-силна цел от „не изпращаме дата на раждане“. Подписан
`age_over_18=true` claim вече е добра минимизация, но ако се изпраща вътре в
един и същ issuer-signed envelope, със стабилен holder key, signature, MSO,
status index или validity pattern, colluding verifiers могат да разпознаят
същия credential.

### 2.1 Сравнение на практическите варианти

| Вариант | Какво вижда RP | Unlinkability | Сложност | Препоръчана употреба |
|---|---|---:|---:|---|
| Raw `date_of_birth` | Точната дата | Няма | Ниска | Само когато точната дата е законно и функционално необходима; не за обикновен age gate |
| Подписан `age_over_18=true` чрез mdoc/SD-JWT | Само Boolean claim, но и reusable credential artefacts | Ограничена/profile-dependent | Ниска–средна | MVP и fallback за известни RP, ако threat model-ът приема linkability |
| One-time/batch age credentials | Boolean плюс еднократен artefact | По-добра, ако issuance/status са правилно проектирани | Средна; issuer lifecycle е по-тежък | Практична privacy алтернатива преди production ZKP |
| Randomized ZKP върху age-only credential | Predicate result и profile-defined public inputs | Най-силната цел от разглежданите варианти | Висока; mobile, circuit, status и review разход | Анонимни или чести cross-RP age gates с висока correlation чувствителност |

Изводът е условен:

- за единична проверка от позната страна signed derived claim може да е
  достатъчно privacy-preserving;
- за многократни age gates при различни, потенциално colluding RP — не е
  достатъчно, ако credential presentation-ът носи стабилни artefacts;
- ZKP има смисъл, когато unlinkability е реално изискване, а не само
  маркетингов label.

### 2.2 Какво ZKP не скрива

Дори перфектният credential proof не премахва correlation чрез:

- IP адрес, TLS/network metadata, timing и размер на трафика;
- browser/device fingerprinting, cookies и advertising identifiers;
- account login, payment instrument, e-mail, телефон или delivery address;
- уникален RP-specific workflow или рядък predicate/profile;
- поведението на потребителя преди и след presentation-а;
- malicious issuer watermarking чрез уникални schema, validity или public
  metadata choices.

Затова документът не използва „anonymous“ като безусловно свойство на цялата
услуга. Всеки profile декларира точния си unlinkability target и residual
linkability.

## 3. Термини и две различни predicate семейства

| Термин | Значение тук |
|---|---|
| Credential | Issuer-signed PID или attestation, държан от wallet-а |
| Witness | Тайните inputs за proof-а: credential content/signature, private values, randomness и приложимото holder-binding evidence |
| Proof | Fresh криптографски artefact, генериран от wallet-а за конкретна verifier request |
| Proof system | Криптографската система и нейният exact implementation/version |
| Statement | Формалното твърдение, което circuit-ът доказва |
| Proof profile | Immutable contract за semantics, credential format, circuit, bindings, status, privacy, limits и evidence |
| Prover | On-device engine, който създава proof-а |
| Verifier | Engine, който проверява proof-а; business decision-ът на RP остава отделен |

Framework-ът различава задължително:

1. **`ISSUER_DERIVED`** — issuer-ът вече е подписал derived claim, например
   `age_over_18=true`; ZKP скрива credential-а и доказва, че claim-ът е налице
   и е истински.
2. **`WALLET_EVALUATED`** — credential-ът съдържа скрита source стойност, а
   circuit-ът изчислява equality/range/set predicate, например
   `date_of_birth <= approved_cutoff`.

Selective disclosure на `ISSUER_DERIVED` Boolean не е само по себе си ZKP.
ZKP върху същия Boolean добавя най-вече randomized/unlinkable presentation.
`WALLET_EVALUATED` profile дава по-голяма гъвкавост, но е по-сложен за
semantics, trusted time, circuit review и performance.

## 4. Стандарти и interoperability към snapshot датата

Стандартите са достатъчно развити за transport, основните credential формати
и някои domain attributes. Няма завършен общ стандарт за именуване,
договаряне и проверка на всички възможни ZKP predicates и circuits.

| Слой | Артефакт и статус към 03.09.2026 г. | Какво използваме | Какво остава извън него |
|---|---|---|---|
| Issuance/presentation transport | [OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html), [OpenID4VP 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) и [HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html) са Final Specifications | Standard issuance/request/presentation transport, DCQL, nonce, wallet/verifier metadata и format negotiation | Не определят общ ZKP proof system, predicate semantics, circuit encoding или lifecycle registry |
| CBOR credentials | [ISO/IEC 18013-5:2021](https://www.iso.org/standard/69084.html) и [ISO/IEC TS 18013-7:2025](https://www.iso.org/standard/91154.html) | mdoc structure, issuer/device authentication и remote presentation building blocks | Не дават generic unlinkable predicate profile |
| JSON selective disclosure | [RFC 9901](https://datatracker.ietf.org/doc/html/rfc9901) е IETF Standards Track RFC | SD-JWT selective disclosure и optional key binding | RFC-ът изрично не дава anonymous-credential unlinkability срещу colluding issuer/verifiers |
| SD-JWT VC | [IETF SD-JWT VC](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/) остава Internet-Draft | Type metadata и VC processing само чрез точно пинната версия от приет profile | Не се третира като стабилен generic ZKP contract |
| Age credential | [EU Age Verification Annex A](https://github.com/eu-digital-identity-wallet/av-doc-technical-specification/blob/main/docs/annexes/annex-A/annex-A-av-profile.md) и [EUDI PID Rulebook](https://eudi.dev/1.9.0/annexes/annex-3/annex-3.01-pid-rulebook/) | Age-only mdoc и стандартизирани `age_over_18`/`age_over_NN` semantics | Не са общ каталог за всички predicates |
| Age ZKP | [EU Age Verification Annex B](https://github.com/eu-digital-identity-wallet/av-doc-technical-specification/blob/main/docs/annexes/annex-B/annex-B-zkp.md), обновен 07/2026; [AV blueprint](https://ageverification.dev/) 08/2026 | Единственият конкретен EU избор: ECDSA Anonymous Credentials (Longfellow) върху mdoc, след оценка на BBS+, BBS+/ECDSA, pairing-free BBS+, Crescent; цитира трите затворени review-а, Rust реализация, iOS 27+/Android 10+ и deployments в Google Wallet, wwWallet, Multipaz | ZKP е „preferred“, не задължителен; избор за age-verification слоя, не general EUDI ZKP profile |
| EUDI ZKP requirements | [EUDI ARF high-level requirements](https://eudi.dev/2.4.0/annexes/annex-2/annex-2-high-level-requirements/) | Desired functions: hidden claims, validity, status, holder binding, trusted issuer и related-credential proofs | Не избират proof system и не задават circuit IDs, wire encoding или conformance vectors |
| ZKP technical assessment | [EUDI TS4](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts4-zkp.md) 1.0.1, 2026-01-30, final | Maturity/security comparison на BBS+, BBS#/SAAC, BBS с ECDSA PoP, anonymous credentials from ECDSA и Crescent | Не е сам по себе си implementable production profile; изрично не намира напълно подходяща и зряла схема за пряка EUDI интеграция |
| ZKP arithmetic circuits | [EUDI TS13](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts13-zksnarks.md) 1.0.1, 2026-01-30, exploratory → ETSI | Рамката, под която стои този драфт: circuits без trusted setup, mdoc **и** SD-JWT VC, proof versioning чрез SHA-256 на circuit-а; Longfellow, Ligero, Bulletproofs, ZKAttest са позволени реализации | Не мандатира имплементация; не е standard; verifier allowlisting остава project overlay |
| ZKP multi-message signatures | [EUDI TS14](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts14-zkps-from-mms.md) 1.0, 2026-02-27, exploratory → ETSI TS 119 476-2 | Допълващ път (BBS на pairing-friendly curves; phase-1 ECDSA/Schnorr bridging за device binding) за бъдещи BBS-издадени credentials | Изисква BBS-compatible issuance; не е drop-in върху ECDSA mdoc |
| ETSI standardisation | ETSI TS 119 476 parts 2/3 (draft 06/2026) | Целевият standards дом за TS13/TS14; stable draft 2026-11-30, публикация 2027-02-28 | Преди публикацията ARF изискването „само стандартизирани алгоритми“ не е изпълнимо — production gate |
| Attribute/schema catalogue | [EUDI TS11](https://eudi.dev/latest/technical-specifications/ts11-interfaces-and-formats-for-catalogue-of-attributes-and-catalogue-of-schemes/) | Credential/attribute/schema/rulebook semantics и authoritative snapshots | Не е predicate/circuit/verification-key registry |
| ZKP privacy guidance | [ISO/IEC 27565:2026](https://www.iso.org/standard/80398.html) е публикуван International Standard | Threat model, privacy/security guidance и functional requirements | Не задава wire protocol или конкретна interoperable схема |
| BBS | [W3C BBS Cryptosuite](https://www.w3.org/TR/vc-di-bbs/) е Candidate Recommendation Draft; [CFRG BBS](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bbs-signatures) е IRTF draft | Възможен бъдещ plug-in за credentials, издадени с BBS signatures, с unlinkable selective disclosure | Не работи прозрачно върху текущ ECDSA mdoc issuance и не дава arbitrary range predicates |
| Longfellow | [Google Longfellow ZK](https://github.com/google/longfellow-zk) v0.9 (2026-03-31), circuits v7, main активен към 2026-09-03; [libzk draft-02](https://datatracker.ietf.org/doc/draft-google-cfrg-libzk/) (2026-07-22) е individual submission без formal standing; [reviews](https://google.github.io/longfellow-zk/docs/reviews/): Trail of Bits 2025-08-18, ISRG 2025-10-17, Ligero 2025-12-15, всички findings затворени | Exact PoC кандидат върху existing ECDSA mdoc; review-ата са вход за gate 5, не негов заместител | Всеки statement изисква exact circuit; circuits 3/4 са deprecated; v0.8.2 смени API-то към CBOR-encoded attribute values; production assurance не е окончателно установена |
| Multipaz | [OWF Multipaz](https://github.com/openwallet-foundation/multipaz) 0.100.0 (2026-07-08); `multipaz-longfellow` bundle-ва Longfellow 0.9 с circuits (от 0.99.0, 2026-05-04); targets JVM 17, Android 26+, iOS, JS/Wasm | Кандидат за Android `ProofEngine` adapter **и** за JVM verifier adapter в `SVC-VAL`; iOS wrapper-ът вече е Multipaz-built | Не е EU-owned; pin/SBOM/licence graph и independent review остават gates |
| Rust реализация | [ISRG zk-cred-longfellow](https://github.com/abetterinternet/zk-cred-longfellow), активен (2026-08-27), без releases, UniFFI Kotlin/Swift и Wasm bindings | Оценен като алтернативен verifier/prover target за interoperability evidence (`ZKP-D-021`) | Зрялост и interop с C++ proof format незаявени; не е dependency |

Версионираните EUDI линкове в таблицата са evidence snapshots, а не
предложение да се смесят несъвместими редакции. Adoption трябва да pin-не един
съгласуван набор от exact ARF/TS/rulebook commits и да документира
compatibility/migration към по-новите версии.

### 4.1 Практически стандартен минимум

Production core следва да остане стандартен там, където стандартът е зрял:

- OpenID4VCI за issuance transport;
- OpenID4VP/DCQL и приложимия HAIP profile за presentation transport;
- exact-pinned mdoc или SD-JWT credential format;
- TS11/rulebook snapshot за credential и attribute semantics;
- ISO/IEC 27565 и EUDI high-level requirements като security/privacy baseline.

Временният project-owned слой е единствено namespaced
`ProofProfileRegistry`, който свързва тези стандартни artefacts с exact proof
semantics и implementation evidence. Той има migration mapping към бъдещ
EUDI/ISO/IETF еквивалент и не се представя като нов общ стандарт.

## 5. Целева архитектура

```mermaid
sequenceDiagram
    participant I as Authorized issuer
    participant W as Wallet
    participant U as User
    participant P as On-device ProofEngine
    participant V as SVC-VERIFIER
    participant VAL as SVC-VAL
    participant C as Embedded policy + signed trust/status inputs

    I->>W: Standard signed credential
    Note over W,C: Signed profile, trust and privacy-preserving status artefacts refresh asynchronously outside the presentation transaction
    V->>W: Integrity-protected request, purpose, ordered proof profiles, nonce, domain and audience
    W->>W: Validate RP, policy, credential and local profile capability
    W->>U: Show exact predicate, RP, purpose, outputs and fallback
    U->>W: Explicit consent
    W->>P: Private witness plus exact profile and request bindings
    P-->>W: Fresh randomized proof
    W->>V: Proof plus selected profile/snapshot identifiers
    V->>VAL: Bounded exact-profile verification request
    VAL->>C: Read exact release-bound policy and pinned trust/status inputs locally
    C-->>VAL: Unsigned embedded policy + signed artefacts and freshness
    VAL-->>V: Transient authenticated CTR-011 findings; no reusable projection
    V-->>V: RP-specific business policy, separate from proof validity
    V-->>W: Minimal outcome
```

Issuer-ът не вижда всяка presentation. Verifier-ът не получава credential
witness. Wallet Provider backend-ът не получава нито едното. Profile, trust и
status material се обновяват чрез signed, cacheable и по възможност
uncorrelated artefacts, а не чрез subject-specific callback по време на proof.

### 5.1 Component allocation

| Component | Отговорност в предложението |
|---|---|
| `SVC-PID`, `SVC-ATTEST` или външен оторизиран issuer | Издава стандартен credential и приложимите issuer-derived claims; не генерира per-use proof |
| `APP-AND`, `APP-IOS` | Притежава `ProofEngine`, локалната capability оценка, witness handling, consent, circuit store и proof generation |
| Secure-key facade / WSCA/WSCD | Извършва profile-defined holder/request-binding операция и user-presence gate; не се приема, че изпълнява тежкия ZKP circuit |
| `PKG-RP-SDK` | Позволява само policy-valid, минимизирани request alternatives и обработва typed result |
| `SVC-VERIFIER` | Притежава short-lived session, authenticated request, RP/purpose policy, nonce/domain/audience, negotiation и минимизиран result |
| `SVC-VAL` | Изпълнява profile-compatible verifier от release-local exact build allowlist в изолиран engine и връща отделни cryptographic, issuer, schema, binding, status и profile findings |
| `SVC-CATALOG` | Публикува authoritative TS11 snapshots и ясно namespaced local profile projection; не изпълнява circuit и не приема RP executable content |
| `SVC-TRUST`, `SVC-STATUS` | Доставят signed/cacheable trust и status material без central presentation graph или stable subject lookup |
| `PKG-POLICY` | Дефинира versioned profile lifecycle, fallback, privacy, limits и approval vocabularies; не взема legal/business решение |
| `PKG-CONTRACTS` | Дефинира wire schemas, profile identifiers, typed errors, compatibility rules и synthetic fixtures |
| `PKG-TESTKIT` | Държи positive/negative/interoperability/unlinkability/performance suites и independent-target fixtures |

Тази allocation следва съществуващите граници на
[`SVC-VERIFIER`](../components/svc-verifier.md),
[`SVC-VAL`](../components/svc-val.md),
[`PKG-POLICY`](../components/pkg-policy.md),
[`PKG-CONTRACTS`](../components/pkg-contracts.md) и
[`SVC-CATALOG`](../components/svc-catalog.md). Не се въвежда нов central prover
service.

Candidate implementation sources към 03.09.2026 г. (release-local allowlist,
не wire identity):

| Adapter | Candidate source | Бележка |
|---|---|---|
| Android `ProofEngine` | Multipaz `multipaz-longfellow` 0.100.0 (Longfellow 0.9, bundled circuits v7) | `av-lib-android-zkp-age-icao` е ICAO ePassport circuit и **не** е mdoc път |
| iOS `ProofEngine` | `av-lib-ios-longfellow-zkp` v0.15.0 (Multipaz-built `MdocZK.xcframework`) | initial development release, не за production |
| `SVC-VAL` verifier | Multipaz `multipaz-longfellow`, JVM target | премахва нуждата от собствен JNI върху C++ ядрото |
| Independent target | ISRG `zk-cred-longfellow` (Rust) | само за `ZKP-D-021`, след interop проверка |

### 5.2 Защо prover-ът е на телефона

Backend prover трябва да получи поне част от private witness-а или да има
достъп до credential-а. Това би:

- нарушило wallet/device custody boundary;
- създало централен журнал на RP, predicate, време и holder context;
- превърнало availability на backend-а в prerequisite за privacy proof;
- изисквало нови encryption, remote attestation, deletion и insider controls;
- направило unlinkability claim-а зависим от operator trust.

On-device proving държи witness-а близо до credential-а и user consent-а.
Тежкото доказване обикновено се извършва от CPU/native library; Secure
Enclave/StrongBox/друг WSCD пази key-а и участва в holder-binding операцията.
Наличие на secure hardware само по себе си не означава, че устройството може
да изпълни даден proof profile в допустимите memory/latency limits.

## 6. `ProofProfileRegistry`

`ProofProfileRegistry` е логически, versioned registry contract, не непременно
нова runtime услуга. Signed registry snapshot-ът съдържа регистрирани immutable
definitions и отделните им signed states; наличието не означава approval.
Wallet-ът активира само definition/state/deployment-policy комбинация, която
е разрешена за текущия release. Circuit binary и verifier artefacts се
доставят чрез reviewed wallet/verifier release или отделен signed artefact
channel и се проверяват по digest.

Registry-то разделя три различни artefact-а. `ProfileDefinition` е immutable
interoperability identity; `ProfileState` носи сменяемия signed approval/block
state; `ProfileDeploymentPolicy` allowlist-ва конкретните reviewed builds и
platform contexts за даден release. Минималният model е:

```yaml
# Immutable ProfileDefinition
kind: ProfileDefinition
profile_id: bg.openwallet.zkp.age-over-18.mdoc
version: 1

statement:
  semantic_id: age-at-least-18
  kind: ISSUER_DERIVED # or WALLET_EVALUATED
  operator: equals
  allowed_parameters: [true]
  human_readable_labels: [bg, en]
  input_mapping:
    public_order: [profile_ref, request_transcript, issuer_key, trusted_time]
    private_order: [credential, issuer_signature, holder_binding_evidence]
    canonical_encoding: <exact-contract>

credential:
  format: mso_mdoc
  type: eu.europa.ec.av.1
  namespace_and_claim: eu.europa.ec.av.1 / age_over_18
  schema_or_catalogue_snapshot: <immutable-ref>
  canonical_encoding: <exact-profile>
  issuer_trust_profile: <immutable-ref>

cryptography:
  algorithm_specification: <immutable-standard-or-reviewed-spec-ref>
  proof_system: longfellow-libzk-v1
  proof_system_version: <exact-version> # candidate: google/longfellow-zk v0.9 (2026-03-31), draft-google-cfrg-libzk-02
  security_parameter: <exact-value> # candidate: circuits v7 rate-7 proof, 132 columns, ~109-bit
  circuit_digest: <digest> # SHA-256 на exact v7 circuit; TS13 versioning rule
  verification_artifact_digest: <digest>
  setup_or_srs_provenance: none-or-exact-ref
  digest_algorithms: [<exact-algorithm-identifiers>]
  randomness_profile: <exact-profile>
  proof_wire_encoding: <exact-contract>
  transcript_construction: <exact-contract>
  domain_separation_tag: <exact-value>

bindings:
  transport_binding_profile: <immutable-ref>
  authenticated_request_digest: required-by-transport-profile
  nonce: required-by-transport-profile
  domain_or_origin: required-by-transport-profile
  audience: required-by-transport-profile
  session_transcript: required-by-transport-profile
  holder_binding: <exact-unlinkable-profile>
  trusted_time_policy: <immutable-ref>

status:
  mode: unlinkable_non_revocation # or approved_short_lived_no_revocation
  mechanism: <exact-profile>
  freshness: <duration-and-source>
  privacy_target: no-stable-index-and-no-per-use-callback
  public_root_binding: <exact-rule>
  allowed_success_result: VALID # or NOT_APPLICABLE_APPROVED_SHORT_LIVED

privacy:
  revealed_outputs: [predicate_result]
  unlinkability_target: verifier-to-verifier
  allowed_linkable_metadata: <explicit-list>
  adaptive_query_policy: <immutable-ref>
  disclosure_budget: <immutable-ref>

transport:
  channel: openid4vp
  dcql_mapping: <exact-contract>
  response_format: <exact-contract>
  minimum_wallet_contract: <version>
  minimum_verifier_contract: <version>

fallback:
  allowed_alternative_profiles: [<profile-id-and-version>]

limits:
  max_request_size: <bytes>
  max_proof_size: <bytes>
  prover_peak_memory: <bytes>
  prover_time_budget: <duration>
  verifier_memory_budget: <bytes>
  verifier_time_budget: <duration>

---
# Signed registry envelope; digest covers only the canonical definition payload
kind: ProfileDefinitionEnvelope
profile_id: bg.openwallet.zkp.age-over-18.mdoc
profile_version: 1
payload_canonicalization: <exact-contract>
payload_digest_algorithm: sha-256
payload_digest: <digest>
signature_algorithm: <exact-algorithm>
signing_key_id: <registry-key-ref>
signature_coverage: envelope-fields-except-registry_signature
registry_signature: <signature>

---
# Mutable state with immutable history
kind: ProfileState
profile_definition_ref: <profile-id-version-definition-digest>
assurance_state: EXPERIMENTAL # REVIEWED | APPROVED | DEPRECATED | BLOCKED
effective_at: <timestamp>
expires_at: <timestamp-or-null>
supersedes_state_digest: <digest-or-null>
cryptographic_review: <immutable-ref>
privacy_threat_model: <immutable-ref>
conformance_suite_digest: <digest>
status_risk_decision: <immutable-ref-or-not-applicable>
state_signature: <signature-over-canonical-fields-except-this-field>

---
# Release-local deployment policy; not part of wire/profile identity
kind: ProfileDeploymentPolicy
profile_definition_ref: <profile-id-version-definition-digest>
release_id: <immutable-ref>
release_use_policy: ZKP_DISABLED # ZKP_PREFERRED | ZKP_REQUIRED
allowed_prover_build_digests: [<digest>]
allowed_verifier_build_digests: [<digest>]
supported_platform_contexts: [<coarse-classes>]
implementation_and_build_provenance: [<immutable-ref>]
physical_device_matrix: <immutable-ref>
policy_signature: <signature-over-canonical-fields-except-this-field>
```

### 6.1 Immutable identity и lifecycle

Следните промени винаги създават нов profile version:

- predicate semantics или allowed parameter domain;
- credential format/type/schema/canonical encoding;
- public/private input mapping;
- proof system, circuit, verification semantics/artefact или security
  parameter;
- public/private input order, canonical encoding, wire encoding, transcript,
  digest algorithm или domain-separation rule;
- request, holder, time, issuer, trust или status binding;
- unlinkability target или позволено residual leakage;
- набор от допустими fallback profile alternatives;
- resource/security limits с interoperability ефект.

`ProfileDefinition` никога не се заменя in place. `ProfileState` е нов,
подписан и append-only state record, който сочи exact definition и може да го
маркира `EXPERIMENTAL`, `REVIEWED`, `APPROVED`, `DEPRECATED` или `BLOCKED`.
`ProfileDeploymentPolicy` е отделна ос с
`ZKP_DISABLED | ZKP_PREFERRED | ZKP_REQUIRED`. Така криптографски прегледан
profile може още да е disabled за даден release, а experimental profile никога
не става production само защото library е налична.

Implementation/build digest не участва в interoperable wire identity. Един
независим prover или verifier трябва да може да реализира същата
`ProfileDefinition` с различен build digest. Всеки конкретен release обаче
allowlist-ва exact reviewed prover/verifier builds чрез
`ProfileDeploymentPolicy`; промяната на build не променя profile version, ако
observable semantics и conformance остават същите.

### 6.2 Circuit distribution invariant

Wallet-ът никога:

- не изтегля circuit от RP request;
- не компилира произволен predicate, даден от RP;
- не приема непознат verification key/SRS/setup material;
- не избира „най-близка“ несъвместима версия;
- не изпълнява dynamically generated executable content само защото digest е
  посочен в catalogue metadata.

RP може да посочи само profile IDs от signed и локално allowlisted domain.
Локалният wallet/verifier release трябва да съдържа exact matching artefact или
да отхвърли profile-а.

## 7. Capability negotiation и conditional execution

Поддръжката се оценява **per profile и per execution context**, а не чрез
глобален Boolean `supports_zkp`.

### 7.1 Selection algorithm

1. `SVC-VERIFIER` създава profile-defined integrity-protected request с RP
   identity, purpose, nonce, domain/origin, audience, expiry и ordered
   acceptable profiles. Remote v1 изисква signed request; DC API/proximity
   profile може да използва друг изрично пиннат authenticated request binding.
2. Wallet-ът валидира request authentication/integrity по exact transport
   profile, както и приложимите RP registration/certificate и intended-use
   policies, преди да оценява ZKP.
3. Wallet-ът локално пресича request alternatives с:
   - наличния credential и exact schema;
   - локално approved/allowed profile versions;
   - наличния proof engine, circuit и verifier contract;
   - platform/ABI и main-app/extension execution context;
   - holder-binding hardware и user-presence policy;
   - status/trust freshness;
   - текущи memory, thermal, battery и time budgets.
4. Wallet-ът избира точно един profile или връща coarse typed failure.
5. Избраният `profile_id`, version, circuit digest и public parameters се
   включват в request/proof binding.
6. Verifier-ът отхвърля proof за друг profile, altered parameter или друга
   сесия, дори cryptographic verification изолирано да изглежда успешна.

Това е умишлено по-строг project overlay. Текущият EU Age Verification
profile допуска request-by-value и не изисква JAR/client authentication или RP
registration. Remote v1 тук изисква signed request и project RP policy;
следователно не твърди vanilla interoperability с такъв по-слаб AV flow.
DC API и proximity alternatives трябва да дефинират собствен authenticated
binding tuple, вместо механично да копират remote полетата.

Логически:

```text
eligible_profiles = authenticated_request_alternatives
  ∩ local_allowlist
  ∩ credential_compatibility
  ∩ installed_exact_artefacts
  ∩ platform_execution_policy
  ∩ current_resource_and_status_policy
```

### 7.2 Anti-fingerprinting правило

Към RP се връщат само избраният profile или coarse error от versioned enum.
Не се изпращат:

- phone model, RAM, CPU, OS patch level или battery state;
- benchmark резултат и причина за resource failure;
- пълният списък с инсталирани circuits/credentials;
- secure-hardware vendor/model извън строго необходимия approved assurance
  result.

Подробната причина остава локална и може да се покаже на user. Това намалява
capability fingerprinting, без да прикрива failure като success.

### 7.3 Fallback и downgrade policy

| Mode | Поведение при липса/отказ на общ ZKP profile |
|---|---|
| `ZKP_REQUIRED` | Fail closed; показва се alternative access path извън ZKP flow. Не се разкрива credential. |
| `ZKP_PREFERRED` | Wallet-ът може да предложи само предварително подписана и policy-approved алтернатива, например age-only signed Boolean. Показва нов disclosure preview и иска отделно consent. |
| `ZKP_DISABLED` | Използва се стандартният non-ZKP flow според неговата собствена policy и consent. |

Никога няма автоматичен fallback към raw `date_of_birth` или друг source
attribute. Retry не може да смени predicate, threshold, audience, RP, purpose
или alternative set извън първоначалната integrity-protected request. Stripping на
ZKP alternative, profile substitution и downgrade към по-разкриващ формат са
typed failures съгласно [`WAL-031`](../requirements/wallet.md#wal-031) и
[`ACC-049`](../requirements/acceptance-criteria.md#acc-049).

### 7.4 Hardware и platform policy

Да, profile-ът може да се прилага само при поддържан хардуер и отсрещна страна,
но eligibility не трябва да се свежда до „има Secure Enclave/StrongBox“.
Проверяват се отделно:

- secure key/user-presence capability за exact holder-binding profile;
- native prover ABI и release-local allowlisted implementation/build digest;
- peak memory и execution-time envelope в main app или extension;
- lifecycle/blocklist freshness;
- verifier support за същия profile/circuit/version;
- physical-device evidence за съответния coarse device class.

Когато extension няма достатъчно ресурси, допустимият fallback е само local,
OS-mediated handoff към main app на същото устройство с ново/валидно user
interaction и запазени request bindings. Silent push, APNs/FCM, cloud relay,
presentation-time phone-home и backend prover са забранени. Ако local handoff
не е възможен, profile-ът е `UNSUPPORTED_IN_CURRENT_CONTEXT` и се прилага
изричната `ZKP_REQUIRED`/`ZKP_PREFERRED` policy.

Първият spike може да ограничи transport-а до remote OpenID4VP. Proximity
presentation по ISO/IEC 18013-5 използва същия logical framework, но изисква
отделно пиннат transport subprofile, session transcript и offline
trust/status/freshness policy. Remote успех не се отчита автоматично като
proximity interoperability.

## 8. Първи profile: `AgeAtLeast18V1`

### 8.1 Candidate contract

| Поле | Candidate стойност |
|---|---|
| Project profile ID | `bg.openwallet.zkp.age-over-18.mdoc`, version `1` |
| Profile state | `EXPERIMENTAL`, с `ZKP_DISABLED` deployment policy извън synthetic spike/pilot gate |
| Credential | Отделен age-only mdoc по exact-pinned EU Age Verification profile |
| Credential type | `eu.europa.ec.av.1` |
| Statement kind | `ISSUER_DERIVED` |
| Private fact | Issuer-signed `age_over_18=true` в валиден credential |
| Public result | `age_at_least_18=true` плюс минималните profile/request assurance identifiers |
| Proof candidate | Exact Longfellow/ECDSA mdoc profile/circuit: `google/longfellow-zk` v0.9, circuits v7, `draft-google-cfrg-libzk-02`; доставен през Multipaz `multipaz-longfellow` 0.100.0 (Android, JVM verifier) и `av-lib-ios-longfellow-zkp` v0.15.0 (iOS). Конкретните prover/verifier builds са release-local allowlist, не wire identity |
| Session binding | Exact transport-profile tuple; remote project overlay използва signed request digest, nonce, domain/origin, audience и session transcript |
| Holder binding | Possession на credential-bound key без stable cross-RP public key disclosure; exact mechanism остава approval gate |
| Status | Synthetic PoC: `NOT_EVALUATED_SYNTHETIC_ONLY`. Production: exact unlinkable status profile или изрично approved short-lived/no-revocation profile с `NOT_APPLICABLE_APPROVED_SHORT_LIVED` |

### 8.2 Какво точно доказва profile-ът

Production `VALID` може да бъде върнат само ако verifier-ът установи всички
следващи твърдения:

1. wallet-ът държи credential от issuer, допустим по exact trust profile;
2. credential signature и canonical structure са валидни;
3. credential-ът съдържа issuer-derived `age_over_18=true`;
4. credential-ът е във валидния си период според exact trusted-time policy;
5. holder-binding условието на profile-а е изпълнено;
6. proof-ът е fresh и е създаден за exact authenticated transport binding,
   включително приложимите request digest, nonce, domain/origin, audience и
   session transcript;
7. status finding-ът е `VALID` по approved unlinkable status mechanism или
   `NOT_APPLICABLE_APPROVED_SHORT_LIVED` по изрично approved short-lived risk
   profile; всички други status findings блокират success.

Synthetic PoC без approved unlinkable holder binding или production status
връща отделни typed findings, например `proof_cryptography=VALID`,
`holder_binding=EXPERIMENTAL_NOT_APPROVED`,
`status=NOT_EVALUATED_SYNTHETIC_ONLY` и `overall=NON_PRODUCTION`. Този резултат
не може да бъде преобразуван в production success или RP business acceptance.
Неизвестен/stale/not-evaluated status или unresolved holder binding винаги
блокира production `VALID`.

RP не трябва да получава:

- `date_of_birth`, exact age или birth year;
- age credential identifier, issuer signature/MSO или stable presentation
  digest;
- stable holder/device public key;
- stable status-list index;
- unrelated PID/attestation attributes.

Текущ programmable-ECDSA candidate може да използва issuer public key като
public input. Това не идентифицира само по себе си конкретния credential, но
разкрива issuer/cohort metadata. V1 трябва изрично да го декларира; скриването
на issuer-а зад trusted-set proof е отделен profile и не се обещава мълчаливо.

### 8.3 Важно ограничение: това не е dynamic DOB range proof

Първият Longfellow-style age circuit доказва вече издаден Boolean. Той не
изчислява динамично:

```text
date_of_birth <= current_date_minus_18_years
```

Това е умишлен първи slice: issuer-ът носи отговорността за derived claim-а,
а circuit-ът добавя hidden/unlinkable presentation. Dynamic date-of-birth
profile е отделен `WALLET_EVALUATED` profile и трябва да фиксира:

- точен UTC/reference-time source и допустим clock skew;
- calendar semantics, leap-day behavior и inclusive boundary;
- canonical date encoding;
- кой избира threshold-а и допустимия му parameter domain;
- anti-binary-search/disclosure-budget policy;
- нов circuit, test vectors и independent review.

### 8.4 Защо отделен age-only credential

За anonymous age gate не трябва да се използва full PID като default witness,
ако ecosystem profile допуска отделен age-only attestation. Това:

- намалява source data и blast radius при implementation defect;
- ограничава circuit complexity и private inputs;
- прави purpose/consent-а разбираем;
- избягва accidental dependence от несвързани PID fields;
- позволява отделен lifecycle и кратка валидност, ако това е законно и
  operationally одобрено.

Issuer-ът може да е `SVC-ATTEST` само ако бъде изрично определен като
оторизиран actor. Архитектурата не предполага автоматично национална
компетентност или legal authority.

## 9. Общ framework за други проверки

Framework-ът е приложим за много проверки, но няма автоматична поддръжка за
„всички възможни“. Всеки ред по-долу изисква отделен proof profile.

| Predicate family | Примери | Препоръчана последователност | Основни допълнителни рискове |
|---|---|---|---|
| Issuer-derived Boolean/equality | `age_over_18`, валидна категория, активно право, verified residence flag | Първо | Linkability на credential/holder/status artefacts; issuer semantics |
| Restricted set membership | `resident_country ∈ approved_EU_set`, лиценз в малък allowlist | След Boolean profiles | Set versioning, rare-set fingerprinting, parameter substitution |
| Numeric/date range | възраст, income/turnover threshold, qualification level | По-късно | Trusted time, units, precision, boundary semantics, binary search |
| Hidden issuer group | credential от един от N trusted issuers | По-късно | Trust-root updates, cohort leakage, revocation/status |
| Same-holder/composite | два credentials принадлежат на същия holder; общ скрит attribute | Advanced | Cross-credential correlation, key lifecycle, issuer collusion |
| Privacy-preserving status | non-revocation срещу signed public root | Production prerequisite, когато profile-ът допуска revocation; approved short-lived/no-revocation profile е отделна bounded алтернатива | Stable index, witness update, stale roots, status oracle, compromise window |
| RP-specific pseudonym | доказуем pseudonym без global identifier | Отделен high-risk profile | Domain separation, reset/recovery, account correlation |

Arbitrary verifier-defined predicates остават забранени. В противен случай RP
може да:

- изпрати malicious или resource-exhausting circuit;
- извлича hidden стойност чрез поредица от адаптивни thresholds;
- създаде уникален predicate като fingerprint;
- промени semantics без user-readable consent;
- принуди wallet-а да зареди непроверен native/executable artefact.

## 10. Holder binding и status са production blockers

ZKP върху claim-а не е достатъчен, ако друг profile element остава стабилен.
Двата най-критични примера са:

- **stable holder/device public key** — позволява на verifiers да свържат
  представянията;
- **stable status-list index или online lookup** — идентифицира същия
  credential или уведомява status operator за всяка употреба.

Затова approved profile трябва да направи едно от следните, без да прикрива
trade-off-а:

1. доказва key possession вътре в ZKP, без да разкрива stable public key;
2. използва profile-defined unlinkable/rotating binding с доказана
   non-transferability;
3. декларира по-слаб privacy target и не се използва за anonymous age gate.

За status production profile избира точно един от два модела:

1. независимо прегледан unlinkable non-revocation proof срещу signed public
   status root/accumulator, без credential index и без per-presentation
   issuer/status callback; резултатът е `VALID`;
2. short-lived credential без revocation mechanism, само след изрично
   risk/legal/issuer решение за максималната валидност и compromise window;
   резултатът е `NOT_APPLICABLE_APPROVED_SHORT_LIVED`, не фиктивно `VALID`.

Synthetic PoC може да използва краткоживеещ test credential без production
revocation claim, но връща `NOT_EVALUATED_SYNTHETIC_ONLY`. Това никога не е
production success.

## 11. Threat model и контроли

| Заплаха | Задължителен control | Остатъчен риск |
|---|---|---|
| Colluding RP свързват proofs | Independently reviewed proof system с установено zero-knowledge/unlinkability свойство, fresh randomness и без stable public per-holder/per-credential key/status inputs или artefacts; issuer/cohort metadata е само explicit residual leakage | Network, account и rare-profile correlation остават |
| Issuer + RP collusion | Без per-use issuer callback; минимизиран issuer/cohort metadata; anti-watermark review | Malicious issuer може да създава уникални validity/schema patterns |
| Replay или session substitution | Bind към authenticated request digest, nonce, domain/origin, audience, profile и session transcript | Compromised wallet/RP endpoint остава извън ограниченото claim |
| ZKP stripping/downgrade | Signed alternatives; selected-profile binding; no silent raw fallback | User може съзнателно да избере по-разкриваща отделна алтернатива |
| Malicious circuit/parameters | Bundled allowlisted circuit, exact digests, bounded parameter domain, independent review; verifier-ът проверява circuit hash срещу allowlist веднъж при старт и кешира — библиотеката не го прави per call (Trail of Bits finding, 2025-08) | Approved circuit/implementation може да има неизвестен defect |
| Adaptive binary search | Registered-purpose profile allowlist, coarse parameter domain, local disclosure budget и explicit consent | Cross-RP/account coordination може да заобикаля част от local budget-а |
| Capability fingerprinting | Не се публикува пълен device/profile/resource inventory; coarse errors | Избраният profile и timing могат да издадат coarse device class |
| Stable holder binding | Key possession се доказва скрито или profile-ът декларира по-слаба privacy | OS/secure-hardware APIs може да ограничат допустимите схеми |
| Status tracking oracle | Signed cached public roots; без subject lookup/per-use callback; hidden index | Freshness/revocation latency trade-off остава |
| Mobile side channels/native bug | Minimal native boundary, memory hygiene, fuzzing, hardened builds, cancellation и OS isolation | Commodity phone не е side-channel-free environment |
| Verifier CPU/memory DoS | Pre-parse size limits, cheap structural checks, rate limits, sandbox, timeout и per-profile budgets | Distributed DoS остава operational риск |
| Supply-chain/circuit rollback | Signed immutable manifests, digests, SBOM, reproducible/provenance evidence, blocklist и anti-rollback | Compromise на approved source/review process остава |
| Payload-rich logging | Proof/credential bodies off by default; redacted typed findings; local minimal history | RP може да има отделно законно retention задължение, което изисква DPIA |

Proof bytes, request bindings и detailed findings се третират като potentially
linkable D3 data до доказване на по-слаб classification. Default telemetry не
съдържа credential, proof, source claims или stable subject identifier.

## 12. Реалистичност и текуща mobile готовност

Реалистично е още сега да се изгради contract-first framework и synthetic
PoC. Не е реалистично да се обяви общ production ZKP support само защото една
library генерира валиден proof.

Към snapshot датата:

- [Longfellow v0.9](https://github.com/google/longfellow-zk/releases/tag/v0.9)
  (2026-03-31) съобщава намаление на peak mdoc prover memory от около 600 MB до
  под 200 MB; circuits v7 (v0.8.6, 2026-01-13) поддържат MSO до 2551 байта,
  около 50 атрибута; circuits 3/4 са deprecated; v0.8.2 изисква CBOR-encoded
  attribute values — integration код от преди 08/2025 не е съвместим;
- три външни review-а са завършени и затворени: Trail of Bits (2025-08-18,
  system review), ISRG (2025-10-17, under-constrained mdoc circuit, fix във
  v0.8.4), Ligero (2025-12-15, concrete security theorems). Те са вход за
  gate 5, не project-specific review;
- Longfellow-style approach не изисква circuit-specific trusted setup, но това
  не премахва нуждата от exact circuit provenance, review и distribution
  controls;
- [EUDI iOS Longfellow wrapper](https://github.com/eu-digital-identity-wallet/av-lib-ios-longfellow-zkp)
  v0.15.0 (2026-07-09) има proof generation/verification, circuit hash/version
  matching, DC API и DCQL integration, но е initial development release и
  изрично не се препоръчва за production;
- същият iOS проект описва memory limitation за iOS extension и silent-push
  workaround през main app. Това потвърждава нуждата от per-execution-context
  capability, но настоящият profile забранява network wake-up/relay и допуска
  само local OS-mediated handoff;
- [EUDI Android ZKP age/ICAO project](https://github.com/eu-digital-identity-wallet/av-lib-android-zkp-age-icao)
  (main 2026-05-21, `0.0.3-SNAPSHOT`) е ICAO ePassport circuit — RSA-PSS SOD,
  RSA-3072 DSC — и **не** е mdoc път; EU AV Android app-ът на `main` няма
  никаква ZKP зависимост. Android mdoc prover идва от
  [Multipaz `multipaz-longfellow`](https://github.com/openwallet-foundation/multipaz/releases)
  0.100.0 (2026-07-08), който bundle-ва Longfellow 0.9 с circuits и има JVM
  target — същият модул е кандидат за verifier adapter в `SVC-VAL`;
- [ISRG Rust реализация](https://github.com/abetterinternet/zk-cred-longfellow)
  е активна (2026-08-27) с UniFFI/Wasm bindings, но без releases и без заявена
  зрялост — кандидат за independent interoperability target, не dependency;
- BBS е обещаващ за бъдещи unlinkable credentials (TS14), но изисква issuer да
  използва BBS-compatible issuance и не е drop-in upgrade за ECDSA mdoc.

Тези факти подкрепят архитектура с plug-in adapters и exact profile gates,
не hard-coded Longfellow dependency във всички flows.

### 12.1 Planning order of magnitude

Оценките са engineering range за planning, не delivery commitment и изключват
липсващата обща wallet/verifier foundation в repository-то.

| Етап | Ориентировъчен разход | Резултат |
|---|---:|---|
| Един platform build/benchmark spike | 2–4 engineer-weeks | Synthetic credential, prover, verifier, memory/latency profile и feasibility verdict |
| Dual-platform synthetic end-to-end PoC | 10–18 engineer-weeks; приблизително 5–8 calendar weeks с 3 души | Android+iOS, request negotiation, consent, verifier/VAL integration и negative tests |
| Limited pilot hardening след PoC | още 3–5 месеца | Supply-chain controls, lifecycle/update, device matrix, monitoring, privacy/status prototype и external review |
| Production readiness | още 6–12+ месеца, само при стабилен profile и външни зависимости | Independent crypto/privacy review, interoperability/conformance, DPIA, status/holder-binding closure и operational evidence |

Понеже [product implementation още не е започнала](../../README.md), реалният
calendar time включва и prerequisite work по wallet, verifier, trust/status,
catalogue, contracts и mobile secure-key boundaries.

## 13. Поетапно въвеждане

### Phase 0 — contract-first, винаги disabled

- threat/privacy model и exact terminology;
- `ProofEngine`/verifier adapter interfaces;
- `ProofProfile` schema, lifecycle и signed snapshot model;
- OpenID4VP/DCQL mapping и typed errors;
- `REQUIRED/PREFERRED/DISABLED` policy;
- disabled-gate, downgrade и arbitrary-circuit rejection tests;
- synthetic fixtures без citizen data.

Exit: framework-ът може да отхвърли безопасно всеки непознат profile, но няма
enabled ZKP capability.

### Phase 1 — one-platform `AgeAtLeast18V1` spike

- synthetic age-only mdoc;
- exact Longfellow profile/circuit pin и release-local prover/verifier build
  allowlists;
- on-device proof и standalone verifier;
- proof size, p50/p95 time, peak RSS, battery/thermal и cancellation metrics;
- positive, malformed, replay и altered-binding tests.

Exit: documented feasibility verdict. Няма production interoperability claim.

### Phase 2 — dual-platform end-to-end PoC

- Android и iOS ProofEngine adapters;
- RP SDK → `SVC-VERIFIER` → `SVC-VAL` flow;
- exact profile negotiation и main-app/extension paths;
- synthetic trust/status artefacts;
- cross-implementation test vectors и version-skew tests.

Exit: еднакъв statement и typed result на двете платформи и independent
verifier target.

### Phase 3 — limited opt-in pilot

- само allowlisted RP/use cases и compatible device classes;
- `ZKP_PREFERRED` или `ZKP_REQUIRED` според approved risk profile;
- отделен accessible alternative access path;
- signed lifecycle/blocklist updates;
- privacy-preserving status candidate;
- independent crypto, mobile, privacy и supply-chain review.

Exit: pilot evidence без claim за общ EUDI/production conformance.

### Phase 4 — production profile

Активира се per profile, platform и execution context само след всички gates в
раздел 15. Няма глобално „ZKP enabled“.

### Phase 5 — следващи predicates

Новите profiles се добавят в ред: issuer-derived Boolean/equality → restricted
set membership → exact range → composite/same-holder. Всеки минава целия
lifecycle независимо; успехът на age profile-а не одобрява останалите.

## 14. Verification и evidence matrix

### 14.1 Functional и negative conformance

Задължителните fixtures включват:

- валиден proof за точния statement/profile;
- доказателство, че response-ът не съдържа raw source attribute;
- wrong nonce, domain/origin, audience, request digest и session transcript;
- wrong issuer/trust profile, schema, credential type и canonical encoding;
- expired/not-yet-valid credential и stale/unknown status;
- replay на същия proof и reuse в друга RP сесия;
- altered threshold/parameter, profile ID, version или circuit digest;
- unsupported proof system/platform/execution context;
- ZKP stripping и downgrade към raw disclosure;
- unknown/deprecated/blocked/rolled-back profile;
- truncated, oversized, malformed и adversarial proof/input;
- timeout, cancellation, out-of-memory и verifier overload behavior.

### 14.2 Privacy evidence

- множество proofs от същия credential не съдържат stable cryptographic
  credential artefact;
- two-verifier/collusion tests не намират stable holder key, status index,
  signature/MSO или request-independent identifier;
- capability response не издава full device/profile inventory;
- issuer/status endpoint не получава presentation-time subject/RP/use signal;
- packet-capture test потвърждава, че proof generation, extension → main-app
  handoff и status validation не използват APNs/FCM, cloud relay или друг
  presentation-time phone-home;
- logs, traces, crash reports и support artefacts не съдържат credential/proof
  payload;
- adaptive predicates, rare sets и disclosure-budget controls се тестват;
- residual linkability се документира, а не се маскира като „zero knowledge“.

Тези тестове не заменят formal cryptographic proof или independent privacy
review; те доказват integration properties и липса на очевидни stable
artefacts.

### 14.3 Interoperability, performance и supply chain

- Android prover → independent verifier и iOS prover → същия verifier;
- поне един независимо реализиран verifier/prover target или external suite;
- profile/circuit/version negotiation и controlled upgrade/rollback;
- physical low/mid/high device matrix, main app и приложим extension context;
- p50/p95/p99 proving/verification time, peak RSS, proof size, battery и thermal
  throttling;
- fuzzing и sanitizers за native parser/prover/verifier boundaries;
- exact source/commit/digest, SBOM, transitive licences и vulnerability review;
- reproducible build или еквивалентно independently verifiable provenance;
- circuit source, generated artefact, build recipe и digest correspondence;
- independent cryptographic, privacy и mobile-security review.

Няма универсален числов latency/memory threshold в този драфт. Той се задава
per profile и per execution context след реални physical-device измервания.

## 15. Production adoption gates и отворени решения

`CAP-031` остава `DISABLED`, докато всички приложими gates не са затворени:

1. Приет DEC/ADR за exact use case, privacy target и statement semantics.
2. Exact standard/rulebook/credential/profile version pins по
   [`Q-02`](../governance/decision-register.md#q-02); за production и ETSI TS
   119 476 публикация (target 2027-02-28), защото ARF изисква „само
   стандартизирани алгоритми“ — synthetic profile не зависи от това.
3. Approved issuer actor и lawful source за age-only/друг derived credential.
4. Exact proof system, implementation, circuit, build и licence/SBOM graph.
5. Независим cryptographic и implementation security review; затворените
   Longfellow review-а (Trail of Bits, ISRG, Ligero) са вход за библиотеката,
   не за project integration, circuit pin и verifier deployment.
6. Holder-binding profile без неописан stable cross-RP identifier.
7. Privacy-preserving status/revocation решение или изрично одобрен
   short-lived/no-revocation risk profile.
8. OpenID4VP/DCQL/profile-registry interoperability и external/independent
   conformance evidence.
9. Physical Android/iOS performance, memory, battery, thermal и accessibility
   evidence.
10. Malformed-input, fuzz, resource-exhaustion, downgrade, replay и rollback
    closure.
11. DPIA, controller/processor, lawful basis, purpose, retention и telemetry
    решение по [`Q-14`](../governance/decision-register.md#q-14).
12. Accessible alternative access path за unsupported device/user по
    [`WAL-026`](../requirements/wallet.md#wal-026).
13. Signed profile/circuit lifecycle, emergency block и rollback runbook.
14. User-tested consent copy, която показва predicate, RP, purpose, output,
    privacy impact и fallback.

Най-важните все още отворени design решения са:

- Age Verification profile ли е първият exact credential baseline и кой го
  издава в българския контекст?
- Скрива ли approved holder-binding stable device public key и как доказва
  non-transferability?
- Какъв е production status mechanism-ът и freshness/compromise window-ът?
- Вижда ли verifier-ът точния issuer, issuer group или само trusted-set proof?
- Кои platform/execution classes са approved и как се поддържа blocklist?
- Коя alternative presentation е позволена при `ZKP_PREFERRED`?
- Кои RP purposes имат достатъчна privacy полза, за да оправдаят ZKP cost-а?
- Какви доказателства са нужни за production EUDI interoperability и
  certification scope?

## 16. Draft engineering requirements

Тези идентификатори са само в този неканоничен документ. Те не разширяват
controlled requirement namespace-а.

- `ZKP-D-001`: Issuer издава credential; wallet генерира fresh per-request
  proof; production backend prover е забранен.
- `ZKP-D-002`: Credential witness, raw source claims и private keys не напускат
  wallet/WSCD boundary.
- `ZKP-D-003`: Един общ `ProofEngine` допуска само release-local allowlisted и
  независимо прегледани proof-system adapter builds; implementation digest не
  участва в interoperable profile/wire identity.
- `ZKP-D-004`: Всеки predicate използва immutable `ProofProfile`; arbitrary
  verifier-supplied circuit/expression е забранен.
- `ZKP-D-005`: Profile-ът различава `ISSUER_DERIVED` и `WALLET_EVALUATED`.
- `ZKP-D-006`: Integrity-protected request обявява ordered alternatives; wallet-ът избира
  локално точно един общ profile.
- `ZKP-D-007`: Negotiation не разкрива device model, RAM, OS patch, benchmark
  или неизбрани capabilities.
- `ZKP-D-008`: Proof-ът е bound към exact authenticated transport tuple,
  statement/profile и issuer-trust policy, включително приложимите request
  digest, RP domain/origin, audience, nonce и session fields.
- `ZKP-D-009`: Holder binding не разкрива stable cross-RP key, освен ако
  profile-ът изрично декларира по-слаб privacy target и use case-ът го допуска.
- `ZKP-D-010`: Status policy избира exact unlinkable mechanism или изрично
  approved short-lived/no-revocation mode с typed
  `NOT_APPLICABLE_APPROVED_SHORT_LIVED`; не разкрива stable credential/status
  index и не прави issuer/status callback при presentation.
- `ZKP-D-011`: Unknown/stale/blocked profile, trust или status е typed
  non-success, никога `valid`.
- `ZKP-D-012`: Wallet-ът показва human-readable predicate, RP, purpose,
  revealed outputs и fallback преди consent.
- `ZKP-D-013`: Fallback е `ZKP_REQUIRED`, `ZKP_PREFERRED` или `ZKP_DISABLED`; всяка
  по-разкриваща алтернатива изисква ново consent.
- `ZKP-D-014`: Raw source disclosure никога не е silent fallback.
- `ZKP-D-015`: Profile/circuit semantics replacement създава нова immutable
  `ProfileDefinition`; отделен append-only signed `ProfileState` може да
  approve, deprecate или block старата definition.
- `ZKP-D-016`: `SVC-VERIFIER` управлява session/policy; `SVC-VAL` връща
  structured findings, не само Boolean.
- `ZKP-D-017`: RP получава минимизиран result; proof/credential payload
  retention е off by default.
- `ZKP-D-018`: Prover и verifier прилагат profile-specific size, CPU, memory,
  cancellation, rate и timeout limits.
- `ZKP-D-019`: Production enablement е per profile, platform и execution
  context, не global `supports_zkp`.
- `ZKP-D-020`: Всеки enabled profile има positive, malformed, replay,
  downgrade, version-skew, unlinkability, status, holder-binding, no-phone-home,
  DoS и physical-device performance evidence.
- `ZKP-D-021`: Interoperability evidence включва поне един independent
  implementation target или външен conformance suite.
- `ZKP-D-022`: Experimental profile използва synthetic data и не създава
  production, interoperability или compliance claim.
- `ZKP-D-023`: Verifier deployment проверява digest-а на всеки allowlisted
  circuit срещу `ProfileDeploymentPolicy` веднъж при старт и кешира
  резултата; proof срещу circuit с непроверен или несъвпадащ digest е typed
  failure. Библиотеката не прави тази проверка per call.

## 17. Canonical impact при евентуално приемане

Този драфт не прави следните промени. При adoption те трябва да бъдат нанесени
атомарно и traceable:

| Canonical artefact | Необходима бъдеща промяна |
|---|---|
| [`decision-register.md`](../governance/decision-register.md) | DEC за exact proof/age profile, actors, privacy/status/holder-binding и release policy |
| [`wallet.md`](../requirements/wallet.md#wal-031) | Разделяне на ordinary derived-attribute flow от ZKP unlinkable-presentation requirements |
| [`services.md`](../requirements/services.md) | Verifier/validation/profile publication/status responsibilities и typed failure requirements |
| [`acceptance-criteria.md`](../requirements/acceptance-criteria.md#acc-049) | Разширена matrix за negotiation, unlinkability, status, holder binding, resource limits и lifecycle |
| [`capabilities.md`](../architecture/capabilities.md#cap-031) и crosswalk | Reconcile на точните components, contracts и per-profile state |
| [`interfaces.md`](../architecture/interfaces.md#ctr-008) | Versioned proof-profile request/response schema, registry snapshot refs и typed errors; `CTR-008`/`CTR-027`/`CTR-028` mapping |
| [`release-profiles.md`](../architecture/release-profiles.md) | Per-profile/platform/execution-context enablement; pilot/production остават отделни |
| Component dossiers | `ProofEngine`, verifier adapter, registry projection, status, policy, contracts, SDK и testkit capabilities |
| [`work-packages.md`](../delivery/work-packages.md#wp-60) | Contract-first, mobile, verifier, validation, status и external-review deliverables |
| Threat/data/evidence docs | Data inventory, DPIA inputs, threat model, retention, SBOM/provenance, conformance и performance evidence |
| [`docs/upstream/README.md`](../upstream/README.md) | `CAP-031` редът сочи `av-lib-android-zkp-age-icao` като Android кандидат; той е ICAO ePassport път и трябва да бъде заменен с Multipaz `multipaz-longfellow` за mdoc |
| [`third-party-component-adoption.md`](third-party-component-adoption.md) | Multipaz от `EVALUATED` към `CANDIDATE` с exact pin и licence/SBOM graph |
| [`versions.lock`](../../baseline/versions.lock) | Пинове: `google/longfellow-zk` v0.9, circuits v7, `draft-google-cfrg-libzk-02`, Multipaz 0.100.0, `av-lib-ios-longfellow-zkp` v0.15.0 |

Canonical gaps, които adoption трябва изрично да затвори:

- `WAL-031` в момента събира ordinary derived attributes и ZKP в един ред;
- `CAP-031` изисква dedicated contract, но няма отделен adopted proof-profile
  contract;
- `CTR-008`, `CTR-027` и `CTR-028` покриват presentation/session/validation
  граници, но още не фиксират circuit provenance и negotiation semantics;
- няма approved privacy-preserving status/revocation profile;
- няма approved unlinkable holder-binding semantics;
- няма общ standardized predicate registry — namespaced overlay-ът трябва да
  остане ясно маркиран като project profile;
- exact upstream baseline и DPIA остават отворени по `Q-02` и `Q-14`.

## 18. Заключение

Има смисъл ZKP архитектурата да бъде заложена от самото начало, защото късното
добавяне би променило request contracts, consent UX, validation reports,
profile lifecycle, status и component boundaries. Няма смисъл от самото начало
да се enable-не непроверена конкретна схема за всички телефони и всички
predicates.

Оптималното решение е:

- standard issuance и OpenID4VP transport;
- on-device, plug-in prover;
- exact verifier-side validation;
- immutable allowlisted proof profiles;
- coarse conditional negotiation без device fingerprinting;
- explicit no-silent-downgrade policy;
- age-only issuer-derived Boolean като първи тесен experimental slice;
- production gate върху holder binding, status, independent review,
  interoperability, DPIA и physical-device evidence;
- постепенно добавяне на други predicates, без arbitrary RP circuits.

Така проектът е готов архитектурно за ZKP още от началото, но не превръща
експериментална cryptography в неаргументиран production dependency.

## 19. Източници и локална traceability

Основните външни източници са линкнати в [раздел 4](#4-стандарти-и-interoperability-към-snapshot-датата)
и [раздел 12](#12-реалистичност-и-текуща-mobile-готовност). Локалният контекст
е:

- [`CAP-031`](../architecture/capabilities.md#cap-031) и текущият му
  [disabled release state](../architecture/release-profiles.md);
- [`WAL-031`](../requirements/wallet.md#wal-031),
  [`ACC-049`](../requirements/acceptance-criteria.md#acc-049) и
  [`J-24`](../architecture/journeys.md#j-24);
- [`CTR-008`](../architecture/interfaces.md#ctr-008),
  [`CTR-018`](../architecture/interfaces.md#ctr-018),
  [`CTR-019`](../architecture/interfaces.md#ctr-019),
  [`CTR-028`](../architecture/interfaces.md#ctr-028) и
  [`CTR-031`](../architecture/interfaces.md#ctr-031);
- [`SVC-VERIFIER`](../components/svc-verifier.md),
  [`SVC-VAL`](../components/svc-val.md),
  [`SVC-STATUS`](../components/svc-status.md),
  [`SVC-CATALOG`](../components/svc-catalog.md),
  [`PKG-POLICY`](../components/pkg-policy.md),
  [`PKG-CONTRACTS`](../components/pkg-contracts.md) и
  [`PKG-TESTKIT`](../components/pkg-testkit.md);
- [`WP-60`](../delivery/work-packages.md#wp-60),
  [`Q-02`](../governance/decision-register.md#q-02) и
  [`Q-14`](../governance/decision-register.md#q-14).

Външни източници, проверени за 0.2 на 03.09.2026 г.:

- [EUDI TS4](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts4-zkp.md),
  [TS13](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts13-zksnarks.md),
  [TS14](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/main/docs/technical-specifications/ts14-zkps-from-mms.md);
- [ARF Topic G](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/discussions/408)
  и [ARF releases](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/releases);
- [AV Annex B](https://github.com/eu-digital-identity-wallet/av-doc-technical-specification/blob/main/docs/annexes/annex-B/annex-B-zkp.md)
  и [ageverification.dev](https://ageverification.dev/);
- [longfellow-zk releases](https://github.com/google/longfellow-zk/releases),
  [Longfellow reviews](https://google.github.io/longfellow-zk/docs/reviews/),
  [draft-google-cfrg-libzk](https://datatracker.ietf.org/doc/draft-google-cfrg-libzk/);
- [Multipaz releases](https://github.com/openwallet-foundation/multipaz/releases),
  [zk-cred-longfellow](https://github.com/abetterinternet/zk-cred-longfellow);
- [av-lib-ios-longfellow-zkp](https://github.com/eu-digital-identity-wallet/av-lib-ios-longfellow-zkp),
  [av-lib-android-zkp-age-icao](https://github.com/eu-digital-identity-wallet/av-lib-android-zkp-age-icao).
