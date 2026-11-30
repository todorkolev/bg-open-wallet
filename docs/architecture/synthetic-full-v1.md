# SYNTHETIC_FULL_V1 — допълнителни execution contracts

[← Архитектура](README.md) · [Release profiles](release-profiles.md) ·
[DEC-030](../governance/decisions/DEC-030.md) ·
[Machine delta](../../baseline/test-profiles/synthetic-full-v1.yaml) ·
[Traceability](../evidence/README.md)

Това е canonical `PROJECT-POLICY` contract за приетите FULL additions.
`SYNTHETIC_ONLY`, `SYNTHETIC TEST / NOT CERTIFIED`, `production_use: PROHIBITED`
и explicit build/deployment selection важат за всеки ред. Parent E2E rules
се наследяват освен изрично описаната delta. Pilot и production gates не
се променят; няма runtime fallback. G1 материализира exact schemas, fixture
bytes, source/native locks и negative vectors преди зависимия feature build.
Липсващ pin блокира този build, а не се заменя с moving version или mock PASS.

## Journey и actor граници

| Journey | FULL contract | Наблюдаем резултат и отказ |
|---|---|---|
| J-09 | `DEC-013`, до два independently activated units за synthetic holder | Self-care показва двата opaque units; отделни keys/WIA/KA и revocation; трети unit се отказва; няма primary-device authority или key cloning |
| J-11 | `DEC-026`, TS9 1.1, два SDK 37 x86_64 KVM emulators, holder и verifier wallet | QR/BLE session с dedicated run-scoped ReaderAuth и use-independent signed unit-status input; quotas 5/hour, 20/day, 50/week преживяват restart; WIA/KA никога не са W2W authentication artefacts |
| J-12 | `DEC-027`, TS10 1.2, `synthetic-ts10-migration-v1` | Per-item metadata/full-transfer choice; device-bound keys никога не се export-ват; `CredentialInfo` metadata/reissue semantics са explicit synthetic exception за ARF Mig_03a, без нов TS10 field; compact JWE и fresh destination activation |
| J-14 | `DEC-022`, `synthetic-generic-attestation-v1`, общ `SVC-CATALOG` | Wallet issuer picker избира само allowlisted synthetic demo-membership issuer; immediate/deferred/batch/reissue и embedded policy се изпълняват; real QEAA, PID и PoA substitution са отказ |
| J-15 | `synthetic-browser-intermediary-v1`, `CTR-008`/`CTR-027`, отделни registry actors | Browser lane, combined PID + demo-membership и named intermediary показват actor/purpose/attribute scopes отделно; partial failure няма combined success; intermediary пази нула business data |
| J-17 | `synthetic-ts12-sca-v1`, TS12 1.0.1, `ADP-SCA`, synthetic PSP peer | Два independent factor categories, четири transaction types, request/holder/transaction-bound result; payment acceptance/settlement остават отделна simulated PSP state |
| J-18 | `SVC-PREG`, `SVC-CATALOG`, `ADP-PROVIDER-NOTIF`, APP-OPERATOR | Provider registrar → internal synthetic TS2 receiver само за WRP registrar, Wallet Provider/solution, PID Provider и RP Access-CA; PubEAA е negative route до separate 2025/1569 Article 5/Annex III real-actor promotion gate. Submission/receipt/simulated publication са различни, няма Commission/qualification claim |
| J-19 | `synthetic-cross-border-match-v1`, `ADP-MATCH` | Exact/no-match/ambiguous/insufficient са отделни; само exact transaction-bound result допуска continuation; останалите блокират issuance и нямат manual/silent merge |
| J-24 | `AgeAtLeast18V1` по секцията по-долу | Android local proof → JVM verification → минимален synthetic result; unresolved holder-binding/status никога не стават business acceptance |

`J-25`/`J-26`, representation и останалите disabled branches нямат route.
`ADP-QTSP`, qualified seal, timestamp и preservation не се симулират във FULL.

## Browser, combined и intermediary profile

`synthetic-browser-intermediary-v1` използва existing pinned OpenID4VP
request/response semantics през versioned browser Digital Credentials API
adapter. Browser/API implementation и exact request/response schema bytes
са G1 owner-lock inputs; няма unmodified browser/AV interoperability claim
преди действително изпълнен compatibility test. Browser UI не приема raw VP
в JavaScript: origin-bound response се предава encrypted до exact verifier
session, а UI получава само минималния валидиран result.

Synthetic intermediary е отделен `SVC-RPREG` actor със собствен access key,
registration, audience и allowed downstream RP; не наследява downstream
permissions. Signed request bind-ва final RP, intermediary identity/role,
purpose, exact claims, callback/origin, nonce, expiry и ordered credential
queries. Combined request иска PID минимален allowlisted claim и
`urn:bg-open-wallet:synthetic:demo-membership:1/member=true`, с отделна
issuer/status/holder proof проверка за всеки item. User вижда двете scopes
преди fresh authorization. Unknown/over-requested actor или един failed item
дава terminal non-success, без partial combined result.

Intermediary forward-ва един transaction-bound encrypted response и не го
разшифрова. Няма raw/disclosed/result/consent/handle persistence, queue,
dead-letter, browser storage, debug copy или backup; при crash/uncertain
forward flow-ът е terminal, а нов опит е нов consented request. Replay
protection и final result са при `SVC-VERIFIER`/final RP, в existing 5-minute
session и no-backup boundaries. Registry/catalogue/status refresh остава
use-independent; няма issuer/registry phone-home от presentation. Тестовете
проверяват colluding RP/intermediary, origin/audience mix-up, crash, retry,
partial failure, replay и absence на persistence във всеки слой.

## Synthetic TS12 SCA rulebook

`synthetic-ts12-sca-v1` е project rulebook, не финансов-sector approval.
`PKG-TESTKIT` хоства отделни synthetic ASPSP Attestation Provider и payment-RP
identities на allowlisted `.test` endpoints. Provider-ът издава директно през
`CTR-039` holder-bound ES256 SD-JWT VC с project
`vct=urn:bg-open-wallet:synthetic:sca:1`, synthetic payer reference, SCA category,
TS12 type metadata/embedded disclosure policy и 24-hour maximum validity,
ограничена от run teardown и issuer-key validity. Status е type-separated,
use-independently refreshed и signed; unknown/stale status отказва.
`SVC-ATTEST` и `ADP-SCA` не придобиват PSP issuer authority.

Metadata pin-ва четирите exact JSON schemas от същия TS12 standards commit:
payment, login-risk transaction, account access и e-mandate. Schema/type
resolution е от release-bound catalogue, не live URL fetch. JAR signature,
encryption, category, allowed transaction type, localisation и embedded policy
се проверяват преди render. Показаният payload е exact authorized payload;
invalid signature не се превръща в unsigned request. Отделният TS12 unsigned
branch изисква warning и отделно confirmation, никога silent trust upgrade.

Emulator lane упражнява independent possession чрез dedicated opaque
non-exportable-through-contract test key и knowledge чрез отделен local
synthetic PIN verifier с maximum 5 failed attempts per 10-minute window; secret/PIN не влиза в API, logs или
proof result. Fresh user action е нужна за всяка транзакция. Това е synthetic
factor-isolation test, не hardware/PSD2 assurance. KB-JWT проверява distinct
`amr` categories, unique `jti`, exact `response_mode`, `aud`, `nonce` и hash на
transaction data. Replay, duplicate category, altered amount/payee/payload,
expired consent, missing factor, cancellation и PSP outage са non-success.
Adapter session metadata е ≤5m, transient payload/result ≤15m, replay digest
≤24h и всичко е без backup; account/payment history и factor secrets не се
агрегират от проекта. PSP acceptance, exemption и settlement са отделни
simulated outcomes, никога извлечени от успешна wallet authentication.

## Synthetic matching profile

`synthetic-cross-border-match-v1` е deterministic generated-data country-pair
fixture, не national matching procedure. `ADP-MATCH` приема само issuer-
transaction-bound minimum attributes и allowlisted `.test` source/provenance,
запазва оригиналите при normalisation/transliteration и връща applied
profile/version с `MATCH`, `NO_MATCH`, `AMBIGUOUS` или `INSUFFICIENT`.
Няма fuzzy confidence threshold, автоматично приравнен на exact identity.
Идентификаторът е еднократен transaction reference, не reusable subject hash.
Raw inputs се изтриват при terminal result или ≤15m, opaque replay marker е
≤24h, без backup, population cache, stable RP-visible ID или central dossier.
Human demo вижда blocked issuance при homonyms/ambiguity; remediation broker
може само да покаже този отказ и да започне ново independently authenticated
proofing след отделен user action, без manual result/merge control.

## AgeAtLeast18V1

Приема се единствено `bg.openwallet.zkp.age-over-18.mdoc`, version `1`,
statement `ISSUER_DERIVED`: доказва наличието на signed `age_over_18=true` в
отделен `eu.europa.ec.av.1` age-only mdoc, не wallet изчисление по DOB.
`SVC-ATTEST` запазва exact parent PoA batch/grant/status/single-use issuance;
FULL допуска допълнителен remote proof consumer на този pool. Fresh proof
използва fresh OS-CSPRNG randomness и existing terminal single-use lifecycle:
`CONSUMING` преди first response byte, consume при ambiguous send/crash,
никакъв retry на credential след това. Issuer не научава къде/кога се използва.

`ProofEngine` е local adapter в `APP-AND`; Multipaz `multipaz-longfellow`
0.100.0 предоставя Longfellow v0.9/circuits v7 и JVM verifier adapter в
`SVC-VAL`. Няма backend/cloud prover или private witness API. iOS wrapper
v0.15.0 остава native candidate; FULL web rendering упражнява UI/core states
и показва `UNSUPPORTED_IN_CURRENT_CONTEXT` за unavailable native proof,
без fake cryptographic/platform success. Remote Android→JVM е приетият
първи transport; ZKP proximity и arbitrary predicates остават извън него.

### Versioned profile и contract allocation

| Artefact / owner | Задължителни bindings |
|---|---|
| `ProfileDefinition`, PKG-CONTRACTS/PKG-POLICY | immutable profile ID/version, statement/type/namespace, exact CBOR input order, proof-system version, security parameters, circuit/verifier artefact SHA-256, setup provenance, wire encoding и domain-separated transcript |
| `ProfileState`, SVC-CATALOG projection | definition digest, `EXPERIMENTAL`/`DEPRECATED`/`BLOCKED`, effective interval, previous-state digest и review references; липсващ/изтекъл/blocked state отказва |
| `ProfileDeploymentPolicy`, release owner | definition/state digests, allowed Android/JVM build digests, exact SDK/ABI/context, resource limits и enabled mode; няма global supports_zkp flag |
| `CTR-008`, wallet ↔ verifier | authenticated request с ordered profile alternatives; chosen profile/version/circuit/parameters bound към signed request digest, nonce, RP origin/domain, audience и session transcript |
| `CTR-027`, RP SDK ↔ SVC-VERIFIER | registered predicate/purpose, request policy, expiry, minimal typed result; no credential, stable proof digest или device fingerprint |
| `CTR-011`, verifier ↔ SVC-VAL (signed trust/status inputs arrive separately over `CTR-028`) | exact profile/deployment references, proof/public-input bytes и isolated typed findings; transient authenticated response, без reusable report projection |
| `CTR-031`, common SVC-CATALOG | immutable namespaced definitions/state snapshots, read before use по release-bound digest; без live circuit download или arbitrary RP code |

FULL registry definition/state/deployment bytes са exact JCS с SHA-256,
bound от съществуващия signed release manifest; consumers проверяват embedded
matching artefacts. Това е explicit bounded substitute за отделния signed
registry envelope в draft 0.2: няма нов catalogue/profile signer, mutable
unsigned approval или нова `OPS-KEYS` key role. State промяна изисква нов
verified release-bound snapshot, не in-session reinterpretation на версията.
G1 пинова exact native wire encoding/transcript mapping от избраната library
в versioned project contract, с independent vectors и parser rejection на
extra/duplicate fields; production/standard interoperability не се заявява.

`ZKP-D-023` е задължителен: verifier startup hash-ва всички installed
allowlisted circuit bytes срещу deployment policy и cache-ва успешната
проверка за immutable loaded instance. Mismatch/unverified circuit блокира
readiness и всяка verification. Circuit reload/restart изисква нова проверка;
няма предположение, че library проверява hash при всяко proof call.

### Negotiation, output и resource policy

`ZKP_REQUIRED` отказва при липса на exact common profile. `ZKP_PREFERRED`
предлага само предварително подписана/allowlisted age-only Boolean alternative,
с нов disclosure preview и отделно consent. `ZKP_DISABLED` не извиква engine.
Няма raw DOB, exact age/birth year, arbitrary threshold или silent downgrade.
Stripped/reordered alternatives, wrong parameter/version/circuit, stale state,
origin/audience/nonce/session mix-up и replay се отказват преди disclosure.

RP получава само `age_at_least_18=true` и минималния profile/request context,
плюс отделни findings `proof_cryptography=VALID`,
`holder_binding=EXPERIMENTAL_NOT_APPROVED`,
`status=NOT_EVALUATED_SYNTHETIC_ONLY`, `overall=NON_PRODUCTION`.
Outer validation result е `INDETERMINATE` при unresolved holder/status;
synthetic demonstration success не става production `VALID` или RP business
acceptance. Invalid cryptography е `INVALID`, unknown profile е `UNSUPPORTED`.
Issuer key/cohort metadata е декларирано public input и остава linkability
limitation; не се обещава issuer anonymity или approved unlinkable status.

Release-local synthetic ceilings са request≤1 MiB, proof≤512 KiB,
prover≤30s/512 MiB и verifier≤5s/512 MiB; един in-flight proof per wallet и
bounded worker concurrency. Това са acceptance budgets, не измерен benchmark.
Limits се проверяват преди allocation и при изпълнение; timeout/memory/cancel
дава coarse `UNSUPPORTED_IN_CURRENT_CONTEXT` навън. Local detailed reason
не се изпраща до RP, както и model/RAM/CPU/battery/installed-profile inventory.
Няма unbounded queue или adaptive profile change; budget mismatch изисква
нов reviewed deployment policy.

### Threat, data и evidence boundary

| Input / threat | Control и data disposition | Acceptance evidence |
|---|---|---|
| Credential witness, issuer signature/MSO, holder key | Wallet-local protected state; witness buffers purge при terminal proof, private key не напуска secure/test boundary; no cloud/telemetry/backups | Network capture, secret/log scan, no-backend-prover и crash cleanup |
| Proof, transcript и profile substitution | Single-session unpredictable nonce, exact signed request/profile/circuit binding; transient verifier buffer до parse/terminal и ≤15m, no backup | Freshness/replay, parameter/version skew, altered issuer/signature, malformed CBOR, session/origin mix-up |
| Stable credential/status/holder identifiers | Няма credential ID, stable issuer signature/MSO, holder public key, status-list index, reusable proof digest или raw DOB в public result | Cross-RP correlation probes и public-output allowlist; issuer-cohort leakage е explicit limitation |
| Circuit supply-chain/DoS | Release-local source/native/circuit digests, startup verification, size/time/memory bounds и isolated verifier | Changed circuit fails startup; oversized/malformed input, timeout/cancel и KVM resource measurements |
| Revoked/stale input и business overclaim | Existing issuer/use-independent status controls остават; missing unlinkable status/holder proof е explicit non-production finding | Stale/unknown/revoked vectors и доказателство, че UI/SDK не преобразуват partial findings в business success |
| Deletion / evidence correlation | Raw proof/result няма default retention; audit е coarse outcome/profile, без subject, payload, proof digest или transaction graph; inherited controller-scoped deletion | Database/log/queue/browser-storage inspection след success, failure и teardown |

`ACC-049` изисква positive proof и всички горни negative/privacy/lifecycle
cases, human demo и automated smoke; web rendering има axe gate. Android
qualification се изпълнява реално на pinned KVM emulator по `DEC-030`.
Independent implementation/conformance comparison и physical-device/native
iOS matrix остават promotion evidence; липсата им не се записва като PASS.
Threat/data таблицата е synthetic design input за `DAT-001`/`DAT-002`,
не production DPIA или formal privacy assessment. Draft 0.2 като цяло остава draft.

## Multi-document UX и допълнителни synthetic удостоверения

В `SYNTHETIC_FULL_V1` се добавят две опционални synthetic удостоверения с
минимизирано селективно разкриване и обновен citizen-friendly wallet UX, без
промяна в `SYNTHETIC_E2E_V1` (`CORE`) defaults или в production/certification
gates (`SYNTHETIC_ONLY`, `production_use: PROHIBITED`):

| Удостоверение / сценарий | Формат и тип | Verifier use case / route | Разрешени атрибути и UX граница |
|---|---|---|---|
| Шофьорска книжка (mDL) — наем на автомобил | ISO/IEC 18013-5 mDoc (`mso_mdoc`), `doctype=org.iso.18013.5.1.mDL` | `RP-SYN-CAR-RENTAL-MDL` (`SYNTHETIC_MDL_CAR_RENTAL`) | Само `driving_privileges`, `document_number`, `expiry_date` (`intent_to_retain=false`); отказва `UNSUPPORTED_ROUTE` извън изрично активиран FULL конфиг и `CLAIM_NOT_ALLOWED`/`POLICY_INVALID` при overdisclosure |
| Европейска здравноосигурителна карта (ЕЗОК / EHIC) — спешна помощ в ЕС | SD-JWT VC (`dc+sd-jwt`), `vct=urn:eudi:ehic:1` с локален offline оглед | `RP-SYN-EU-HEALTH-EHIC` (`SYNTHETIC_EHIC_HEALTH`) | Само `personal_administrative_number`, `document_number`, `authentic_source`, `ending_date`; отказва `UNSUPPORTED_ROUTE`, когато не е конфигуриран, и не предава допълнителни данни при non-success |
| Анонимна проверка 18+ (derived capability от PID) | `eu.europa.ec.av.1` 30-item single-use PoA mDoc pool + Longfellow `AgeAtLeast18V1` ZKP | `RP-SYN-DEMO-MEMBERSHIP-B` (`AGE_AT_LEAST_18_V1`) и proximity `age_over_18` | Криптографският механизъм, `SVC-ATTEST`/`CTR-026` issuance и single-use lifecycle остават непроменени; wallet UX автоматично подготвя pool-а след PID активиране и го показва като анонимна 18+ функция за поверителност, а не като самостоятелна физическа лична карта |

Двата допълнителни RP актора (`rp-syn-car-rental-mdl` и `rp-syn-eu-health-ehic`)
са опционални за `synthetic-full-v1` проекцията и за портала
(`BGOW_VERIFIER_PORTAL_USE_CASES` остава по подразбиране само
`RP-SYN-EGOV-LOGIN`). Потребителският интерфейс използва разбираем ежедневен
език без протоколен жаргон в основните екрани.

## Забрани и inactive admission

FULL disabled set е `CAP-032`, `CAP-034`, `CAP-038`, `CAP-050`, `CAP-053`;
`CAP-024` остава conditional/unselected и не получава route; `CAP-037` остава
conditional за qualified timestamps без route, а наследената synthetic
trusted-time support branch остава активна.
`CAP-035` qseal/timestamp branch gates и `CTR-041` остават unchanged.
Няма discovery, UI control, endpoint, credential, state или fallback, който
заобикаля тези gates. Provider registrar не е QTSP, role REGISTRAR не е
superadmin, audit viewer не е central data-subject dossier, iOS web rendering
не е App Store console, а synthetic label никога не render-ва Trust Mark.
Positive demo/smoke за admitted flows е придружен от no-entry-point negatives
за този exact inactive set; AMBIGUOUS не предлага manual merge button.
