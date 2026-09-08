# Release profiles

[← Architecture](README.md) · [System capabilities](capabilities.md) ·
[Capability crosswalk](capability-crosswalk.md) · [Wiki home](../README.md)

Тази страница е каноничната capability-level матрица за обхвата на първия
pilot release. Тя свързва пълната
[target capability архитектура](capabilities.md) с решенията в
[decision register](../governance/decision-register.md) и ограниченията на
[pilot release profile](../foundation/README.md#pilot-release-profile).

> [!CAUTION]
> `ENABLED`, `DISABLED` и `CONDITIONAL` описват единствено **scope intent** за
> пилота. Те не са implementation, readiness, assurance, certification или
> regulatory-compliance статус и не разрешават production употреба. Отделният
> engineering overlay `SYNTHETIC_E2E_V1` разрешава source-code implementation
> на `ENABLED` редовете само върху generated data и synthetic adapters, след
> приложимите DOR. Runtime/pilot/production activation остава блокирано от
> решения, immutable protocol profiles, requirements, acceptance и evidence.

## Правила за интерпретация

| Pilot state | Значение |
|---|---|
| `ENABLED` | Capability е избрана за pilot scope. Това не означава, че е реализирана или че governing gates са преминати. |
| `CONDITIONAL` | Capability влиза в pilot scope само след положително решение или избор на посочения profile. Преди това runtime/default състоянието е изключено. |
| `DISABLED` | Capability е извън текущия pilot implementation scope. Допускат се само документация, моделиране, synthetic fixtures и тестови stubs, които не активират capability. |

`Target profile` се копира от capability catalog и не се променя от pilot
state. `DISABLED` не отменя законово задължение и не премахва capability от
target architecture; `CONDITIONAL` не може да се третира като мълчаливо
одобрение. Промяна на state или gate изисква записано решение и едновременна
актуализация на тази матрица.

Governing Q/DEC в реда се оценява спрямо admission stage. Accepted scoped
synthetic decision разрешава engineering behavior само в точния profile;
отворен actor/CAB/real-data/hosting въпрос продължава да блокира G4–G6, но не
блокира source code, когато задачата не използва реалния boundary. Задача не
може да обяви open въпрос за неприложим само защото има simulator — exact
overlay, contract, disabled gates и task-local `Blocking decisions` трябва да
го доказват.

Отрицателен acceptance gate се свързва само чрез точен token в колоната
`Governing decision / profile gate`: `DISABLED-GATE: ACC-###` за `DISABLED`,
`CONDITIONAL-GATE: ACC-###` за неизбрано `CONDITIONAL` и
`BRANCH-DISABLED-GATE: ACC-###` за отделен future branch вътре в `ENABLED`
capability. При повече gates token-ът се повтаря изцяло. Всеки ID трябва да
съществува в каноничния acceptance catalog и да описва executable negative
behavior. Обикновена препратка към `ACC-###` не е negative gate. Всеки
`DISABLED` и `CONDITIONAL` ред задължително има поне един state-matching token;
`ENABLED` не може да има capability-level token. Непознат, повторен,
неправилно форматиран или wrong-state token, разминаване с machine profile-а
или drift в state counts кара repository validation-а да откаже профила.

## Engineering execution overlay

`SYNTHETIC_E2E_V1` е приет чрез [`DEC-003`](../governance/decisions/DEC-003.md)
и machine-readable
[`onboarding-synthetic-v1`](../../baseline/test-profiles/onboarding-synthetic-v1.yaml).
Той е data/execution overlay под `V1-A SYNTHETIC_SIGNING_ONLY`, не втори release
profile, pilot admission или conformance state.

| Свойство | Задължително поведение |
|---|---|
| Implementation scope | Всички `ENABLED` capabilities и техните required negative/failure paths; `CONDITIONAL`/`DISABLED` остават executable-disabled, освен ако бъдещ accepted profile change не ги избере. |
| Code shape | Реални domain/state/contract/security/evidence paths; synthetic roles заменят само external adapter/configuration boundary и минават същата portable suite. |
| Data/trust | Само generated `SYN-*` data, synthetic roots, endpoints и provider IDs в isolated local/CI environments. |
| Claims | `SYNTHETIC_ONLY` и `SYNTHETIC TEST / NOT CERTIFIED`; забранени са УЕП/AdES, LoA High, certified WSCD, regulatory, qualified-service, compliance и production claims. |
| Readiness | G1 materialises reviewed contracts/digests; G2 materialises deterministic oracles/simulators; G3 започва само след contract `READY` и normal DOR. |
| Isolation | Няма runtime fallback. `DOD-009` отказва всеки test root, credential, endpoint, provider ID или simulator configuration в production artefact. |
| Promotion | G4 изисква accepted provider sandbox package; G5 — нов real-data/privacy/institutional package; G6 — exact production actors, roots, operations, CAB/scheme и release evidence. |

Техническият campaign е завършен, когато applicable `ENABLED` capabilities са
implemented и tested под този overlay, а conditional/disabled gates са зелени.
Това engineering completion не означава pilot release, notification,
certification или production approval.

## Signing release-profile overlay

Този overlay подрежда signing пътя във времето, без да добавя capability ID,
без да променя target capability catalog-а и без да override-ва точните
`ENABLED`/`CONDITIONAL`/`DISABLED` стойности в pilot capability matrix по-долу.
Одобрената текуща продуктова политика избира `V1-A SYNTHETIC_SIGNING_ONLY` за active V1.
[Q-11](../governance/decision-register.md#q-11) остава отворен за конкретните
provider, legal, funding и contract решения преди бъдещо преминаване към
`V1-B`; authorization и evidence границите остават по
[Q-18](../governance/decision-register.md#q-18) и
[Q-20](../governance/decision-register.md#q-20).

| Overlay | Обхват | Допустимо твърдение | Задължителни gates преди преминаване нататък |
|---|---|---|---|
| `TARGET` | Отделни future wallet-held AdES candidate и remote-QES пътища; собствен QTSP е бъдеща target capability, а не V1 dependency. | Описва target intent, не release, readiness, AdES/QES, qualified status или certification. | Одобрени actor/ownership boundaries, signing architecture, funding, standards и certification strategy. |
| `V1-A SYNTHETIC_SIGNING_ONLY` | Само `synthetic-device-signing-v1`; QES/AdES/QC enrollment, rQSCD credentials, qualified seal, timestamp и own-QTSP entry points са изключени. Generated PDF минава PAdES Baseline B-B mechanics с ECDSA P-256/SHA-256, separate hardware-backed non-exportable key, fresh OS authentication и `CTR-044` synthetic non-qualified certificate lifecycle. | Само `SYNTHETIC TEST` mechanics result след final typed validation. Няма УЕП/AdES, timestamp, QES, КЕП/QC, qseal, legal-effect, qualified-service, certification или production claim. | Exact signing/CA manifests and contracts, separate key lifecycle, CSR/PoP/SPKI/renewal/revocation/CRL tests, negative QES/qseal/timestamp gates, deterministic PAdES validation и no-test-material-in-production evidence. |
| `V1-B EXTERNAL_QES` | Бъдещ V1-A extension с remote QES през поне два допуснати външни QTSP, всеки с независимо проверен приложим qualified status и exact provider configuration. | QES claim само в exact одобрения service/profile scope на изрично избрания от user provider; sandbox или pre-production evidence остава ясно означено и не е production claim. | Q-11/Q-18/Q-20 decisions; еднакви admission criteria; поне два independently qualified providers; neutral user choice без privileged/preselected provider; provider qualification и Trusted List status; contractually testable evaluated SAD/SAM path; CAB/scheme applicability, entitlement/funding, privacy, interoperability и operational evidence. |
| `V2 OWN_QTSP_CANDIDATE` | Бъдещ project-operated QTSP candidate с отделени CA/RA, TSA, status, SAM/rQSCD/HSM, IAM, audit и operational domains. | Architecture, PoC и certification-candidate claim; няма qualified service, production EUDI-QES или КЕП claim. | Формален actor/owner mandate, exact TOE и certified/notified component configuration, CAB plan, CP/CPS, key ceremonies, DR, security/privacy assessment и КРС pre-coordination. |
| `V3 OWN_QTSP_PRODUCTION` | Собствен QTSP е активиран само в одобрения production scope и exact assessed configuration. | Qualified/QES claim само за услугите и конфигурациите, които действително имат приложимите CAB/conformity, certification/notification, КРС, Trusted List и operational approvals. | Всички legal, CAB, certification-body, КРС, Trusted List, key-ceremony, staffing, monitoring, incident, continuity, audit и production-readiness gates са преминати с проверимо evidence. |

Преминаването между overlay профили не е автоматично след успешно техническо
демо. Особено `V2 OWN_QTSP_CANDIDATE` не се представя като `V3`: собствеността
върху инфраструктура или наличието на certified component не дават сами по
себе си qualified status, EUDI Wallet certification или право на production
QES claim.

Докато active profile е `V1-A SYNTHETIC_SIGNING_ONLY`, bounded synthetic
device-signing route е enabled, но external-QES/AdES discovery, enrollment,
credentials, signing routes,
qualified seal/timestamp entry points и claims са executable-disabled или
отсъстват. Synthetic test certificate/root не е QC/QCP-n, remote-QES provider
route или qualified/legal-effect evidence и се отказва извън exact synthetic
manifest.

Бъдещо преминаване към `V1-B` изисква отделна контролирана промяна на release
profile-а. Допуснатите доставчици минават по еднакви, публикувани и проверими
критерии; wallet-ът показва поне два допустими доставчика чрез изричен и
неутрален user choice. Няма privileged, sponsored или предварително избран
provider. Няма автоматично превключване между доставчици и неуспешна или
започната QES операция никога не се downgrade-ва към synthetic или
lower-assurance signing. Собственият QTSP
остава отделен бъдещ `V2`/`V3` path и не е dependency на active V1.

## Pilot capability matrix

Всички `Q-##` идентификатори сочат към каноничните decision briefs в
[decision register](../governance/decision-register.md#компактен-индекс).
`Profile gate` означава immutable, versioned и evidence-backed технически
профил, а не плаваща препратка към upstream документ.

| Capability | Target profile | Pilot state | Governing decision / profile gate | Кратка обосновка |
|---|---|---|---|---|
| [`CAP-001`](capabilities.md#cap-001) | `CORE` | `ENABLED` | `Q-02`; signed pilot distribution profile | Pilot builds трябва да имат integrity, update и rollback controls; store approval не се подразбира. |
| [`CAP-002`](capabilities.md#cap-002) | `CORE` | `ENABLED` | `DEC-004`, `DEC-007`, `DEC-009`, `DEC-029`; TS3 1.5.2 and WebAuthn bootstrap profile | Wallet Unit става `OPERATIONAL` след exact synthetic device/keystore/user-control challenge evidence, atomic authorization of future attestation capability and at least one independent WebAuthn credential. Activation не pre-issue-ва reusable OpenID4VCI WIA/KA; actual one-process WIA и nonce-bound/one-use KA се издават едва след target Credential Issuer `c_nonce` за конкретния issuance process. Wallet Provider signs ES256; PID/AP accept ES256/384/512. Synthetic `iso_18045_high` wire values са protocol fixtures, не evaluation/certification evidence. |
| [`CAP-003`](capabilities.md#cap-003) | `CORE` | `ENABLED` | `DEC-014`, `DEC-029`; opaque-account/WebAuthn/single-unit replacement profile | Random opaque 128-bit account, self-care и one-for-one successor след terminal revocation са active; няма PID/account confirmation или key restore. |
| [`CAP-004`](capabilities.md#cap-004) | `CORE` | `ENABLED` | `DEC-004`, `DEC-009`, `DEC-023`; physical-or-exact-synthetic device profile | Android API29+/hardware-backed Keystore/StrongBox-when-available и iOS17+/Secure Enclave P-256 се поддържат; exact synthetic adapter carries no assurance and never becomes runtime fallback. |
| [`CAP-005`](capabilities.md#cap-005) | `CORE` | `CONDITIONAL` | `DEC-013`; `Q-13`, `Q-24`; simultaneous multi-unit/entitlement profile; `CONDITIONAL-GATE: ACC-008` | Само едновременно валидни multiple units, entitlement и cross-unit behavior са gated. Active one-for-one replacement е в `CAP-003`. **FULL: ENABLED** — J-09: два едновременно operational synthetic units с independent keys/lifecycle; QES entitlement и representation остават promotion gates. |
| [`CAP-006`](capabilities.md#cap-006) | `CORE` | `ENABLED` | `DEC-005`, `DEC-006`, `DEC-014`; synthetic proofing/source profile | PID enrollment упражнява complete binding с `SYNTHETIC_ONLY`: one authorization/token transaction and one one-process WIA, followed by two ordered exact subflows, each target-issuer Nonce → fresh nonce-bound single-key KA under the same WIA → standard Credential Endpoint, then atomic two-target-key activation and one pair receipt. One authenticated `invalid_nonce` restarts only the affected three-leg subflow with the same still-unissued key; PAR/token/other format are not repeated. LoA High and real authority claims remain G5/G6 gates. |
| [`CAP-007`](capabilities.md#cap-007) | `CONDITIONAL` | `DISABLED` | `DEC-030`; `Q-05`, `Q-24`; applicable national/cross-border matching profile; `DISABLED-GATE: ACC-054` | Matching actor, legal applicability и ambiguity evidence не са избрани за първия pilot. **FULL: ENABLED** — J-19: synthetic foreign source и ADP-MATCH; AMBIGUOUS блокира issuance без manual/silent merge. |
| [`CAP-008`](capabilities.md#cap-008) | `CORE` | `ENABLED` | `Q-02`, `Q-05`, `Q-06`; PID schema/issuance profile | Един issuer, exact canonical-to-mdoc/SD-JWT claim/type mapping, clear-claim allowlist and `sub`/`jti` prohibition са изрично в pilot scope; all security randomness comes from OS CSPRNG. |
| [`CAP-009`](capabilities.md#cap-009) | `CORE` | `ENABLED` | `DEC-005`, `DEC-006`, `DEC-014`, `DEC-029`; PID lifecycle/status profile | `SVC-PID` owns atomic pair activation through `CTR-002`; no confirmation goes to `SVC-WP`. Separate mdoc/SD-JWT 2-bit indices share one versioned `VALID`/`INVALID`/`SUSPENDED` epoch, with WIA/KA lifecycle checks ≤24h, atomic suspend/recover/revoke and bounded reissuance. |
| [`CAP-010`](capabilities.md#cap-010) | `CORE` | `CONDITIONAL` | `DEC-022`; `Q-02`, `Q-22`; selected EAA/QEAA/PuB-EAA profile; `CONDITIONAL-GATE: ACC-046` | Generic receive/display/manage остава изключено. Скритият single-use `synthetic-proof-of-age-mdoc-v1` pool е тесен support profile на enabled `CAP-018`, не generic activation. **FULL: ENABLED** — J-14: receive/display/manage само на synthetic-generic-attestation-v1; няма QEAA/PuB-EAA claim. |
| [`CAP-011`](capabilities.md#cap-011) | `CONDITIONAL` | `DISABLED` | `DEC-022`; `Q-01`, `Q-12`, `Q-22`; provider qualification/rulebook profile; `DISABLED-GATE: ACC-046` | Pilot не поема Attestation Provider роля без actor allocation и qualification evidence. **FULL: ENABLED** — J-14: SVC-ATTEST е само synthetic non-qualified issuer, без real issuer authority. |
| [`CAP-012`](capabilities.md#cap-012) | `CORE` | `CONDITIONAL` | `DEC-022`; `Q-02`, `Q-22`; credential issuance profile; `CONDITIONAL-GATE: ACC-046` | Generic offer/deferred/reissuance остава изключено. Само exact `CTR-026` same-format batch за 30 single-use Proof-of-Age mdocs обслужва `CAP-018`; това не активира generic capability. **FULL: ENABLED** — J-14: exact immediate/deferred/batch/reissuance за synthetic generic domain; PID/PoA bindings не се променят. |
| [`CAP-013`](capabilities.md#cap-013) | `CONDITIONAL` | `CONDITIONAL` | `DEC-022`; `Q-22`; non-PID attestation reissuance-trigger policy; `CONDITIONAL-GATE: ACC-046` | Само изрично профилирани generic-attestation issuer/user triggers могат да влязат; core PID reissuance е в `CAP-009`, а migration е отделният `CAP-030`/`Q-27` path. **FULL: ENABLED** — J-14: explicit synthetic user/issuer/batch policy triggers, отделни от migration и PID. |
| [`CAP-014`](capabilities.md#cap-014) | `CORE` | `CONDITIONAL` | `DEC-022`; `Q-14`, `Q-22`; credential lifecycle/deletion policy; `CONDITIONAL-GATE: ACC-046` | Локално изтриване се активира по credential class след доказано разграничение от issuer revocation. **FULL: ENABLED** — J-14: local synthetic credential deletion не означава issuer revocation; без central history. |
| [`CAP-015`](capabilities.md#cap-015) | `CORE` | `CONDITIONAL` | `DEC-022`; `Q-02`, `Q-14`, `Q-22`; issuer-specific status profile; `CONDITIONAL-GATE: ACC-046` | Generic status modes зависят от избрания credential domain; PID status е покрит от `CAP-009`. **FULL: ENABLED** — J-14: exact generic synthetic status/lifecycle и use-independent refresh. |
| [`CAP-016`](capabilities.md#cap-016) | `CORE` | `ENABLED` | `DEC-002`, `DEC-003`, `DEC-010`, `DEC-014`; exact OpenID4VP/HAIP/SD-JWT VC observer profile | Online lane е exact same-device `vp_token`/`direct_post.jwt`, DCQL AKI, 300-second JAR by `request_uri`, `x509_hash`, SD-JWT VC and `ECDH-ES` P-256; verifier advertises A128/A256GCM and wallet prefers A256 then A128 with fresh request/response key. Duplicate pre-terminal GETs return byte-identical JAR bytes until first accepted response or expiry; every later GET is fixed 410/GONE without session/presentation data and non-GET rejects. Issuer-metadata images are not rendered. Lane е само `RP-SYN-EGOV-LOGIN`; remote mdoc/ISO 18013-7, cross-device и DC API са disabled; age check е separate `CAP-018`. Няма stable transcript metadata или presentation-triggered status/trust/registry/telemetry call. |
| [`CAP-017`](capabilities.md#cap-017) | `CORE` | `DISABLED` | `DEC-030`; `Q-02`, `Q-03`, `Q-10`; Digital Credentials API profile and external suite; `DISABLED-GATE: ACC-048` | Browser mediation/cross-device hand-off не е част от текущия pinned pilot channel set. **FULL: ENABLED** — J-15: synthetic browser mediation/cross-device lane; browser support е exact implementation lock, без general DC API conformance claim. |
| [`CAP-018`](capabilities.md#cap-018) | `CORE` | `ENABLED` | `DEC-003`, `DEC-004`, `DEC-010`, `DEC-014`, `DEC-015`; exact project synthetic ISO 18013-5 LOW profile | After active PID pair, `SVC-PID` emits one-time 5-minute privacy-safe `age_over_18=true` grant without DOB/identity handles; `SVC-ATTEST` issues 30 single-use `eu.europa.ec.av.1` mdocs per batch. QR forward engagement + BLE GATT wallet-peripheral/reader-central, cipher suite 1, four distinct key purposes, mandatory RP-bound ReaderAuth and DeviceSignature ES256 disclose only the boolean. Wallet final `SessionData status=20` contains encrypted `DeviceResponse status=0`; the `AVAILABLE→RESERVED→CONSUMING→CONSUMED` rule consumes all post-first-byte/ambiguous/crash outcomes. Monotonic-bound signed time, ≤24h cache and zero presentation-time network/telemetry apply. |
| [`CAP-019`](capabilities.md#cap-019) | `CORE` | `ENABLED` | `Q-03`, `Q-10`, `Q-14`, `Q-15`; verifier/RP SDK isolation profile | Reference verifier/SDK са in scope само с RP/tenant-separated short-TTL state, one-time encrypted raw response, no backup and colluding-RP privacy tests. |
| [`CAP-020`](capabilities.md#cap-020) | `CORE` | `ENABLED` | `Q-01`, `Q-10`, `Q-12`; exact synthetic RP access-certificate and registry-projection profile; optional registration-certificate branch is disabled; `BRANCH-DISABLED-GATE: ACC-020` | Всеки synthetic RP е allowlisted с intended use и bounded access-certificate lifecycle. Отделен registration certificate не се издава, приема или симулира в active overlay; бъдещото му включване изисква отделен adapter/key/lifecycle profile. |
| [`CAP-021`](capabilities.md#cap-021) | `CORE` | `DISABLED` | `DEC-030`; `Q-03`, `Q-10`, `Q-14`; intermediary-chain/zero-persistence profile; `DISABLED-GATE: ACC-048` | Първият pilot използва директни RP integrations. Future enablement изисква actor/purpose separation, end-to-end transaction binding и доказано zero-persistence при forward, retry, crash, queue/dead-letter и terminal failure. **FULL: ENABLED** — J-15: отделно регистриран synthetic intermediary actor/purpose; zero-persistence включително retry/crash/queue. |
| [`CAP-022`](capabilities.md#cap-022) | `CORE` | `DISABLED` | `DEC-030`; `Q-02`, `Q-03`, `Q-22`; combined-presentation profile; `DISABLED-GATE: ACC-048` | Pilot acceptance не изисква едновременна презентация от множество issuers/credentials. **FULL: ENABLED** — J-15: combined synthetic credentials, exact signed request binding и no partial-as-full success. |
| [`CAP-023`](capabilities.md#cap-023) | `CORE` | `ENABLED` | `DEC-010`, `DEC-014`; request-policy/minimisation profile | Signed RP projection, intended use, exact predicate/attribute policy and fresh wallet disclosure authorization са mandatory. Synthetic record displays `NOT_APPLICABLE_SYNTHETIC` as a test marker, not lawful basis; age-check rejects `birth_date` and releases only `age_over_18=true`. |
| [`CAP-024`](capabilities.md#cap-024) | `CORE` | `CONDITIONAL` | `Q-02`, `Q-10`, `Q-14`; RP-pseudonym profile; `CONDITIONAL-GATE: ACC-027` | Pseudonyms се включват само ако избраните RP use cases имат pinned generation/deletion semantics. |
| [`CAP-025`](capabilities.md#cap-025) | `CORE` | `CONDITIONAL` | `DEC-022`; `Q-10`, `Q-14`, `Q-22`; disclosure-policy contract; `CONDITIONAL-GATE: ACC-024` | Catalogue-driven disclosure policy зависи от избрания credential domain и wallet contract. **FULL: ENABLED** — J-14: общият SVC-CATALOG предоставя synthetic domain disclosure policy; embedded policy не се отслабва. |
| [`CAP-026`](capabilities.md#cap-026) | `CORE` | `ENABLED` | `Q-14`; mobile backup/local-history/export policy | Pilot включва local dashboard с explicit Android/iOS backup exclusion, fresh-authorized selected-scope authenticated-encrypted export, no plaintext temp и forensic deletion tests; `Q-27` gates only the separate disabled `CAP-030` migration path. |
| [`CAP-027`](capabilities.md#cap-027) | `CORE` | `ENABLED` | `Q-01`, `Q-10`, `Q-14`; TS7 hand-off plus `J-27`/`CTR-042` disposition profile | Wallet създава доказуем hand-off без false RP completion; controller-scoped completion/partial/retention state остава отделен signed or authoritative receipt. |
| [`CAP-028`](capabilities.md#cap-028) | `CORE` | `ENABLED` | `Q-01`, `Q-10`, `Q-14`; TS8 authority-routing profile | Reporting flow е в scope; изпращане към реален DPA остава блокирано до actor/route approval. |
| [`CAP-029`](capabilities.md#cap-029) | `CONDITIONAL` | `DISABLED` | `DEC-026`; `Q-26`; immutable TS9 verifier-authentication profile; `DISABLED-GATE: ACC-017` | Foundation profile изрично държи W2W disabled преди одобрения Q-26 profile. **FULL: ENABLED** — J-11: pinned TS9 synthetic profile между два KVM emulators; няма TS3 WIA/KA disclosure или production verifier-authentication claim. |
| [`CAP-030`](capabilities.md#cap-030) | `CORE` | `DISABLED` | `DEC-027`; `Q-27`; immutable TS10 migration profile; `DISABLED-GATE: ACC-022` | Export/import/migration е изрично изключен до representability решение и dedicated contract. **FULL: ENABLED** — J-12: explicit synthetic TS10 interop profile за metadata/full choice, без proprietary field или private-key export. |
| [`CAP-031`](capabilities.md#cap-031) | `CONDITIONAL` | `DISABLED` | `DEC-030`; `Q-02`, `Q-14`; approved ZKP profile, threat review and external suite; `DISABLED-GATE: ACC-049` | Няма одобрен interoperable ZKP profile за първия pilot. **FULL: ENABLED** — J-24: само AgeAtLeast18V1, Longfellow v0.9/circuits v7; typed NON_PRODUCTION, без raw DOB или silent downgrade. |
| [`CAP-032`](capabilities.md#cap-032) | `CONDITIONAL` | `DISABLED` | `Q-24`; national representation/mandate profile; `DISABLED-GATE: ACC-051` | Legal-person и representation lifecycle не е част от текущите pilot actors/use cases. |
| [`CAP-033`](capabilities.md#cap-033) | `CONDITIONAL` | `DISABLED` | `DEC-030`; `Q-03`; TS12, payment-provider and legal actor profile; `DISABLED-GATE: ACC-050` | Payment SCA/dynamic linking не е избраният default pilot domain. **FULL: ENABLED** — J-17: TS12 1.0.1 synthetic PSP/ASPSP, two-factor categories и transaction binding; authentication не е payment acceptance. |
| [`CAP-034`](capabilities.md#cap-034) | `CORE` | `DISABLED` | `Q-03`, `Q-11`, `Q-13`, `Q-18`; future external-QES admission/free-QES profile; `DISABLED-GATE: ACC-009` | Active V1 е `V1-A SYNTHETIC_SIGNING_ONLY`: external-QES discovery, enrollment, provider credentials, routes и claims са изключени. Бъдещо `V1-B` enablement изисква отделна profile промяна и поне два independently qualified providers с еднакви admission criteria и neutral explicit user choice. |
| [`CAP-035`](capabilities.md#cap-035) | `CORE` | `ENABLED` | `DEC-028`; exact `V1-A SYNTHETIC_SIGNING_ONLY` subprofile and `CTR-044`; `BRANCH-DISABLED-GATE: ACC-060` qseal and `BRANCH-DISABLED-GATE: ACC-037` qualified timestamp | Enabled е само generated-PDF PAdES Baseline B-B mechanics. Signed manifest избира physical hardware/fresh-OS-auth lane или opaque non-exportable-through-contract CI test lane с deterministic fresh authorization/assurance NONE; fallback няма. Exact 256b/5m challenge binding/replay/idempotency и synthetic certificate/CRL lifecycle са mandatory. УЕП/AdES/QES/QC/qseal/timestamp/legal-effect claims са изключени; qualified-seal and qualified-timestamp branches are explicitly `disabled`. |
| [`CAP-036`](capabilities.md#cap-036) | `CORE` | `ENABLED` | `DEC-021`; typed validation matrix | `VALID`/`INVALID`/`INDETERMINATE`/`UNSUPPORTED` covers PID mdoc/SD-JWT VC, WIA, KA, trust/status, release evidence and synthetic device signing. QES/qseal/timestamp/preservation return `UNSUPPORTED`; no caller URL fetch or default report storage. |
| [`CAP-037`](capabilities.md#cap-037) | `CORE` | `CONDITIONAL` | `Q-11`, `Q-18`, `Q-21`; trusted-time/QTSA profile; `CONDITIONAL-GATE: ACC-032`; `CONDITIONAL-GATE: ACC-037` | Qualified timestamp path се активира само с QES/validation provider profile и failure semantics. |
| [`CAP-038`](capabilities.md#cap-038) | `CONDITIONAL` | `DISABLED` | `Q-14`, `Q-18`; `SRV-032`/`CTR-041` preservation actor, retention and qualified-service profile; `DISABLED-GATE: ACC-032`; `DISABLED-GATE: ACC-061` | Long-term qualified preservation е target extension, не първи pilot deliverable; evidence storage alone does not enable it. |
| [`CAP-039`](capabilities.md#cap-039) | `CORE` | `DISABLED` | `DEC-030`; `Q-01`, `Q-02`, `Q-12`; TS2 authority notification profile; `DISABLED-GATE: ACC-052` | Pilot не извършва официална provider notification/publication; допустими са само synthetic fixtures. **FULL: ENABLED** — J-18: active synthetic SVC-PREG/ADP-PROVIDER-NOTIF и TS2 receiver; никога Commission notification/publication. |
| [`CAP-040`](capabilities.md#cap-040) | `CORE` | `CONDITIONAL` | `DEC-022`, `DEC-030`; `Q-02`, `Q-22`; TS11 catalogue/owner profile; `CONDITIONAL-GATE: ACC-053` | Active profile има само exact unsigned release-bound local PID/RP manifest, catalogue schemas/models и negative no-route fixture. Няма `SVC-CATALOG` runtime/source worker, endpoint, credential, egress, cache или state; future ingestion изисква отделна promotion след authoritative-owner mapping. **FULL: ENABLED** — J-14/J-18: active synthetic SVC-CATALOG/CTR-031 и provider projection CTR-040; namespaced local metadata без authoritative TS11 claim. |
| [`CAP-041`](capabilities.md#cap-041) | `CORE` | `ENABLED` | `Q-02`, `Q-10`, `Q-11`, `Q-12`; trust-source/profile pins | Verifier, PID и active synthetic-signing validation използват fail-closed generated-root `SVC-TRUST` publisher/validator/read path. External trust fetch workers, real qualification semantics и future AdES/QES остават undeployed и отделно gated. |
| [`CAP-042`](capabilities.md#cap-042) | `CORE` | `ENABLED` | `Q-02`, `Q-07`, `Q-14`, `Q-15`; type-separated anonymity-set/refresh/observer profiles | Enabled slice използва 16 384-entry type-separated lists: 1 bit WIA/KA/PoA, 2 bits for separate PID formats, zlib, decoys, fresh random-unused indices/no reuse, 75% rollover and multiple lists. TTL 15m schedules use-independent refresh; every regular status JWT has exact `exp=iat+2678400` (31d), while LOW/ELEVATED independently enforce maximum accepted token age 24h/1h. Direct external wallet fetch в presentation path е забранен. Teardown invalidates indices/deletes mappings≤24h but atomically publishes the final all-invalid set/PID snapshot/trust+time head and retains only that non-identity static publication plane through teardown+31d; required public root/leaf/key validity is capped at 61 days. |
| [`CAP-043`](capabilities.md#cap-043) | `CORE` | `ENABLED` | `Q-12`; TS1 trust-mark/status profile | Synthetic UI трябва ясно да показва bounded `SYNTHETIC TEST / NOT CERTIFIED` status и да не имитира официален trust mark или човешки pilot. |
| [`CAP-044`](capabilities.md#cap-044) | `CORE` | `ENABLED` | `DEC-014`, `DEC-029`; exact `synthetic-lifecycle-notice-v1`; `Q-11`/`DEC-011` only for optional QES; `BRANCH-DISABLED-GATE: ACC-031` | Revoked-unit notice използва independent isolated synthetic mailbox, enqueue ≤60s, bounded retry, 24h deadline/payload TTL and 30d receipt TTL; lifecycle result remains separate. Post-validation QES notification stays executable-disabled. |
| [`CAP-045`](capabilities.md#cap-045) | `CORE` | `ENABLED` | `Q-01`, `Q-14`, `Q-16`; support/vulnerability route | Pilot участниците трябва да имат отделни support, security-report и vulnerability routes. |
| [`CAP-046`](capabilities.md#cap-046) | `CORE` | `ENABLED` | `Q-01`, `Q-14`, `Q-16`; incident/authority-notification policy | Internal detection, containment и exercises са в scope; реална regulatory dispatch чака authority approval. |
| [`CAP-047`](capabilities.md#cap-047) | `CORE` | `ENABLED` | `Q-01`, `Q-14`, `Q-16`; institutional role matrix | Pilot control plane изисква least privilege, workload identity, PAM и four-eyes за критични действия. |
| [`CAP-048`](capabilities.md#cap-048) | `CORE` | `ENABLED` | `Q-04`, `Q-09`, `Q-16`, `Q-25`; key inventory/ceremony profiles | Pilot keys, secrets и trust roots трябва да имат изричен owner, rotation и evidence. |
| [`CAP-049`](capabilities.md#cap-049) | `CORE` | `ENABLED` | `Q-14`, `Q-16`; per-field edge/service/audit allowlists and SIEM profile | Hop-local IDs, IP/UA/TLS/path/query/time/size minimisation and prohibited cross-layer joins preserve auditability without usage history. |
| [`CAP-050`](capabilities.md#cap-050) | `CONDITIONAL` | `DISABLED` | `DEC-008`; future enablement requires a new reviewed decision and privacy package; `DISABLED-GATE: ACC-011`; `DISABLED-GATE: ACC-070` | PID/WUA/UEP/QES/qseal and every identity-adjacent commitment route is executable-disabled: no call, wait, queue, retry, precomputation or substitute event. Binary release-manifest transparency remains a separate enabled capability in the following row. |
| [`CAP-051`](capabilities.md#cap-051) | `CORE` | `ENABLED` | `Q-02`, `Q-12`, `Q-14`, `Q-16`; evidence/status/privacy lifecycle rules | Pilot evidence е synthetic/minimised by default, няма identity search index и има field-level access/retention/deletion gate; immutable не означава unlimited retention. |
| [`CAP-052`](capabilities.md#cap-052) | `CORE` | `ENABLED` | `DEC-002`, [Q-17](../governance/decision-register.md#q-17)/`DEC-017`; reproducible-build, release-transparency and 2-of-3 witness policy | Open-source, SBOM, provenance, signed release and one digest-addressed immutable bundle per manifest sequence are required. The bundle verifies exact Rekor-v2 C2SP note/proof plus two distinct-domain OmniWitness cosignatures: external log/witness keys are separate from project JWS keys, resolved at signed times, and parsed note/cosignature bytes, origin/tree/root, `issued≤integrated≤witnessed≤expires`, key intervals/run horizon and durable quorum by `issued+15m` all bind before head CAS. Rollback uses the earliest accepted artifact-tuple origin and original bundle, while its complete digest closure remains available through the later teardown+31d/reference-expiry bound; non-identity manifest/transparency history is indefinite. Missing bundle/quorum/closure, stale/unknown/wrong key, time mismatch or split view blocks release without emergency bypass. |
| [`CAP-053`](capabilities.md#cap-053) | `CORE` | `DISABLED` | `Q-14`, `Q-16`, `Q-25`; production SLO/RTO/RPO/sovereignty and deletion-safe restore profile; `DISABLED-GATE: ACC-058` | Pilot staging не се представя като production runtime/HA/DR; production gate включва restore-before-serve deletion-marker/key reconciliation and no-resurrection evidence. |
| [`CAP-054`](capabilities.md#cap-054) | `CORE` | `ENABLED` | `DEC-003`; `synthetic-accessibility-v1` and `synthetic-assisted-web-v1` | Осем critical flows, четири AT lanes и exact web/native gates са приети. Explicit decline за двата RP fixtures минава през accessible `.test` simulator без wallet/credential/identity graph или production-equivalence claim; реалната national route остава promotion gate. |
| [`CAP-055`](capabilities.md#cap-055) | `CORE` | `ENABLED` | `ACC-036`; project-owned portable positive/negative suite | Project portable suite е mandatory implementation evidence и проверява exact enabled/disabled profiles и Android/iOS/server wire round trips. EUDI ITB snapshot-ът е limited fixture source, а functional assessment е oracle input. Exact OpenID Foundation и independent ISO 18013-5 suites още не са selected, но това е отделен promotion gate за external interoperability/certification claim, не conditional gate върху project suite-а. |
| [`CAP-056`](capabilities.md#cap-056) | `CORE` | `ENABLED` | `Q-02`; contract/versioning/change policy | Shared versioned contracts са prerequisite за независимо изпълнение и integration testing. |
| [`CAP-057`](capabilities.md#cap-057) | `CORE` | `ENABLED` | `DEC-014`; synthetic inventory/retention/no-real-data profile | Generated non-personal `SYN-*` only; fixed seeds apply only to non-security fixtures, while runtime keys/salts/nonces/identifiers/serials/mdoc random/status indices use unseeded/unrecorded OS CSPRNG. Machine profile fixes environment/domain/projection/raw/result/log/audit/evidence/notification/transparency retention, no-backup and teardown tombstones. Any non-synthetic input hard-blocks and returns to G5 privacy/authority admission. |

За `CAP-018` fixed replenishment е exact six-leg saga, не generic refresh:
initial PAR носи ordinary `dpop_jkt` плюс release-bound
`proof_of_age_replenishment_dpop_jkt` и
`proof_of_age_replenishment_dpop_proof` от отделен protected P-256 key. Consent,
accepted PAR, authorization code и Token Request bind-ват ordinary и dedicated
JKT; Token Request-ът има ordinary RFC 9449 proof плюс fresh dedicated proof за
exact Token Endpoint. PID access token-ът е ordinary-key-bound, а narrow refresh
family-то е dedicated-key-bound; one-key/two-role и proof/JKT/endpoint replay или
substitution reject-ват. След това
ATTEST standard unprotected `c_nonce` through exact empty request → fresh WP
WIA+30-key-bound KA exchange bound към exact nonce-а, с no-nonce WIA и
`KA.nonce=<exact c_nonce>` → rotating DPoP token → PID grant → един ATTEST
standard Credential Endpoint request за 30 credentials → daily-only STATUS
retirement after 120s. Credential proof е exactly one `proofs.jwt` entry signed
by `attested_keys[0]`; JOSE protected header-ът има exact `alg=ES256`,
`typ=openid4vci-proof+jwt`, `jwk=<exact crv/kty/x/y-only public projection of
KA attested_keys[0]>`,
`key_attestation=<exact KA>`, body-то има exact `aud`, `iat`, `nonce`, а
issued/KA/proof nonce са equal. Top-level/separate non-standard KA reject-ва. Admitted-true
initial/daily normal counts са five/six dedicated connections; false/unknown
завършва след leg 4 с four и без pool. Exact branch-ът е fixed padded
HTTP 200 `PREDICATE_NOT_SATISFIED` + request ID/no grant; PID atomically
terminalize-ва result+family, SVC-WP commit-ва `CTR-010` WIA/per-KA cleanup
и PID чака receipt-а. Wallet-ът destroy-ва 30 keys/WIA/KA/tokens/dedicated
DPoP key-а и disable-ва schedule-а; same-binding recovery не reevaluate-ва, а
re-enrollment изисква fresh explicit authorization. Nonce/WIA/token/grant recovery
е на UTC-minute, а retirement alone е на UTC-five-minute boundaries. Token
Endpoint reject-ва expired WIA/KA и committed-token replay свършва при earliest
first-request+24h/teardown/pre-rotation refresh absolute expiry/`WIA.exp`/`KA.exp`.
Committed credential body има само first next UTC-minute replay slot, докато
access token, KA, `c_nonce` и proof (`iat+60s`) са valid и nonce е unused или
identical-digest committed, със fresh DPoP header. Narrow refresh token-ът е inactive
преди PID-pair activation, expiring at teardown и prohibited за ordinary PID;
starts след teardown−150s/−300s се skip-ват без network, а at/after teardown е
terminal `GONE`; credential late/expired/different binding е fixed terminal,
fail-ва run-а и invalidates committed-unclaimed credentials, без recovery
endpoint/24h credential replay. Един authenticated padded OpenID4VCI
`400 invalid_nonce` без credential/status/grant/batch commit разрешава точно
един full five-leg fresh restart: server terminalize-ва old request/grant и
invalidates old WIA/KA преди response-а; wallet-ът destroy-ва old 30 keys,
nonce/WIA/KA/access token/grant, запазва само current refresh token/dedicated
DPoP key и, при ≥150s initial/≥300s daily plus every recalculated leg gate,
изпълнява fresh nonce→nonce-bound WIA/KA→token→grant→Credential Endpoint.
Insufficient time, друг protocol error, втори `invalid_nonce` или ambiguous
restart terminalize-ва и cleanup-ва без adaptive retry; restart connections не
променят normal 5/6 count.

За `CAP-052` всеки release-manifest sequence се подписва едва след създаването
на своята immutable content-addressed JCS release-verification trust capsule.
Manifest-ът и transparency bundle-ът съдържат един и същ digest на exact capsule
bytes; capsule-ът е ≤1 MiB и съдържа само exact bootstrap JWS/SPKI digest,
exact initial trust projection, exact manifest-required trust head и точно
деветте machine-profile release/log/witness project+external key IDs.
Intervening trust projections са separate immutable content-addressed compact-JWS
objects ≤262,144 bytes, retrieved backward по `previous_digest` и verified forward
от sequence zero; дългата heartbeat history не се embed-ва в capsule-а.
Historical verifier-ът получава expected bootstrap
SPKI pin от independent durable release record — capsule content/discovery не е
self-authenticating. Capsule history е indefinite D0 non-identity; expired
material проверява само historical signed-time key state и никога не разрешава
current policy, install, update или runtime trust.

Active synthetic transport-ът използва exact run-scoped P-256 transport root
и direct edge leaf с public validity `run_start..teardown+31d` (maximum 61
days), exact DNS SAN inventory/hostname validation и no session resumption.
При teardown edge-ът atomically премахва всички dynamic/mutating routes и
оставя само read-only GET/HEAD за exact final status/trust/time/
certification/release/content-addressed-history bytes. Те остават
byte-identical до teardown+31d; тогава listener-ът спира и transport
edge key-ът се destroy-ва. Няма private operation, issuance, authenticated
workflow или DNS/resolution след final horizon-а.

## Matrix invariant

Матрицата съдържа точно `CAP-001`–`CAP-057`, по един запис за capability и без
пропуски. Текущото разпределение е:

- `ENABLED`: 32;
- `CONDITIONAL`: 10;
- `DISABLED`: 15;
- общо: 57.

Нов capability ID не може да се счита за release-profiled, докато не получи
ред тук с target profile, pilot state, governing gate и обосновка.

## SYNTHETIC_FULL_V1 — втори engineering execution overlay

[`DEC-030`](../governance/decisions/DEC-030.md) приема функционалния superset
`SYNTHETIC_FULL_V1` чрез
[delta machine profile](../../baseline/test-profiles/synthetic-full-v1.yaml).
Parent е `SYNTHETIC_E2E_V1` под `V1-A SYNTHETIC_SIGNING_ONLY`; immutable
`DEC-003`/parent YAML продължават да определят E2E. FULL се избира изрично
при build/deployment; няма runtime fallback или implicit promotion.

Матрицата остава точно 57 реда с original `Pilot state`. Точният надпис
`FULL: ENABLED` в обосновката е overlay-state notation: за този profile
изрично изброените capability-level pilot negative gates се заменят с
positive/negative FULL acceptance. State-matching tokens в governing
колоната продължават да важат за `Pilot state`/E2E; не са FULL inactive
gates за ред, маркиран `FULL: ENABLED`. Всички други редове наследяват
pilot state и exact tokens, включително disabled branches. Target profile
не се променя. Delta profile е единственият machine-readable списък на
добавените capabilities и премахнатите само за FULL inactive gates.

| Свойство | FULL правило |
|---|---|
| Data/claims | `SYNTHETIC_ONLY`, `SYNTHETIC TEST / NOT CERTIFIED`, `production_use: PROHIBITED`; няма real-data, production, regulatory, certification, qualified-service или legal-effect claim. |
| Mandatory acceptance | Hermetic sealed build, unit/integration и negative tests, human-executed demo AC плюс един automated smoke drive за всеки task, web axe за всички web surfaces. |
| UI evidence | DSSE chains, qualification locks, MobSF gates и implementation evidence index не са required; non-UI security/domain controls и immutable executable pins остават. |
| Android run context | Hardware-accelerated KVM emulator на pinned SDK 37 x86_64 image е accepted qualification/run-context input; exact tool/image versions/digests и execution results, без physical/WSCD assurance. |
| iOS ceiling | Web rendering на SwiftUI screens върху iOS core, core integration и axe/smoke; няма native/platform claim. |
| Final engineering review | Internal fresh native technical/security/privacy reviewer agents на exact final candidate; `synthetic engineering only`, procedural unauthenticated PASS; E2E external institutional keyholder/RC/INDEX/FINAL tail не е prerequisite. |
| Demo boundary | `bg-open-wallet.test`, `mailbox.bg-open-wallet.test`; synthetic DNS/TLS/allowlisted endpoints, one-time mailbox challenge, no real provider route. |
| Deferred | J-25/J-26, qseal/timestamp/preservation остават disabled; `DEC-031` не е приет. Q-18/Q-24 и all real actor/QTSP/CAB/hosting/data gates остават promotion-only. |

FULL запазва липсата на entry point за всяка останала disabled capability,
central data-subject dossier, superadmin/console, Trust Mark rendering, manual
merge при `AMBIGUOUS` и Play/App Store console.

FULL effective разпределение: 50 `ENABLED`, 2 `CONDITIONAL`, 5 `DISABLED`
(57 общо). Осемнадесетте explicit delta реда добавят scope; original matrix
invariant остава 32/10/15 за pilot/E2E. `CAP-024`/`CAP-037` остават
conditional, а `CAP-032`/`CAP-034`/`CAP-038`/`CAP-050`/`CAP-053` disabled.
