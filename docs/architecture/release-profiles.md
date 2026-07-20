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
> regulatory-compliance статус и не разрешават production употреба. Реалното
> активиране остава блокирано от приложимите решения, immutable protocol
> profiles, controlled requirements, acceptance criteria и evidence gates.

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

Отрицателен acceptance gate, който доказва, че `DISABLED` capability остава
реално изключена, се свързва само чрез точния token
`DISABLED-GATE: ACC-###` в колоната `Governing decision / profile gate`.
Token-ът е допустим само в ред със state `DISABLED`; при повече от един gate
се повтаря изцяло за всеки `ACC-###`. Всеки ID трябва вече да съществува в
каноничния acceptance catalog и да описва отрицателно поведение. Обикновена
препратка към `ACC-###` не се приема за disabled gate, а непознат, повторен или
неправилно форматиран token кара repository validation-а да откаже профила.
Липсата на такъв token означава празен `disabled_acceptance_ids`, без
автоматично извеждане от положителните acceptance criteria на capability-то.

## Signing release-profile overlay

Този overlay подрежда signing пътя във времето, без да добавя capability ID,
без да променя target capability catalog-а и без да override-ва точните
`ENABLED`/`CONDITIONAL`/`DISABLED` стойности в pilot capability matrix по-долу.
Одобрената текуща продуктова политика избира `V1-A UEP_ONLY` за active V1.
[Q-11](../governance/decision-register.md#q-11) остава отворен за конкретните
provider, legal, funding и contract решения преди бъдещо преминаване към
`V1-B`; authorization и evidence границите остават по
[Q-18](../governance/decision-register.md#q-18) и
[Q-20](../governance/decision-register.md#q-20).

| Overlay | Обхват | Допустимо твърдение | Задължителни gates преди преминаване нататък |
|---|---|---|---|
| `TARGET` | Отделни wallet-held УЕП и remote-QES пътища; собствен QTSP е бъдеща target capability, а не V1 dependency. | Описва target intent, не release, readiness, qualified status или certification. | Одобрени actor/ownership boundaries, signing architecture, funding, standards и certification strategy. |
| `V1-A UEP_ONLY` | Wallet-held УЕП; QES enrollment, rQSCD credentials и own-QTSP entry points са изключени. AdES/QC sub-profile може да използва exact external QTSP само за QCP-n issuance/status. | Само точно ограниченият УЕП/AdES резултат. Няма production EUDI-QES, КЕП или собствен QTSP/qualified-service claim; AdES/QC/QCP-n claim е допустим само при independently validated external certificate/service status. | УЕП legal/security profile, exact certificate issuer/source, device/certificate lifecycle, interoperability, independent validation и отрицателен QES enablement test. |
| `V1-B UEP_EXTERNAL_QTSP` | Бъдещ V1-A extension с remote QES през поне два допуснати външни QTSP, всеки с независимо проверен приложим qualified status и exact provider configuration. | QES claim само в exact одобрения service/profile scope на изрично избрания от user provider; sandbox или pre-production evidence остава ясно означено и не е production claim. | Q-11/Q-18/Q-20 decisions; еднакви admission criteria; поне два independently qualified providers; neutral user choice без privileged/preselected provider; provider qualification и Trusted List status; contractually testable evaluated SAD/SAM path; CAB/scheme applicability, entitlement/funding, privacy, interoperability и operational evidence. |
| `V2 OWN_QTSP_CANDIDATE` | Бъдещ project-operated QTSP candidate с отделени CA/RA, TSA, status, SAM/rQSCD/HSM, IAM, audit и operational domains. | Architecture, PoC и certification-candidate claim; няма qualified service, production EUDI-QES или КЕП claim. | Формален actor/owner mandate, exact TOE и certified/notified component configuration, CAB plan, CP/CPS, key ceremonies, DR, security/privacy assessment и КРС pre-coordination. |
| `V3 OWN_QTSP_PRODUCTION` | Собствен QTSP е активиран само в одобрения production scope и exact assessed configuration. | Qualified/QES claim само за услугите и конфигурациите, които действително имат приложимите CAB/conformity, certification/notification, КРС, Trusted List и operational approvals. | Всички legal, CAB, certification-body, КРС, Trusted List, key-ceremony, staffing, monitoring, incident, continuity, audit и production-readiness gates са преминати с проверимо evidence. |

Преминаването между overlay профили не е автоматично след успешно техническо
демо. Особено `V2 OWN_QTSP_CANDIDATE` не се представя като `V3`: собствеността
върху инфраструктура или наличието на certified component не дават сами по
себе си qualified status, EUDI Wallet certification или право на production
QES claim.

Докато active profile е `V1-A UEP_ONLY`, external-QES discovery, enrollment,
credentials, signing routes, user entry points и claims са executable-disabled
или отсъстват. Ограниченият external issuer/status dependency на AdES/QC
sub-profile-а не е remote-QES provider route и не дава на issuer-а qualified
signing key или signature-creation роля.

Бъдещо преминаване към `V1-B` изисква отделна контролирана промяна на release
profile-а. Допуснатите доставчици минават по еднакви, публикувани и проверими
критерии; wallet-ът показва поне два допустими доставчика чрез изричен и
неутрален user choice. Няма privileged, sponsored или предварително избран
provider. Няма автоматично превключване между доставчици и неуспешна или
започната QES операция никога не се downgrade-ва към УЕП. Собственият QTSP
остава отделен бъдещ `V2`/`V3` path и не е dependency на active V1.

## Pilot capability matrix

Всички `Q-##` идентификатори сочат към каноничните decision briefs в
[decision register](../governance/decision-register.md#компактен-индекс).
`Profile gate` означава immutable, versioned и evidence-backed технически
профил, а не плаваща препратка към upstream документ.

| Capability | Target profile | Pilot state | Governing decision / profile gate | Кратка обосновка |
|---|---|---|---|---|
| [`CAP-001`](capabilities.md#cap-001) | `CORE` | `ENABLED` | `Q-02`; signed pilot distribution profile | Pilot builds трябва да имат integrity, update и rollback controls; store approval не се подразбира. |
| [`CAP-002`](capabilities.md#cap-002) | `CORE` | `ENABLED` | `Q-04`, `Q-07`, `Q-09`, `Q-29`; WIA/KA and account-confirmation profile | Wallet Instance и Wallet Unit activation са входът към всеки останал pilot flow. |
| [`CAP-003`](capabilities.md#cap-003) | `CORE` | `ENABLED` | `Q-01`, `Q-14`, `Q-24`, `Q-29`; account/recovery policy | Pilot lifecycle включва отделна user identity, self-service и bounded recovery. |
| [`CAP-004`](capabilities.md#cap-004) | `CORE` | `ENABLED` | `Q-04`, `Q-09`, `Q-23`; WSCD/device profile | Device-bound non-exportable keys са задължителна pilot security boundary. |
| [`CAP-005`](capabilities.md#cap-005) | `CORE` | `CONDITIONAL` | `Q-13`, `Q-24`; multi-unit/replacement policy | Пълният inventory, multi-unit и replacement модел зависи от националното entitlement решение. |
| [`CAP-006`](capabilities.md#cap-006) | `CORE` | `ENABLED` | `Q-01`, `Q-05`, `Q-06`, `Q-14`; LoA High profile | PID enrollment се изпитва със synthetic source data до разрешаване на real-data gates. |
| [`CAP-007`](capabilities.md#cap-007) | `CONDITIONAL` | `DISABLED` | `Q-05`, `Q-24`; applicable national/cross-border matching profile | Matching actor, legal applicability и ambiguity evidence не са избрани за първия pilot. |
| [`CAP-008`](capabilities.md#cap-008) | `CORE` | `ENABLED` | `Q-02`, `Q-05`, `Q-06`; PID schema/issuance profile | Един issuer и canonical PID attribute set са изрично в pilot scope. |
| [`CAP-009`](capabilities.md#cap-009) | `CORE` | `ENABLED` | `Q-05`, `Q-06`, `Q-14`; PID lifecycle/status profile | Pilot PID трябва да има activation, validity, revocation и bounded reissuance lifecycle. |
| [`CAP-010`](capabilities.md#cap-010) | `CORE` | `CONDITIONAL` | `Q-02`, `Q-22`; selected EAA/QEAA/PuB-EAA profile | Първият non-PID credential domain се активира само след Q-22 и pinned rulebook. |
| [`CAP-011`](capabilities.md#cap-011) | `CONDITIONAL` | `DISABLED` | `Q-01`, `Q-12`, `Q-22`; provider qualification/rulebook profile | Pilot не поема Attestation Provider роля без actor allocation и qualification evidence. |
| [`CAP-012`](capabilities.md#cap-012) | `CORE` | `CONDITIONAL` | `Q-02`, `Q-22`; credential issuance profile | Generic non-PID issuance се включва само за избрания attestation domain; PID issuance остава в `CAP-008`. |
| [`CAP-013`](capabilities.md#cap-013) | `CONDITIONAL` | `CONDITIONAL` | `Q-22`; non-PID attestation reissuance-trigger policy | Само изрично профилирани generic-attestation issuer/user triggers могат да влязат; core PID reissuance е в `CAP-009`, а migration е отделният `CAP-030`/`Q-27` path. |
| [`CAP-014`](capabilities.md#cap-014) | `CORE` | `CONDITIONAL` | `Q-14`, `Q-22`; credential lifecycle/deletion policy | Локално изтриване се активира по credential class след доказано разграничение от issuer revocation. |
| [`CAP-015`](capabilities.md#cap-015) | `CORE` | `CONDITIONAL` | `Q-02`, `Q-14`, `Q-22`; issuer-specific status profile | Generic status modes зависят от избрания credential domain; PID status е покрит от `CAP-009`. |
| [`CAP-016`](capabilities.md#cap-016) | `CORE` | `ENABLED` | `Q-02`, `Q-03`, `Q-10`, `Q-14`; OpenID4VP/ISO 18013-7 plus observer/collusion profile | Online presentation към двата pilot RP use cases е основен flow, но няма stable transcript metadata или presentation-triggered status/trust/registry/telemetry call. |
| [`CAP-017`](capabilities.md#cap-017) | `CORE` | `DISABLED` | `Q-02`, `Q-03`, `Q-10`; Digital Credentials API profile and external suite | Browser mediation/cross-device hand-off не е част от текущия pinned pilot channel set. |
| [`CAP-018`](capabilities.md#cap-018) | `CORE` | `ENABLED` | `Q-02`, `Q-04`, `Q-10`, `Q-14`, `Q-15`; ISO 18013-5 reader/no-phone-home profile | Proximity/offline presentation използва pinned local cache и emit-ва нито wallet network call, нито mandatory interaction telemetry. |
| [`CAP-019`](capabilities.md#cap-019) | `CORE` | `ENABLED` | `Q-03`, `Q-10`, `Q-14`, `Q-15`; verifier/RP SDK isolation profile | Reference verifier/SDK са in scope само с RP/tenant-separated short-TTL state, one-time encrypted raw response, no backup and colluding-RP privacy tests. |
| [`CAP-020`](capabilities.md#cap-020) | `CORE` | `ENABLED` | `Q-01`, `Q-10`, `Q-12`; RP registration/certificate profile | Всеки pilot RP трябва да е allowlisted с intended use и bounded certificate lifecycle. |
| [`CAP-021`](capabilities.md#cap-021) | `CORE` | `DISABLED` | `Q-03`, `Q-10`, `Q-14`; intermediary-chain/zero-persistence profile | Първият pilot използва директни RP integrations. Future enablement изисква actor/purpose separation, end-to-end transaction binding и доказано zero-persistence при forward, retry, crash, queue/dead-letter и terminal failure. |
| [`CAP-022`](capabilities.md#cap-022) | `CORE` | `DISABLED` | `Q-02`, `Q-03`, `Q-22`; combined-presentation profile | Pilot acceptance не изисква едновременна презентация от множество issuers/credentials. |
| [`CAP-023`](capabilities.md#cap-023) | `CORE` | `ENABLED` | `Q-10`, `Q-14`; request-policy/minimisation profile | RP authentication, intended use, minimisation и fresh wallet disclosure authorization са задължителни за всеки pilot presentation; authorization не се представя като RP lawful basis или GDPR consent. |
| [`CAP-024`](capabilities.md#cap-024) | `CORE` | `CONDITIONAL` | `Q-02`, `Q-10`, `Q-14`; RP-pseudonym profile | Pseudonyms се включват само ако избраните RP use cases имат pinned generation/deletion semantics. |
| [`CAP-025`](capabilities.md#cap-025) | `CORE` | `CONDITIONAL` | `Q-10`, `Q-14`, `Q-22`; disclosure-policy contract | Catalogue-driven disclosure policy зависи от избрания credential domain и wallet contract. |
| [`CAP-026`](capabilities.md#cap-026) | `CORE` | `ENABLED` | `Q-14`; mobile backup/local-history/export policy | Pilot включва local dashboard с explicit Android/iOS backup exclusion, fresh-authorized selected-scope authenticated-encrypted export, no plaintext temp и forensic deletion tests; `Q-27` gates only the separate disabled `CAP-030` migration path. |
| [`CAP-027`](capabilities.md#cap-027) | `CORE` | `ENABLED` | `Q-01`, `Q-10`, `Q-14`; TS7 hand-off plus `J-27`/`CTR-042` disposition profile | Wallet създава доказуем hand-off без false RP completion; controller-scoped completion/partial/retention state остава отделен signed or authoritative receipt. |
| [`CAP-028`](capabilities.md#cap-028) | `CORE` | `ENABLED` | `Q-01`, `Q-10`, `Q-14`; TS8 authority-routing profile | Reporting flow е в scope; изпращане към реален DPA остава блокирано до actor/route approval. |
| [`CAP-029`](capabilities.md#cap-029) | `CONDITIONAL` | `DISABLED` | `Q-26` / `DEC-026`; immutable TS9 verifier-authentication profile | Foundation profile изрично държи W2W disabled преди одобрения Q-26 profile. |
| [`CAP-030`](capabilities.md#cap-030) | `CORE` | `DISABLED` | `Q-27` / `DEC-027`; immutable TS10 migration profile | Export/import/migration е изрично изключен до representability решение и dedicated contract. |
| [`CAP-031`](capabilities.md#cap-031) | `CONDITIONAL` | `DISABLED` | `Q-02`, `Q-14`; approved ZKP profile, threat review and external suite | Няма одобрен interoperable ZKP profile за първия pilot. |
| [`CAP-032`](capabilities.md#cap-032) | `CONDITIONAL` | `DISABLED` | `Q-24`; national representation/mandate profile | Legal-person и representation lifecycle не е част от текущите pilot actors/use cases. |
| [`CAP-033`](capabilities.md#cap-033) | `CONDITIONAL` | `DISABLED` | `Q-03`; TS12, payment-provider and legal actor profile | Payment SCA/dynamic linking не е избраният default pilot domain. |
| [`CAP-034`](capabilities.md#cap-034) | `CORE` | `DISABLED` | `Q-03`, `Q-11`, `Q-13`, `Q-18`; future external-QES admission/free-QES profile | Active V1 е `V1-A UEP_ONLY`: external-QES discovery, enrollment, provider credentials, routes и claims са изключени. Бъдещо `V1-B` enablement изисква отделна profile промяна и поне два independently qualified providers с еднакви admission criteria и neutral explicit user choice. |
| [`CAP-035`](capabilities.md#cap-035) | `CORE` | `DISABLED` | `Q-03`, `Q-11`, `Q-18`, `Q-20`; future typed QES/seal authorization profile | Active V1 няма QES signing route или claim. Бъдещото `V1-B` не допуска privileged/preselected provider, automatic provider switching или QES-to-UEP downgrade; legal-entity seal остава отделен disabled-by-default sub-profile. |
| [`CAP-036`](capabilities.md#cap-036) | `CORE` | `ENABLED` | `Q-02`, `Q-21`; validation API and policy profiles | Един generic validation API е изрично в pilot scope за PID, evidence и избраните signatures. |
| [`CAP-037`](capabilities.md#cap-037) | `CORE` | `CONDITIONAL` | `Q-11`, `Q-18`, `Q-21`; trusted-time/QTSA profile | Qualified timestamp path се активира само с QES/validation provider profile и failure semantics. |
| [`CAP-038`](capabilities.md#cap-038) | `CONDITIONAL` | `DISABLED` | `Q-14`, `Q-18`; `SRV-032`/`CTR-041` preservation actor, retention and qualified-service profile | Long-term qualified preservation е target extension, не първи pilot deliverable; evidence storage alone does not enable it. |
| [`CAP-039`](capabilities.md#cap-039) | `CORE` | `DISABLED` | `Q-01`, `Q-02`, `Q-12`; TS2 authority notification profile | Pilot не извършва официална provider notification/publication; допустими са само synthetic fixtures. |
| [`CAP-040`](capabilities.md#cap-040) | `CORE` | `CONDITIONAL` | `Q-02`, `Q-22`; TS11 catalogue/owner profile | Catalogue ingestion се включва за избрания attestation domain след authoritative-owner mapping. |
| [`CAP-041`](capabilities.md#cap-041) | `CORE` | `ENABLED` | `Q-02`, `Q-10`, `Q-11`, `Q-12`; trust-source/profile pins | Verifier, PID и conditional QES flows изискват еднакво fail-closed trust resolution. |
| [`CAP-042`](capabilities.md#cap-042) | `CORE` | `ENABLED` | `Q-02`, `Q-07`, `Q-14`, `Q-15`; type-separated anonymity-set/refresh/observer profiles | Enabled slice покрива Wallet Unit и PID чрез signed cacheable/bulk artefacts без stable query, enumeration или use-triggered fetch. Direct external wallet fetch в presentation path е забранен във всеки profile; generic attestation/provider namespaces могат да се активират само с exact approved, use-independent scheduled/batched prefetch/cache profile. |
| [`CAP-043`](capabilities.md#cap-043) | `CORE` | `ENABLED` | `Q-12`; TS1 trust-mark/status profile | Pilot UI трябва ясно да показва bounded `PILOT / NOT CERTIFIED` status и да не имитира официален trust mark. |
| [`CAP-044`](capabilities.md#cap-044) | `CORE` | `ENABLED` | `Q-14`, `Q-16`; mandatory lifecycle-notice route; `Q-11`/`DEC-011` only for the optional QES channel | Revoked-unit notice запазва поне един lawful independent route, който не може да бъде изключен чрез preferences. Отделният post-validation QES channel остава disabled, докато не бъдат одобрени separate consent, revocation, privacy и delivery-evidence правила. |
| [`CAP-045`](capabilities.md#cap-045) | `CORE` | `ENABLED` | `Q-01`, `Q-14`, `Q-16`; support/vulnerability route | Pilot участниците трябва да имат отделни support, security-report и vulnerability routes. |
| [`CAP-046`](capabilities.md#cap-046) | `CORE` | `ENABLED` | `Q-01`, `Q-14`, `Q-16`; incident/authority-notification policy | Internal detection, containment и exercises са в scope; реална regulatory dispatch чака authority approval. |
| [`CAP-047`](capabilities.md#cap-047) | `CORE` | `ENABLED` | `Q-01`, `Q-14`, `Q-16`; institutional role matrix | Pilot control plane изисква least privilege, workload identity, PAM и four-eyes за критични действия. |
| [`CAP-048`](capabilities.md#cap-048) | `CORE` | `ENABLED` | `Q-04`, `Q-09`, `Q-16`, `Q-25`; key inventory/ceremony profiles | Pilot keys, secrets и trust roots трябва да имат изричен owner, rotation и evidence. |
| [`CAP-049`](capabilities.md#cap-049) | `CORE` | `ENABLED` | `Q-14`, `Q-16`; per-field edge/service/audit allowlists and SIEM profile | Hop-local IDs, IP/UA/TLS/path/query/time/size minimisation and prohibited cross-layer joins preserve auditability without usage history. |
| [`CAP-050`](capabilities.md#cap-050) | `CONDITIONAL` | `DISABLED` | `Q-08`, `Q-14`, `Q-17`; identity-transparency DPIA, hiding/batching, retention and independent membership/linkability/observer tests | PID/WUA/QES/qseal and every identity-adjacent commitment route is executable-disabled: no call, wait, queue, retry, precomputation or substitute event. A future profile change needs all gates and explicit residual-risk approval. Binary release-manifest transparency remains separate enabled `CAP-052` and does not activate identity event types. |
| [`CAP-051`](capabilities.md#cap-051) | `CORE` | `ENABLED` | `Q-02`, `Q-12`, `Q-14`, `Q-16`; evidence/status/privacy lifecycle rules | Pilot evidence е synthetic/minimised by default, няма identity search index и има field-level access/retention/deletion gate; immutable не означава unlimited retention. |
| [`CAP-052`](capabilities.md#cap-052) | `CORE` | `ENABLED` | `Q-02`, `Q-12`, `Q-16`, `Q-17`; reproducible-build, release-transparency and witness policy | Open-source, SBOM, provenance, signed release, exact-manifest inclusion/checkpoint и required witness evidence са част от pilot assurance boundary. |
| [`CAP-053`](capabilities.md#cap-053) | `CORE` | `DISABLED` | `Q-14`, `Q-16`, `Q-25`; production SLO/RTO/RPO/sovereignty and deletion-safe restore profile | Pilot staging не се представя като production runtime/HA/DR; production gate включва restore-before-serve deletion-marker/key reconciliation and no-resurrection evidence. |
| [`CAP-054`](capabilities.md#cap-054) | `CORE` | `ENABLED` | `Q-01`, `Q-03`, `Q-10`, `Q-14`; accessibility/alternative-access profile | Bulgarian/English, accessible critical flows и registry-published alternative-access routes са част от pilot acceptance, но точната national alternative-access procedure остава gated от Q-01. |
| [`CAP-055`](capabilities.md#cap-055) | `CORE` | `ENABLED` | `Q-02`, `Q-12`; approved external conformance suites | Всеки включен protocol/format трябва да има pinned positive и negative interoperability evidence. |
| [`CAP-056`](capabilities.md#cap-056) | `CORE` | `ENABLED` | `Q-02`; contract/versioning/change policy | Shared versioned contracts са prerequisite за независимо изпълнение и integration testing. |
| [`CAP-057`](capabilities.md#cap-057) | `CORE` | `ENABLED` | `Q-01`, `Q-14`, `Q-16`; DPIA, field/observer, retention, rights/deletion and correlation policy | Data inventory, lawful basis, identifier/observer exposure, no-phone-home, collusion, rights/`J-27`/`CTR-042`, deletion-safe restore and prohibited-correlation gates важат за целия pilot. |

## Matrix invariant

Матрицата съдържа точно `CAP-001`–`CAP-057`, по един запис за capability и без
пропуски. Текущото разпределение е:

- `ENABLED`: 31;
- `CONDITIONAL`: 11;
- `DISABLED`: 15;
- общо: 57.

Нов capability ID не може да се счита за release-profiled, докато не получи
ред тук с target profile, pilot state, governing gate и обосновка.
