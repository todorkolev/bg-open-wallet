# Current documentation and compliance gap assessment

**Assessment opened:** 17.07.2026 · **Last revised:** 22.07.2026 · **Status:**
current living assessment; Git history is the dated change record.

[← Compliance workspace](README.md) · [Wiki начало](../README.md) ·
[Traceability](../evidence/README.md)

> **Заключение:** документацията е по-добре структурирана за бъдеща оценка, но
> проектът **не е оценен като compliant, certified или production-ready**.
> Всички 86 controlled requirement groups и 358 candidate source mappings са
> `NOT_ASSESSED`, production/conformance profile-ът е `PENDING`, а 34
> source/standard dispositions са `PENDING_REVIEW`. Отделно,
> `SYNTHETIC_E2E_V1` engineering projection и source snapshot-ът са приети
> за имплементация; 38 conjunctive parents вече имат 146 canonical atomic child
> controls, но product code и evidence още липсват. Това е engineering
> gap assessment, не правно становище.

## Текуща maturity картина

```mermaid
flowchart LR
    Sources["Official-source register<br/>наличен"] --> Mapping["86 controlled requirement groups / 358 source mappings<br/>NOT_ASSESSED"]
    Mapping --> Profile["Production conformance<br/>PENDING"]
    Mapping --> Synthetic["Synthetic engineering profile<br/>ADOPTED"]
    Synthetic --> Build["Implementation<br/>not started"]
    Profile -. promotion gate .-> Review
    Build --> Evidence["Test evidence<br/>missing"]
    Evidence --> Review["Independent legal / technical / CAB review<br/>missing"]
    Review --> Claim["Bounded compliance claim<br/>not permitted yet"]
```

## Коригирани документационни проблеми

| Област | Предишен риск | Текуща корекция |
|---|---|---|
| Upstream baseline | Candidate release и checkout на `main` можеха да изглеждат като една версия | [`versions.lock`](../../baseline/versions.lock) отделя candidate release от observed local gitlink и маркира липсващите shallow-clone objects като непроверени локално |
| WUA terminology | WIA беше описвана като самостоятелен toggle/обща attestation | WUA е umbrella за отделните WIA и KA; lifecycle и revocation chaining са разделени |
| TS3 evidence coverage | WIA/KA privacy, TTL, single-use, status horizon и polling бяха само prose/open-question material | `SRV-020` и `ACC-039` контролират 15-minute WIA/KA TTL, linkability limits, KA/key single-use и exact status-reference expiry at verified planned teardown +31d, capped by status-root `notAfter`, at least 31 days after every issuance/use and strictly after the maximum bound PID/PoA `validUntil`; issuance-time check и ≤24h cadence важат за по-дълго валиден PID, а при PID validity под 24h observed TS3 допуска само issuance check |
| Lifecycle | Wallet Solution suspension, Wallet Unit revocation и local safety hold бяха слети | Solution и unit имат отделни ARF state machines; project hold е orthogonal control, replacement е relation |
| Unit revocation | User authentication и independent notification channel не бяха testable clauses | `WAL-010`/`SRV-005` изискват registered-user authentication; `SRV-017`/`ACC-044` изискват канал извън revoked Wallet Unit |
| Activation | Wallet Unit activation неправилно доказваше civil identity на LoA High, pre-issue-ваше credential-flow WIA/KA и не правеше ARF Topic 40 prerequisites testable | Unit activation установява provider/instance trust, independent recovery, approved WSCA/WSCD keystore/user-control challenge и authorization за future attestation capability, но не издава WIA/KA. Actual one-process WIA и nonce-bound one-use KA се издават едва за конкретен issuance process след target-issuer `c_nonce`; PID identification/delivery/activation и production LoA High/WSCA/WSCD evidence имат отделни gates |
| Wallet-to-wallet | WIA/KA неправилно се използваха за mutual authentication | TS3 artefacts остават issuance-only; W2W е disabled в SYNTHETIC_E2E_V1; FULL DEC-026 изпълнява two-emulator QR/BLE с explicit synthetic ReaderAuth/unit-status substitute, local history и restart-safe quotas; standardized TS9 authentication и independent interoperability остават promotion-gated |
| PID lifecycle | Issuer state, Wallet Unit transition и activation се сливаха | ARF issuer/unit lifecycle-ите са отделни; local `ACTIVATION_PENDING` блокира употребата, но не променя issuer/unit state; pre-provisioned `ISSUED` edge остава explicit profile decision |
| RP governance | Access и optional registration certificates се смесваха; terminal state се различаваше | Ролите са разделени и каноничният registry terminal state е `CANCELLED` |
| RP implementation boundary | Registry можеше да изглежда като signer и custodian на двата certificate типа | Отделни access-CA/registration-CA adapters и ownership paths пазят provider keys извън `SVC-RPREG` |
| Credential formats | SD-JWT VC можеше да се чете като автоматично изпълнение на W3C VCDM 1.1 референцията, а moved PID Rulebook се приписваше на ARF repository pin-а | Съответствието остава неустановено до exact standard/Rulebook pin, clause mapping и independent review; `GUIDE-EU-004` и отделният observed Rulebook 1.6 lock пазят provenance-а отделен. Rulebook claim-ът за updated CIR 2024/2977 и portrait gate-ът 24 месеца след неизвестната entry-into-force дата остават `CW-001` blocker и не се приписват на `LAW-EU-003` |
| rQES authorization | Project AER и SAD можеха да изглеждат еквивалентни, а detached evidence — като доказано QTSP enforcement | `WAL-027`/`ACC-009`/`ACC-010` изискват exact evaluated SAD/SCAL authorization с direct SAM enforcement; legacy/project AER е само optional audit/interoperability evidence и не носи activation, validity или sole-control claim |
| Recovery | Lost-device flow обещаваше безусловно reissuance | Нови keys/attestations са задължителни; credential reissuance следва policy на конкретния issuer |
| Migration object | Generic data/configuration беше смесено с TS10 `MigrationData`, а ARF Mig_03a fallback изглеждаше representable без доказателство | `WAL-023`/`ACC-022` запазват ARF metadata-or-transfer semantics и mandatory JWE algorithms, в SYNTHETIC_E2E_V1 capability-то остава disabled; FULL DEC-027 приема synthetic-ts10-migration-v1 с existing CredentialInfo metadata/reissue choice като explicit semantic exception, без нов field/private-key export; unmodified TS10/real cross-wallet admission остава promotion-gated |
| Transparency trace | Binary release transparency и identity-transaction transparency бяха смесени в един безусловен gate | `CAP-052`/`SUP-001`/`ACC-014` държат core release manifest, inclusion, checkpoint и witness gate; `CAP-050`/`ACC-011` държат WUA/PID/QES/qseal event types отделно conditional и забраняват log call/wait, когато type-ът е disabled |
| Trust publication | Commission-owned TLPub duties бяха приписани на national `SVC-TRUST` | Commission artefacts са external validated inputs; national/project mirror behavior е отделна project policy |
| Privacy/evidence | „Opaque“ и успешен тест можеха да се приемат за достатъчни | Linkability/personal-data classification, DPIA, reviewer и immutable evidence са отделни gates |
| Binding/guidance/currentness | ARF, EUDI moving material, draft amendment или interpretive guidance можеше да запълни липсващ legal actor/effective date | `legal-sources.md` и candidate profile вече изискват authentic OJ/ELI за binding claim, отделен guidance/project-policy provenance и currentness review преди profile freeze, real data, RC и CAB handoff; всички substantive assessments остават `NOT_ASSESSED`/`PENDING` |
| Real-data/DPIA governance | Q-14 беше P1 с `UNASSIGNED` cadence и твърде общ evidence list | `DEC-014` приема `real_data=NO` и strict generated-synthetic boundary за техническата имплементация; real-data promotion изисква нов complete role/basis/Article 9/notices/RoPA/DPIA/Article 36 package с independent DPO review |
| Retention, transfers и statistics | Pilot log durations, EU location или aggregate metric можеха да изглеждат като одобрени privacy решения | 15-minute/30-day/180-day/no-report-storage periods са accepted synthetic test controls, не production/legal periods; registrar records са отделени, а real dataset deletion/backup/legal-hold, processor/subprocessor/Chapter V/egress и statistics gates остават Q-14/Q-25 promotion evidence |
| Dashboard deletion | Minimum retention беше описан като забрана за user deletion | User може да изтрие всеки transaction след warning; non-user/capacity deletion има отделни ограничения и export guidance |
| Certification wording | Evidence pack можеше да изглежда като certification result | Pack-ът е само certification-relevant; TOE и verdict се определят от приложимата схема/CAB |
| Full-target decomposition | Pilot-focused pages не даваха проверима спецификация на всеки system/component/external boundary | 86 controlled requirement groups, 57 system capabilities, 39 component dossiers, 20 integration dossiers, 44 contracts, 27 journeys и system-to-component crosswalk описват target-а; release profile отделя pilot intent от readiness/compliance |
| Provider/catalogue authority | Provider registry, TS2 notification и TS11 catalogue можеха да се четат като една authority функция | `CTR-030`, `CTR-040` и `CTR-031` разделят registry/admin/discovery, allowlisted TS2 dispatch и externally governed catalogue mirror; local record не създава qualification/certification |
| Payment SCA legal boundary | Bespoke factor/provider-result flow можеше да замести TS12 SCA Attestation/OID4VP модела и да изглежда като PSD2 compliance доказателство | `WAL-032`/`SRV-031`/`ACC-050` вече изискват external ASPSP/PSP-issued SCA Attestation, category/type/schema/disclosure/JAR validation и HAIP KB-JWT response; PSP запазва applicability, exemption, payment outcome и compliance решението |
| Qualified signature/seal/preservation | Holder QES, legal-entity seal и evidence retention не бяха достатъчно разделени, а optional preservation failure можеше да скрие валиден seal success | `WAL-035`/`ACC-060` забраняват credential-role substitution; `SRV-032`/`ACC-061`/`CTR-041` държат preservation като отделна external qualified service, не приписват статуса на `OPS-EVIDENCE` и отчитат seal и preservation резултатите независимо |
| Pilot readiness applicability | Readiness rollups и M5 можеха да изискват QES, W2W или migration, въпреки че release matrix ги държи conditional/disabled | `SUC-001`–`SUC-012`, `ACC-017`/`ACC-022`, decision priorities и roadmap вече следват `ENABLED`/`CONDITIONAL`/`DISABLED`: неизбрана capability изисква disabled/gate evidence, а не скрито scope разширение |
| Capability ownership and contracts | Някои system collaborators нямаха component-capability allocation; credential deletion сочеше само history, а verifier registry read се приписваше на несъвместими contracts | Crosswalk-ът покрива всеки деклариран component; wallet credential lifecycle и history съвместно покриват `CAP-014`; `CTR-005` е единственият signed/cacheable RP registry read boundary, а validator-ът проверява component allocation и reverse index |
| PubEAA TS2 provenance | PubEAA notification gate беше погрешно свързан с отложените Articles 6–9 на 2025/1569 | `SRV-024`/`CTR-030` и traceability сочат Article 5/Annex III; Articles 6–9 остават отделно при `SRV-025` catalogue/authentic-source branch |
| QSCD/QTSP/trusted-list source provenance | 2025/1570, 2025/1572 и 2025/2164 липсваха от controlled register-а, а ETSI TS 119 612 можеше да се приложи без точен legal/list-type scope | `LAW-EU-038`–`LAW-EU-040` и trace rows вече записват verified authentic-OJ operative provisions and publication/entry/application dates; actor/applicability review остава `PENDING`, а TS 119 612 не се прехвърля към TS 119 602 LoTEs или всеки EUDI list |

## Отворени compliance blockers

| ID | Blocker | Защо блокира | Необходим резултат | Required owner/reviewer role |
|---|---|---|---|---|
| <a id="gap-01"></a>`GAP-01` | Български роли и действаща национална рамка | `LAW-BG-001`–`LAW-BG-003` регистрират horizontal privacy/e-commerce/e-communications rules, но не определят EUDI Wallet production mandate, registrar, supervisor, DPO/privacy authority, rights/breach owners или controllers/joint controllers/processors; wallet-specific text remains `BG-DRAFT-001` | Adopted wallet-specific official national source + current horizontal-law review + Q-01 decision + per-processing actor/controller map + Article 26/28 and privacy/incident RACI evidence | Legal / institution / DPO |
| <a id="gap-02"></a>`GAP-02` | Clause-level legal review и currentness | Seed mapping-ът е candidate interpretation от агенти; actor/effective date и specialist reviews още не са структурирано приключени. Official metadata за `LAW-EU-038`–`LAW-EU-041` е регистрирана на 20.07.2026, но applicability/actor review и reconciliation на новите format transitions не са завършени; planned amendments/ARF/TS/national scheme могат да се променят след design review | Всеки приложим ред да има resolved actor/effective date, exact authentic-act clauses, отделни legal и technical reviewers с дати и approved interpretation; всеки unmapped source да има reviewed disposition; dated currentness event и impact diff преди profile freeze, real data, RC/CAB и след C1/C2 trigger | Legal baseline owner + technical reviewer |
| <a id="gap-03"></a>`GAP-03` | Production и conditional technical profiles | `DEC-002`/`DEC-007` и machine profile-ът пиноват active synthetic inputs; production OpenID/HAIP/PID/ISO/ETSI/status/crypto conformity и disabled TS9/TS10/W2W/migration choices не са одобрени | G1 exact wire/contract pins за active slice; отделен production conformance set и Q-26/Q-27 само преди съответното enablement/promotion | Architecture / security / interop |
| <a id="gap-04"></a>`GAP-04` | Per-slice dependency и production adoption evidence | `DEC-002` приема локалните observed commits за synthetic implementation; неналичните candidate release-tag objects не блокират този snapshot, но няма built-artifact fit/licence/security/maintenance/production verdict | Всеки slice преди build пинова direct/transitive locks, checksums/digests, licences и SBOM inputs; production adoption добавя hardening и independent review | Baseline owner / Engineering / Security / Legal |
| <a id="gap-05"></a>`GAP-05` | Certification scheme и TOE | Evidence scope не може да се самодефинира от проекта | National scheme, CAB liaison, TOE boundary и evidence-format decision | Certification lead / CAB |
| <a id="gap-06"></a>`GAP-06` | Real-data privacy promotion | `DEC-014` затваря synthetic implementation boundary, но няма approved per-processing actor/purpose/Articles 6/9 map, notices, RoPA, DPIA/residual-risk/Article 36 decision, real retention/deletion/backup schedule, recipient/subprocessor/transfer assessment или written real-data authority | Нов complete Q-14 real-data decision; synthetic-to-real flag остава nonexistent/blocked до immutable approval with scope/expiry/kill switch and independent privacy tests | Data Governance and Privacy Owner / independent DPO / Legal / Security / institution |
| <a id="gap-07"></a>`GAP-07` | LoA High и authentic sources | Synthetic adapter не доказва production identity proofing или register authority | Approved onboarding routes, source contracts, evidence and failure handling | PID/WP owners / institution |
| <a id="gap-08"></a>`GAP-08` | Real RP ecosystem и legal minimisation review | `DEC-010` приема synthetic registry/access-CA separation, signed projection и over-request enforcement; real registrar/CA actors, legal identity-necessity/basis/retention/recipient review, pseudonymous/derived production path, intermediary and alternative path are not approved | G1 synthetic schemas/tests сега; преди real RP admission — authority/CA contracts, manifests, Legal+DPO review, currentness record and negative tests | RP governance / legal / DPO / privacy engineering |
| <a id="gap-09"></a>`GAP-09` | QES entitlement и QTSP contract | Sandbox signing и optional detached AER не изпълняват production free-QES, liability или evaluated SAD/SCAL-to-SAM enforcement obligations | Approved QTSP/provider profile, direct and testable SAD/SAM contract mapping, explicit legacy-evidence disposition, entitlement/funding policy and conformance evidence | QES / legal / procurement |
| <a id="gap-10"></a>`GAP-10` | Incident, breach and rights operation | Wallet timelines са описани, но national contacts, CIRAS route and authority are pending; GDPR Articles 33–34 risk decisions/clocks and erasure/report hand-off-versus-action states lack separate exercised evidence | Exercised GDPR and Regulation 2025/847 decision trees, recipient register, notification adapter, timestamp/late-notification evidence, minimised packages and rights-state tests | Security ops / authority / Legal / DPO |
| <a id="gap-11"></a>`GAP-11` | Implementation evidence | Няма product code, deployed controls, test results, SBOM или independent assessment | Изпълнени work packages и immutable evidence chain | Engineering / verification |
| <a id="gap-12"></a>`GAP-12` | Requirement decomposition | Някои parent IDs събират независимо имплементируеми или оценими obligations; един row-level status би скрил partial implementation, особено за GDPR roles/bases/rights/transfers, RP minimisation, unlinkability/issuer observability/status, local history/provider access, telemetry/statistics and retention/deletion | `WP-00` atomic child controls с отделни binding/guidance/project provenance, tests, owners, evidence/reviewer and status; parent aggregation rule | Requirements / privacy architecture / verification |
| <a id="gap-13"></a>`GAP-13` | Payment SCA actor, Bulgarian transposition and provider contract | TS12/PSD2/RTS mappings are candidate-only; wallet support cannot decide PSP applicability, exemptions or compliance | Named PSP/ASPSP actor map, verified Bulgarian transposition, immutable TS12 profile, contract and independent legal/security test review | Payment owner / Legal / Security / PSP |
| <a id="gap-14"></a>`GAP-14` | Qualified seal and preservation production boundaries | Legal-entity mandate, seal credential/provider and qualified-preservation service/retention profile are unselected | Approved mandate/rulebook, typed QTSP contracts, qualified-service/trust evidence, preservation policy, negative tests and legal/technical review | QES/QTSP owner / Legal / DPO / Procurement |
| <a id="gap-15"></a>`GAP-15` | External issuer, provider-registry and catalogue authority contracts | SYNTHETIC_E2E_V1 CTR-039/CTR-040/CTR-031 are immediate no-route gates; FULL DEC-022/DEC-030 admits the internal synthetic PSP/provider/common-catalogue branches only. Real competent registrar, external issuer and authoritative catalogue publisher remain promotion-gated | Institutional RACI, signed interfaces/contracts, trust roots, lifecycle/exit tests and source-specific evidence before any executable promotion | Credential ecosystem / Institution / Legal |

Последната колона описва необходимата роля, не текущо назначен owner. Докато
decision/risk register-ът показва `UNASSIGNED`, съответният blocker остава
отворен.

Каноничният status lifecycle, specialist-review gates и bounded meaning на
`COMPLIANT` са само в [evidence workspace](../evidence/README.md#статуси). Това
assessment не ги дублира или предефинира. Дори всички редове да бъдат
`VERIFIED`, това не създава автоматично wallet certification, notification или
national legal authority.

## Следващ контролиран refinement ред

1. G1 materialisation на вече canonical-ните 146 atomic child controls в
   bijective implementation control plan с exact row/snapshot digests, oracle и
   expected evidence, без промяна на source meaning.
2. Human legal и technical review на 86-те primary реда и всички 358 source-mapping реда в
   [`traceability.csv`](../evidence/traceability.csv),
   както и на 34-те `PENDING_REVIEW` source/standard dispositions от
   [`legal-sources.md`](../../baseline/legal-sources.md) в [evidence
   workspace](../evidence/README.md#source-coverage-и-disposition).
3. Старт на `WP-00` и `WP-10` от приетите `DEC-002`/`DEC-003` baseline
   и profile; G1 пинова exact contracts/wire artefacts за първия slice.
4. G2 portable oracle/simulators и след нормалните DoR — G3 application/
   service feature packages по [dependency graph](../delivery/work-packages.md).
5. Паралелно production/conformance profile за PID, WUA, RP, status/trust,
   signing и crypto, включително observer/linkability и telemetry/statistics.
6. Преди G4/G5: Q-01 actor authority, нов Q-14 DPIA/roles/bases/notices/
   retention/transfers package, Q-16 operations и Q-25 hosting; нищо от това не
   се извежда от synthetic success.
7. Independent verification, CAB/DPO/legal review и само тогава ограничени
   production/compliance status/claim updates с evidence URI.

## Evidence за този assessment

- [Controlled source register](../../baseline/legal-sources.md)
- [Candidate version lock](../../baseline/versions.lock)
- [Candidate conformance profile](../../baseline/conformance-profile.md)
- [Exceptions register](../../baseline/exceptions.md)
- [Controlled requirement groups](../requirements/README.md)
- [Acceptance scenarios](../requirements/acceptance-criteria.md)
- [Traceability rules and seed matrix](../evidence/README.md)

## SYNTHETIC_FULL_V1 engineering delta

`DEC-030` и scoped `DEC-013`/`DEC-022`/`DEC-026`/`DEC-027` допускат FULL
synthetic execution по [canonical contract](../architecture/synthetic-full-v1.md).
По-горните W2W/migration/provider no-route gaps са parent E2E или production
scope; Q-26/Q-27 са DECIDED само за explicit synthetic substitutes, не за
неизменен TS9/TS10 interop или реална authority. Добавените 18 mapping реда
(5 за APP-OPERATOR и 13 за scoped FULL requirements) отделят тази design
allocation от старите candidate legal/source rows.
Няма промяна на NOT_ASSESSED verdict, production blockers или Run 1 evidence.
