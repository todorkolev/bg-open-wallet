# Traceability и evidence

[← Compliance workspace](../compliance/README.md) · [Wiki начало](../README.md) · [Requirements →](../requirements/README.md)

> **Статус:** контролирана структура; не е доказателство за сертификация или
> правно съответствие

Тази директория свързва контролираните requirement groups с източника на
нормата, конкретната имплементация, проверката и прегледаното доказателство.
Тя е работният интерфейс между requirements, implementation и assurance
агентите.

## Контролирани файлове

| Файл | Роля |
|---|---|
| [`traceability.csv`](traceability.csv) | Един primary ред и текущо идентифицираните candidate secondary provenance редове за всяка контролирана `WAL-*`, `SRV-*`, `INC-*`, `GOV-*`, `DAT-*`, `SEC-*`, `SUP-*` или `OPS-*` requirement group. Липсващ source mapping се управлява чрез disposition регистъра по-долу, а не се приема мълчаливо за неприложим. |
| [`../../baseline/legal-sources.md`](../../baseline/legal-sources.md) | Официални правни източници, клаузи и приложимост. |
| [`../../baseline/versions.lock`](../../baseline/versions.lock) | Възпроизводими версии и immutable references. |
| [`../../baseline/conformance-profile.md`](../../baseline/conformance-profile.md) | Активни протоколи, формати, алгоритми и feature flags. |
| [`../../baseline/exceptions.md`](../../baseline/exceptions.md) | Одобрени отклонения, owner, срок и compensating controls. |

Каноничният CSV header е:

```text
requirement_id,norm_class,source_reference,source_clause,actor,effective_from,
applicability,interpretation,component_id,control_id,implementation_uri,test_id,
test_result_uri,manual_evidence_uri,owner,legal_reviewer,legal_reviewed_at,
technical_reviewer,technical_reviewed_at,reviewer,reviewed_at,status,deviation_id,notes
```

`actor` и `effective_from` са структурирани legal-applicability полета. При
непрегледан seed ред стойността им е `PENDING`; това не е applicability решение.
`legal_reviewer`/`legal_reviewed_at` и
`technical_reviewer`/`technical_reviewed_at` записват отделните specialist
reviews, а `reviewer`/`reviewed_at` записват финалното bounded status решение.

`implementation_uri` стои между `control_id` и `test_id`. Полето е празно при
`NOT_ASSESSED`/`PLANNED`, но е задължително за `IMPLEMENTED`, `VERIFIED` и
`COMPLIANT` и сочи точния versioned **file** за code, configuration или
deployment artefact, който реализира control-а. Repository root, директория,
`.`/`..` path segment и URL без immutable locator не са implementation
evidence. Локален `implementation_uri` е под `.github/`, `apps/`, `services/`,
`adapters/`, `packages/`, `infra/`, `integration/` или `scripts/` и
не може да е generic `README.md`; controlled baseline/requirements input не се
представя като имплементация.

## Клас на нормата

`norm_class` приема една от следните стойности:

| Стойност | Значение |
|---|---|
| `EU-LAW` | Приет акт на ЕС; actor и temporal scope са в `actor`/`effective_from`, а material applicability и ограниченията са в `applicability`. |
| `BG-LAW` | Български закон, подзаконов акт или формално решение. |
| `ARF` | Пиновано изискване от EUDI Architecture and Reference Framework. |
| `EUDI-TS` | Пинована техническа спецификация от EUDI technical-specifications repository; не е закон или външен стандарт. |
| `STANDARD` | Пинован технически стандарт или профил; `source_reference` е точно `[[standard]].id` от `versions.lock`. |
| `TEST-GUIDANCE` | Пинован EUDI conformance-test artefact; доказва test intent, не нормативност или успешен резултат. |
| `PROJECT-POLICY` | По-строго или допълнително проектно решение в съществуващ контролиран `docs/` или `baseline/` файл. |
| `CONTRACT` | Изискване към външен доставчик или QTSP с контролиран identifier `CONTRACT-[A-Z0-9-]+`; `CONTRACT-PENDING` е допустим само при `NOT_ASSESSED`/`PLANNED`. |
| `OPEN-ASSUMPTION` | Временна стойност от контролиран `docs/`/`baseline/` файл или регистриран `BG-DRAFT-*` source; не е нормативно твърдение. |

Moved artefact не наследява repository pin мълчаливо. PID Rulebook се
класифицира като `ARF`, защото самият документ е ARF Annex 3.01, но използва
отделния `GUIDE-EU-004` source reference и catalog commit; `GUIDE-EU-001` покрива
само пинования architecture-and-reference-framework repository artefact.
AV technical specification snapshot-ът `3a213e8f…` се проследява чрез
`GUIDE-EU-005` и `versions.lock`, но само като bounded synthetic input за
proof-of-age data model/batch/single-use semantics. Той не е ISO 18013-5
proximity profile, release или production approval.

Един проектен ред може да има повече от един източник. В такъв случай се
добавят отделни traceability редове със същия `requirement_id` и различен
`source_reference`, но само един ред се маркира като `primary` в `notes`.

## Source coverage и disposition

Таблицата съдържа всеки регистриран source ID, който още няма ред в
`traceability.csv`. `PENDING_REVIEW` означава „не е взето applicability/actor
решение“ — не `NOT_APPLICABLE`. При mapping source-ът се премахва от тази
таблица атомарно с добавянето на traceability ред; при reviewed извънпроектен
scope disposition-ът се заменя с изрично human-approved решение и evidence.

| Source ID | Disposition | Защо още няма trace row | Следващ контролиран gate |
|---|---|---|---|
| `LAW-EU-001` | `PENDING_REVIEW` | Консолидираният eIDAS текст е reading view; конкретното задължение трябва да сочи автентичния изменящ акт, без дублиран provenance. | Legal review избира точния authentic-act source за всяка клауза. |
| `LAW-EU-011` | `PENDING_REVIEW` | Submission-ът на certified-wallet информация е Member-State duty с неразпределен institutional owner. | Q-01 role map, certification/notification process и legal reviewer. |
| `LAW-EU-012` | `PENDING_REVIEW` | Remote-QSCD management е предимно QTSP scope и влиза в приложение през 2027 г.; provider/profile няма. | QES provider contract, actor mapping и pre-application legal review. |
| `LAW-EU-016` | `PENDING_REVIEW` | Peer review of notified electronic-identification schemes е Member-State/Cooperation-Group scope; Bulgarian participants and project evidence hand-off are unassigned. | Q-01 role map, national-scheme process and legal/certification review. |
| `LAW-EU-017` | `PENDING_REVIEW` | Supervisory reporting duties have not been allocated to a Bulgarian actor or mapped to project evidence. | Q-01 actor map and clause-level supervisory reporting review. |
| `LAW-EU-018` | `PENDING_REVIEW` | Single Digital Gateway applicability to the selected wallet journeys is not assessed. | Journey-by-journey SDG legal and service-owner review. |
| `LAW-EU-019` | `PENDING_REVIEW` | OOTS exchange and evidence-request semantics are not mapped to a selected cross-border connector. | OOTS scope decision, controller map and interoperable test profile. |
| `LAW-EU-021` | `PENDING_REVIEW` | European Accessibility Act applicability и българската транспозиция за wallet UX не са clause-mapped. | Bulgarian transposition review, accessibility profile и `WAL-014` child mappings. |
| `LAW-EU-022` | `PENDING_REVIEW` | NIS2 entity/actor scope и българската транспозиция не са установени за project components. | Q-01 institutional map, national-source review и scoped security controls. |
| `LAW-EU-026` | `PENDING_REVIEW` | Web Accessibility Directive applicability to public wallet and self-care channels is not clause-mapped. | Public-sector actor/channel mapping and combined WAD/EAA accessibility review. |
| `LAW-EU-027` | `PENDING_REVIEW` | CRA product/manufacturer/importer scope and transition dates are not mapped to wallet deliverables. | Product-role classification, vulnerability/incident process and pre-application review. |
| `LAW-EU-028` | `PENDING_REVIEW` | Interoperable Europe governance duties may affect cross-border public-service integration but no actor is assigned. | Q-01 institutional map and interoperability-assessment review. |
| `LAW-EU-029` | `PENDING_REVIEW` | NIS2 technical and incident requirements for trust-service actors are not mapped to the external/service boundary. | Trust-service actor classification and security/legal control mapping. |
| `LAW-EU-030` | `PENDING_REVIEW` | Qualified-certificate/QEAA identity-verification duty зависи от бъдещ QTSP/QEAA actor scope. | QES/QEAA scope decision, provider contract и pre-application review. |
| `LAW-EU-031` | `PENDING_REVIEW` | Не е решено дали qualified timestamp е външна QTSP dependency или project-operated service scope. | QES profile and contract map, followed by exact timestamp controls. |
| `LAW-EU-032` | `PENDING_REVIEW` | `SVC-VAL` още не е класифициран като qualified validation service или като consumer на такава услуга. | Validator actor/service decision and qualified-service boundary review. |
| `LAW-EU-033` | `PENDING_REVIEW` | Qualified signature/seal certificate profile и QTSP responsibility не са договорени. | QTSP contract, certificate profile и clause-level legal/technical review. |
| `LAW-EU-034` | `PENDING_REVIEW` | Exact qualified/advanced signature-validation policy за `SVC-VAL` не е пинована. | Validator profile decision, immutable standards set и child controls. |
| `LAW-EU-036` | `PENDING_REVIEW` | CAB accreditation/QTSP conformity-assessment duties зависят от national scheme и TOE boundary. | Certification scheme, CAB liaison и reviewed TOE/evidence scope. |
| `LAW-EU-037` | `PENDING_REVIEW` | General QTSP duties принадлежат на още неизбран external provider и не са contract-mapped. | QES procurement, actor allocation и testable contractual controls. |
| `LAW-EU-041` | `PENDING_REVIEW` | The 2026 public-sector signature/seal recognition formats, 2027 application and 2028 Annex II artefact-creation cutoff are not reconciled with the older wallet-signing Annex IV profile. | QES/validator format matrix, transition plan and exact conformance tests. |
| `LAW-EU-042` | `PENDING_REVIEW` | Non-qualified trust-service risk-management duties may apply to `SVC-ATTEST`, but its legal service classification is open. | Q-01/QTSP boundary decision and legal/security actor review. |
| `GUIDE-EU-003` | `PENDING_REVIEW` | Functional-conformance material е test guidance, а exact suite/release още не е одобрен. | Pin approved test artefacts, then add bounded `TEST-GUIDANCE` rows. |
| `GUIDE-EU-005` | `PENDING_REVIEW` | Exact AV repository snapshot `3a213e8f…` is accepted only for the synthetic `eu.europa.ec.av.1` data model, 30-item batch and single-use mechanics. Recommendation, moving blueprint and snapshot remain non-binding; they do not define the project QR/BLE proximity route or select a national/production profile. | Before promotion: immutable released profile or reviewed successor, clause-level privacy/interoperability assessment, national actor/use-case decision and independent evidence; ZKP and remote AV remain outside SYNTHETIC_E2E_V1; FULL DEC-030 admits only the scoped AgeAtLeast18V1 synthetic remote proof consumer, with experimental holder/status findings and no AV interoperability claim. Real proofing and general remote-AV authority remain promotion-gated. |
| `BG-DRAFT-001` | `PENDING_REVIEW` | Consultation draft-ът няма сила на `BG-LAW` и не може да поддържа production claim. | Q-01 legal review; replace with an official State Gazette source after verified promulgation or cite only as an explicit open assumption. |

The separately registered standards in `versions.lock` use their exact
lowercase IDs, which are not legal-source IDs. Until a `STANDARD` trace row is
approved, their dispositions are controlled here rather than silently treated
as selected production profiles.

| Standard ID | Disposition | Защо още няма trace row | Следващ контролиран gate |
|---|---|---|---|
| `iso-18013-5` | `PENDING_REVIEW` | `SYNTHETIC_E2E_V1` has an accepted project-only QR forward-engagement/BLE GATT option set in its machine profile, including mandatory ReaderAuth and fail-closed downgrade behavior. The controlled ISO artefact checksum, licence/access evidence and independent clause review are still missing, so this is not a production/conformance disposition. | Acquire and hash the controlled edition, map every selected option and negative case to clauses, then independently review before promotion. |
| `iso-18013-7` | `PENDING_REVIEW` | The incorporated ISO TS edition is registered without a controlled local artefact or remote-flow profile. | Acquire/hash the edition and approve the remote mdoc option set and tests. |
| `w3c-vcdm-1.1` | `PENDING_REVIEW` | The incorporated W3C Recommendation has no clause-level representation/proof mapping. | Pin the immutable Recommendation and map the selected representation and proof profile. |
| `csc-api` | `PENDING_REVIEW` | CSC API 2.0 is registered but no provider-specific/evaluated SAD–SAM profile is approved. | QTSP selection, immutable API artefact and contractual conformance suite. |
| `webauthn-2` | `PENDING_REVIEW` | The incorporated WebAuthn edition has no approved RP-pseudonym option or cross-RP privacy test. | Pin clauses, derivation/registration profile and negative linkability tests. |
| `openid4vci` | `PENDING_REVIEW` | Version 1.0 Final and the exact synthetic option set are pinned: one wallet-initiated authorization transaction, two ordered single-format PID requests, and a separate 30-credential proof-of-age batch. Production EUDI/source-of-norm assessment remains open. | Independently map and test the selected options against the controlled EUDI/ARF set before promotion. |
| `openid4vp` | `PENDING_REVIEW` | Version 1.0 Final, DCQL, same-device `direct_post.jwt`, JAR-by-reference and `x509_hash` are fixed for the synthetic SD-JWT VC route; this does not approve cross-device, DC API or remote mdoc. | Production compatibility, trust and request-validation review. |
| `openid4vc-haip` | `PENDING_REVIEW` | HAIP 1.0 Final is pinned as a synthetic compatibility profile without high-assurance, LoA or conformity claim. | Independent applicability/compatibility review before any promoted assurance claim. |
| `ietf-sd-jwt-vc` | `PENDING_REVIEW` | Draft-13 and Token Status List draft-14 are pinned for the synthetic wire profile; their relationship to the legally named VCDM representation remains unresolved for production. | Clause/source-of-norm and interoperability review, including any successor-version migration. |
| `ietf-token-status-list` | `PENDING_REVIEW` | Draft-14 is pinned for synthetic privacy-preserving status with fresh unpredictable indices; it is not a production legal/profile approval. | Production observer-model, source-of-norm, freshness and interoperability review. |

## Статуси

```mermaid
stateDiagram-v2
    [*] --> NOT_ASSESSED
    NOT_ASSESSED --> PLANNED
    PLANNED --> IMPLEMENTED
    IMPLEMENTED --> VERIFIED
    VERIFIED --> COMPLIANT: независим review на приложимата норма
    NOT_ASSESSED --> NOT_APPLICABLE: обоснована applicability оценка
    PLANNED --> DEVIATION: одобрено отклонение
    IMPLEMENTED --> PLANNED: failed test + finding + remediation
    IMPLEMENTED --> DEVIATION: независимо одобрено изключение
    DEVIATION --> PLANNED: remediation е приета
```

| Статус | Минимално условие |
|---|---|
| `NOT_ASSESSED` | Изискването е регистрирано, но mapping-ът не е прегледан. |
| `PLANNED` | Има owner, canonical component/selector, control и планиран test/evidence. |
| `IMPLEMENTED` | Има проверим `implementation_uri`, но независимата проверка не е завършила. |
| `VERIFIED` | Има `implementation_uri`, пинованият тест е успешен и evidence artefact-ът е проверим. |
| `COMPLIANT` | Има `implementation_uri`; actor, effective date, приложимостта и evidence са прегледани от изискваните specialist reviewers и финалния reviewer. Това не замества CAB certification. |
| `NOT_APPLICABLE` | Има specialist review според source class, финален reviewer и записана правна/архитектурна обосновка. |
| `DEVIATION` | Има `APPROVED`, non-expired `deviation_id`, owner, срок, отделни `APPROVED` решения от Architecture, Security, Privacy owner, Legal и Certification и независимо DPO становище със статус `RECORDED` в `baseline/exceptions.md`; DPO становището не е approval, а failed test сам по себе си не е deviation. |

## Implementation campaign evidence layer

`traceability.csv` е immutable canonical source/applicability и planning
registry по време на implementation campaign. Неговият status namespace не се
използва като mutable task status и candidate не попълва `implementation_uri`,
test result или review колони. Technical implementation evidence се събира чрез
три versioned, machine-validated слоя:

1. G1 създава control-plan schema/validator под
   `packages/contracts/evidence/implementation-control-plan/v1/` и exact
   `SYNTHETIC_E2E_V1` instance под
   `packages/testkit/control-plans/synthetic-e2e-v1.json`.
2. G1 създава contract-readiness schema под
   `packages/contracts/readiness/contract-readiness/v1/` и exact instance
   `packages/contracts/readiness/synthetic-e2e-v1.json`. `contracts[]` представя
   всеки canonical CTR точно веднъж с `execution_disposition`; invoked contract
   може да е само candidate-asserted `READY` за exact profile с artifact/
   compatibility/test evidence и `required_reviewer_role`. Тази готовност става
   effective само след последващ fresh review `PASS` върху exact G1 candidate и
   G1 `Done` task evidence; бъдещият verdict не се self-report-ва в manifest-а.
   `SPEC_FROZEN` preserves exact unresolved execution option/schema/
   decomposition or missing executable input as a task-local blocker while
   allowing unrelated B10 work. Отделното
   `external_standard_dispositions[]` представя точно веднъж всеки standard,
   referenced от selected profile/active contracts, с impacted CTRs, отделни
   implementation/promotion dispositions, checksum/status, project-profile
   digest, reason, required evidence и `required_reviewer_role`. A missing licensed normative
   artefact for an otherwise exhaustive accepted project-only profile is
   `LOCKED_PROJECT_PROFILE + PROMOTION_BLOCKED`; it never authorizes a
   conformance claim, but it does not refreeze that synthetic contract.
3. Последващите tasks произвеждат content-addressed test artefacts, а `WP-90`
   агрегира canonical unsigned result-index payload в
   `docs/evidence/artifacts/synthetic-e2e-v1/implementation-evidence-index.json`,
   detached DSSE signature в sibling `implementation-evidence-index.dsse.json`
   и отделен release-binding DSSE в sibling
   `implementation-evidence-release-binding.dsse.json`. Това са разрешени
   derived `controlled-change` artefacts, не canonical registry update и не
   compliance verdict.

Control-plan validator-ът fail-ва, ако exact current canonical snapshot и
traceability rows не могат да се join-нат еднозначно. Manifest-ът съдържа:

- schema/profile version and `canonical_input_set_version` =
  `bgow-canonical-input-set-v1`. `canonical_input_set_digest` е lowercase-hex
  SHA-256 върху exact RFC 8785 JCS UTF-8 descriptor object с domain
  `BGOW_CANONICAL_INPUT_SET_V1`, string `schema_version` и unique records,
  сортирани по UTF-8 bytes на `path`. `canonical_blob` records съдържат path,
  Git mode и SHA-256 върху exact stage-0 Git blob bytes за tracked
  `docs/`/`baseline/`; `.gitmodules` е отделен задължителен
  `gitmodules_blob`. Upstream repositories са `upstream_gitlink` records с
  exact path/Git object ID, а repository-owned `upstream/README.md` и
  `upstream/member-states/README.md` са задължителни hashed
  `upstream_owned_blob` records. Всеки друг tracked non-gitlink под `upstream/`
  се отхвърля. Candidate-writable derived roots
  `docs/evidence/artifacts/`, `docs/threat-models/` и
  `docs/data-inventories/` са изключени и се inventory/review-ват отделно.
  Manifest-ът pin-ва descriptor digest-а и exact source lineage;
- за всеки canonical atomic child точно един entry с `requirement_id`,
  `control_id`, digest на exact canonical CSV row, един concrete accountable
  `component_id`, owner и приложимите `ACC-*` IDs;
- disposition `IMPLEMENT`, `DISABLED_GATE` или `PROMOTION_BLOCKED`, exact
  executable test selector/oracle, positive/negative/failure scope, expected
  evidence media type/URI template и owning task;
- canonical parent без child само когато той не е conjunctive, с explicit
  machine-checkable обосновка; липсващ/дублиран child, selector/multi-component
  owner, липсващ ACC/oracle/evidence target или digest mismatch спира G1.

Result index-ът bind-ва exact control-plan и contract-readiness manifest
digests, implementation/release candidate lineage и за всеки control-plan entry
точно един typed result:
`PASS`, `FAIL`, `DISABLED_GATE_PASS` или `PROMOTION_BLOCKED`. Всеки executable
result сочи immutable evidence URI с digest/provenance; promotion blocker сочи
accepted overlay/gate и доказателство, че capability/route е absent or rejected.

Unsigned index file-ът е RFC 8785 JCS UTF-8 без BOM и съдържа точно
`schema_version`, `profile_id`, `execution_overlay`,
`canonical_input_set_version`, `canonical_input_set_digest`,
`control_plan_digest`, `contract_readiness_manifest_digest`,
`implementation_base_commit`, `implementation_candidate_commit`,
`release_candidate_commit`, `generated_at` и `results`. Всеки result съдържа
точно `control_id`, `requirement_id`, sorted unique `acceptance_ids`,
`disposition`, `test_selector`, `outcome`, `evidence_uri`,
`evidence_media_type`, lowercase-hex SHA-256 `evidence_digest`, `producer` и
`produced_at`; редовете са unique и сортирани по `control_id`.

`implementation_base_commit` е campaign-start commit-ът преди първия
implementation candidate, `implementation_candidate_commit` е последният
accepted implementation-task ancestor преди index generation, а
`release_candidate_commit` е exact `source_commit` на вече accepted
release-manifest candidate и strict ancestor на index-generating candidate-а.
Release candidate commit C трябва първо да съществува. Едва след това се
получава fresh trusted-time proof и се генерира external candidate-cut record,
който bind-ва exact C/run/context/index/feed. След него се генерират
external/content-addressed distributables, SBOM, provenance и compact
release-manifest JWS с `source_commit=C` и cut-record digest; те не могат да са
bytes в tree C, защото това би било Git self-reference. Върху manifest-а се изпълняват
transparency/inclusion/checkpoint/witness gates и се създава immutable
`ACC-014` evidence. Fresh RC review и Done checkpoint bind-ват C към exact
external digests и това evidence.

Generation order-ът е непроменим: `prior accepted non-release task evidence →
exact RC commit C → external candidate-cut record/proof → source-bound
distributables/SBOM/provenance/manifest → post-manifest transparency/witness
result evidence → pre-teardown archive verification → fresh RC
review and Done checkpoint → unsigned index → detached index DSSE →
release-binding DSSE → automatic exact-horizon teardown → teardown observation
and final-review request`. Index-ът не съдържа собствения си бъдещ candidate SHA.
Неговият task review, final review,
`implementation-evidence-index.dsse.json` и
`implementation-evidence-release-binding.dsse.json` са external campaign
evidence, а не result rows.

Detached index DSSE подписва exact stored index-file bytes без
reserialization чрез `evidence-dsse-signer`. Release-binding DSSE се подписва
чрез `release-provenance-signer`; JCS payload-ът му съдържа точно
`schema_version`, `profile_id`, `execution_overlay`, domain
`BGOW_IMPLEMENTATION_EVIDENCE_RELEASE_BINDING_V1`, `source_commit`, digest на
ASCII bytes на compact release-manifest JWS, digest на exact canonical index
bytes, digest на exact stored index-DSSE bytes и `bound_at`.
`source_commit` е точно manifest `source_commit` и точно index
`release_candidate_commit`. Release manifest-ът не съдържа index/binding
digest и provenance digest-ът му не сочи binding-а.

След RC няма source промени. INDEX candidate-ът променя точно три файла:
`implementation-evidence-index.json`,
`implementation-evidence-index.dsse.json` и
`implementation-evidence-release-binding.dsse.json`; fresh review и INDEX Done
се извършват върху този exact candidate и преди immutable horizon-а. След
автоматичния exact-`expires_at` cutover fresh isolated verifier с достъп само
като public client през frozen run DNS/TLS static edge-а, но без run private
keys, workload mTLS, dynamic upstream или control-plane access, записва exact
static/GONE резултатите. Precommitted automatic teardown controller-ът
използва само exact inventory-bounded delete/inspect/restart/restore adapters,
изнася complete purge/non-resurrection receipts към отделния caller-controlled
external handoff store, унищожава internal access-а си и `.47` проверява
receipt bytes offline. Отделният archive replay verifier също е fully offline
и няма run DNS/TLS/edge access. FINAL candidate-ът променя точно
`real-teardown-observation.json` и `final-review-request.json`. Request-ът е RFC
8785 JCS без BOM и има точно integer `schema_version=1`, domain
`BGOW_FINAL_REVIEW_REQUEST_V1`, exact profile/overlay, 16-octet CSPRNG `run_id`,
release-manifest `source_commit`, digests на exact manifest JWS, canonical index,
stored index DSSE, stored release-binding DSSE, exact teardown observation и
caller-pinned final-reviewer trust set, RFC 3339 UTC `requested_at` и sorted
unique scopes `PRIVACY`, `SECURITY`, `TECHNICAL`. Observation-ът bind-ва final
trust head, static/dynamic probe sets,
≤24h purge receipts и isolated D0 archive replay; runtime signature и
post-teardown trusted-time refresh са забранени. Request-ът не съдържа candidate
commit или verdict, защото собственото му commit SHA още не съществува.

Exact candidate file
`infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json` е
bijective union на final deployed route config + G1 active HTTP contracts и на
active `data-inventory.yaml` teardown surfaces + deployed Compose state
resources. Той разделя static GET/HEAD routes, concrete dynamic/unknown `GONE`
cases и application/identity store/queue/DLQ/cache/volume/backup-restore
surfaces и сочи `controller_adapter_id` към exact операция/entrypoint в
canonical `.36` controller-closure JCS manifest. `.50` инсталира immutable
scheduler с този closure digest, empty one-way inventory slot и тесен
non-readable exact-project fail-safe destroy primitive. Преди candidate freeze
`.44` CAS-seal-ва inventory digest-а точно веднъж; unsealed slot пак teardown-ва
неприемливия run навреме, но не може да произведе accepted purge evidence.

`.47` създава fresh real-run `release-static-route-probe-set-v1` и
`release-dynamic-gone-probe-set-v1` само през frozen public edge, както и
`release-history-archive-reverification-v1` чрез fully offline replay.
`release-application-identity-purge-receipt-set-v1` се създава автоматично от
`.50` controller-а, съдържа embedded bounded non-identity absence и
restart/restore receipts плюс часа на унищожаване на internal access-а, а
`.47` проверява root bytes offline спрямо sealed inventory и closure manifest.
Всеки от четирите root object-а има exact rows в inventory order и без
missing/extra/duplicate редове. Всеки object е RFC 8785 JCS,
digest-before-parse, unsigned, immutable external D0 content-addressed evidence
на отделния untrusted delivery authority
`https://final-evidence.external.bg-open-wallet.test/objects/sha256/{digest}`
за минимум 180 дни. Този caller-controlled handoff има отделни DNS/TLS root и
storage и никога не е run authority, run transport route или `OPS-EVIDENCE`
endpoint; task evidence записва URI+digest, а committed observation-ът съдържа
само четирите SHA-256 стойности. Преди activation `.50` доказва storage/root/
retention и capability-policy readiness. Controller-ът има отделна purge-only
write-once capability; `.47` има друга capability само за static/GONE/archive,
с create-if-absent по body digest. И двете се унищожават след verified
read-back, а destruction receipts остават task evidence извън self-reference.

Като първа pre-activation фаза вътре в `.50` manager-ът резервира fresh
`run_id` и immutable horizon, материализира exact
`final-reviewer-trust-set-v1`, а caller-ът пази out-of-band expected SHA-256:
три sorted реда за `PRIVACY`, `SECURITY` и `TECHNICAL`, с pairwise-distinct
public non-personal institutional role ID, Ed25519 `key_id`/RFC 8410 SPKI и
inclusive/exclusive validity, която продължава strictly след `expires_at+24h`.
Преди bootstrap signing/activation всеки keyholder връща exact one-use
`BGOW_FINAL_REVIEW_KEYHOLDER_CHALLENGE_V1` proof за същите
`run_id`/`reserved_run_start`/`reserved_expires_at`/trust-set/scope bytes;
proof `expires_at` е отделният край на петминутния interval. Има 32-byte CSPRNG
nonce и
direct Ed25519 signature върху canonical JCS projection. Трите private keys са
при external keyholders, никога в Git, Compose, manager runtime, `OPS-KEYS`
или run key history. Missing, replayed, expired, shared или mismatched proof
блокира activation; едва след три `PASS` същият `run_id` се bootstrap-sign-ва.
Handoff readiness, trigger installation, atomic nonce consumption, activation
и context-lock write завършват strictly преди `expires_at` на всеки proof, а
trust-set/controller/installation/readiness digest-ите влизат в lock-а. Самите
bytes/context/request/archive не са trust anchor без caller pin-а.

След FINAL candidate commit се създават извън candidate tree точно три current
`FINAL_REVIEW_VERDICT_DSSE_V1` envelope-а — по един за всеки scope. Всеки има
exactly one Ed25519 signature, чийто `keyid` е SHA-256 на exact matching trust-
set SPKI. Exact JCS payload-ът съдържа domain, profile/overlay/run, scope,
matching institutional `reviewer_id`, SHA-256 на request bytes, exact FINAL
candidate commit, signed `created_at`, `PASS`/`FAIL`, supersession digest,
180-day retention и D0 classification. Current означава latest non-superseded
valid envelope за exact request/scope/candidate under caller-pinned set, не
post-teardown runtime time refresh. Missing, extra, shared/cross-scope key,
runtime/run/`evidence-dsse-signer` key, wrong pin/interval/signature/request/
candidate, duplicate, stale или superseded verdict не се приема; само три
current `PASS` разрешават FINAL Done, а `FAIL` връща Rework. Final Summary
записва immutable evidence URI и SHA-256 на exact stored DSSE envelope за всеки
scope; external campaign completion review предхожда campaign state-only Done.

Дублиран/липсващ control, unknown test, mutable URI, source/profile drift или
`PASS` без evidence е terminal validation failure. Final completion проверява
пълния bijective join
`canonical child row ↔ G1 control plan ↔ G1 contract readiness ↔ result index ↔ immutable evidence` на
exact reviewed implementation lineage. По този начин technical campaign може
да завърши без да представя `NOT_ASSESSED` като `VERIFIED`/`COMPLIANT` и без да
мутира canonical CSV.

Derived outputs се inventory-ват и review-ват отделно и никога не влизат в
canonical source digest. Така добавянето на самия result index, threat model или
data inventory не променя input snapshot-а и не създава self-reference; промяна
на всеки включен canonical file или upstream gitlink задължително invalidates
G1 readiness и изисква нов plan/evidence lineage.

## Правила за промяна

1. Всеки reviewed нормативен ред сочи точна клауза, actor, immutable версия и
   `effective_from`; заглавие на акт без член/приложение не е достатъчно.
   `NOT_ASSESSED` seed може да пази `PENDING`, но не преминава към `PLANNED`,
   преди actor и effective date да бъдат решени.
2. `PLANNED`, `IMPLEMENTED`, `VERIFIED`, `COMPLIANT` и `DEVIATION` изискват
   named owner, canonical non-placeholder `component_id` и non-`PENDING`
   `control_id`. `IMPLEMENTED`, `VERIFIED`, `COMPLIANT` и `DEVIATION` не могат
   да запазят placeholder в clause/applicability/interpretation полетата.
   `IMPLEMENTED`, `VERIFIED` и `COMPLIANT` изискват допълнително точен
   `implementation_uri`.
   component/control label сам по себе си не доказва имплементация.
3. `COMPLIANT` и `NOT_APPLICABLE` изискват `reviewer`, пълна ISO дата или RFC
   3339 timestamp в `reviewed_at` и поне един immutable evidence URI.
   Всеки `COMPLIANT` или `NOT_APPLICABLE` ред изисква отделни
   `legal_reviewer`/`legal_reviewed_at` и
   `technical_reviewer`/`technical_reviewed_at`, защото финалният status прави
   applicability/interpretation claim дори когато непосредственият source е
   ARF, EUDI-TS, STANDARD, TEST-GUIDANCE или project policy. `VERIFIED` изисква
   technical review, но не е legal verdict. `COMPLIANT` изисква и `APPROVED`
   legal, version и conformance baseline gates. AI agent може да подготви
   mapping, но не е reviewer.
4. `VERIFIED` изисква тестов резултат или manual evidence с digest/provenance;
   линк към mutable dashboard не е самостоятелно доказателство.
5. Едно изискване не се скрива в диапазон като `WAL-001–004`. Всеки ID има
   собствен primary ред, test и owner.
6. Правна норма, ARF requirement и проектна policy не се представят като
   взаимозаменяеми. Ако проектната policy е по-строга, тя има отделен source
   reference.
7. Промяна в `baseline/versions.lock` или `legal-sources.md` задейства review на
   засегнатите traceability редове и връща статуса им поне до `PLANNED`.
8. Conjunctive parent group остава най-много `PLANNED`, докато canonical
   snapshot не съдържа independently assessable child controls. Campaign WP-00
   валидира и materialise-ва наличните canonical children в G1 control plan, но
   не ги добавя в CSV. Parent достига `VERIFIED` или `COMPLIANT` само когато
   всички приложими children имат необходимия canonical evidence/review;
   technical result index сам по себе си не променя този status и structural
   validation не доказва atomicity.
   Всеки child `control_id` има собствен traceability ред; `;` grouping на
   child controls е забранено. Няколко реда могат да сочат един и същ parent и
   source file само когато имат различни child IDs и всеки ред фиксира своя
   exact clause, точно един concrete accountable runtime `component_id`, owner,
   test/evidence scope и status. Selectors и `;`-разделени component lists са
   забранени за child ред. Collaborators се описват в component dossiers и в
   `notes`, без да размиват accountability. Така всеки child остава
   самостоятелно адресируем control и status в immutable spec snapshot-а.
9. Failed test създава finding/nonconformity, блокира `VERIFIED` и връща
   remediation към `PLANNED` при нужда. Той не става `DEVIATION` без независимо
   одобрено, правно допустимо и неизтекло exception.
10. Всеки `ACC-*` acceptance scenario има поне един controlled requirement
   mapping; orphan test не е доказателство за requirement coverage.

## Evidence URI

До създаване на immutable evidence store се използват repo-relative URI към
dedicated versioned artefact под `docs/evidence/artifacts/`; самите `README.md`
и `traceability.csv` са регистри, не evidence. Външни artefact URI се допускат
само с безопасен allowlist: credential-free `https://` permalink с 40-hex
`/commit/`, content digest, числов `/runs/<id>` или `/artifacts/<id>`;
`urn:sha256:<digest>`; или digest-pinned
`oci://...@sha256:<digest>`. Mutable branch/dashboard URL, `file:`, `data:`,
`javascript:`, непознати schemes и OCI tags без digest се отхвърлят. Production
evidence трябва да включва digest, provenance, environment, build identifier и
timestamp и не трябва да съдържа credential payload или identity-derived
identifier.

Същият URI allowlist важи за колоната `Evidence` на operative exception. Такъв
exception е свързан с traceability ред само ако `Requirement/source` посочва
точния requirement или source identifier и `Scope` съдържа всеки засегнат
component/selector.

## Component selectors

`component_id` използва ID от [каноничния component
catalog](../components/README.md#каноничен-каталог) или следния
контролиран selector: `ALL-COMPONENTS`, `ALL-REPOS`, `ALL-SERVICES`,
`ALL-WRITE-PATHS`, `KEY-BEARING-SERVICES`, `STATEFUL-SERVICES`, `CI`, `RELEASE`
или `GOVERNANCE`. Множество стойности се разделят с `;` само за non-child source
mapping. Ред с atomic `control_id` използва точно един canonical concrete
component; collaborators са dossier/notes metadata. Platform/operations
компонентът е `OPS-PLATFORM`; краткото `OPS` не е отделен component ID.

## SYNTHETIC_FULL_V1 — engineering evidence

За explicit `SYNTHETIC_FULL_V1`
[`DEC-030`](../governance/decisions/DEC-030.md) наслагва
[quality-gate applicability](../delivery/quality-gates.md#synthetic_full_v1--приложимост-на-delivery-gates).
Всяка задача пази exact candidate, profile/input digests, hermetic build и
unit/integration results, human demo outcome и един automated smoke drive;
web UI добавя axe result. За UI tasks DSSE chains, qualification locks,
MobSF gates и implementation evidence index не са изискуеми.

Финалният FULL review е internal fresh native technical/security/privacy
review на exact final candidate, `synthetic engineering only`. Той не
използва E2E external institutional keyholders, техния CURRENT trust set или
RC→INDEX→FINAL DSSE chain като prerequisite. Не-UI domain/security evidence
остава приложимо; operational signed records не се заменят с screenshots.
Няма промяна на Run 1 index, external verdict или `traceability.csv` status
към VERIFIED/COMPLIANT само поради това решение.

Android KVM SDK 37 x86_64 emulator execution е приет qualification/run-context
input с exact tool/image digests и actual install/upgrade/rollback/smoke
results. Не е hardware/WSCD assurance. iOS evidence е core tests и web
rendering/axe/smoke, без Apple platform claim. Reviewer PASS е процедурна,
неавтентикирана engineering оценка; production/regulatory/certification и
qualified-service admission остават отделни gates.
