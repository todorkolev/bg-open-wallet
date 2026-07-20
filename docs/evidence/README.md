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
| `GUIDE-EU-005` | `PENDING_REVIEW` | The 2026 age-verification Recommendation and blueprint are non-binding guidance and the national/EUDI profile is not selected. | Age-use-case decision, immutable blueprint pin and privacy/interoperability assessment. |
| `BG-DRAFT-001` | `PENDING_REVIEW` | Consultation draft-ът няма сила на `BG-LAW` и не може да поддържа production claim. | Q-01 legal review; replace with an official State Gazette source after verified promulgation or cite only as an explicit open assumption. |

The separately registered standards in `versions.lock` use their exact
lowercase IDs, which are not legal-source IDs. Until a `STANDARD` trace row is
approved, their dispositions are controlled here rather than silently treated
as selected production profiles.

| Standard ID | Disposition | Защо още няма trace row | Следващ контролиран gate |
|---|---|---|---|
| `iso-18013-5` | `PENDING_REVIEW` | The incorporated ISO edition is registered, but the artefact checksum, licence/access evidence and selected protocol options are missing. | Acquire and hash the controlled edition; approve mdoc/proximity profile and tests. |
| `iso-18013-7` | `PENDING_REVIEW` | The incorporated ISO TS edition is registered without a controlled local artefact or remote-flow profile. | Acquire/hash the edition and approve the remote mdoc option set and tests. |
| `w3c-vcdm-1.1` | `PENDING_REVIEW` | The incorporated W3C Recommendation has no clause-level representation/proof mapping. | Pin the immutable Recommendation and map the selected representation and proof profile. |
| `csc-api` | `PENDING_REVIEW` | CSC API 2.0 is registered but no provider-specific/evaluated SAD–SAM profile is approved. | QTSP selection, immutable API artefact and contractual conformance suite. |
| `webauthn-2` | `PENDING_REVIEW` | The incorporated WebAuthn edition has no approved RP-pseudonym option or cross-RP privacy test. | Pin clauses, derivation/registration profile and negative linkability tests. |
| `openid4vci` | `PENDING_REVIEW` | Exact edition and EUDI option set are still unspecified guidance candidates. | Select an ARF/RI-compatible immutable edition and issuance conformance profile. |
| `openid4vp` | `PENDING_REVIEW` | Exact edition, DCQL and client-identification options are not pinned. | Select an immutable edition and presentation/request-validation profile. |
| `openid4vc-haip` | `PENDING_REVIEW` | HAIP edition and applicability to the selected credential formats are open. | Compatibility review and explicit high-assurance profile decision. |
| `ietf-sd-jwt-vc` | `PENDING_REVIEW` | The IETF revision and its relationship to the legally named VCDM representation are unresolved. | Pin an immutable RFC/draft only after source-of-norm and interoperability review. |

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
8. Conjunctive parent group остава най-много `PLANNED`, докато `WP-00` не я
   разбие на независимо оценими child controls. Parent достига `VERIFIED` или
   `COMPLIANT` само когато всички приложими children имат необходимия evidence
   и review; structural validation не доказва atomicity.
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
dedicated versioned artefact под `docs/evidence/`; самите `README.md` и
`traceability.csv` са регистри, не evidence. Външни artefact URI се допускат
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
