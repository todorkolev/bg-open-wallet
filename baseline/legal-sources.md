---
schema: bg-open-wallet.baseline.legal-sources/v1
checked_at: 2026-07-20
assessment_status: NOT_ASSESSED
approval_status: PENDING
owner: PENDING
---

# Legal source register

[← Baseline index](README.md) · [Compliance workspace](../docs/compliance/README.md) · [Conformance profile →](conformance-profile.md)

> [!WARNING]
> Това е контролиран source register, не правно становище, certification report
> или декларация за съответствие. `Registered` означава само, че източникът е
> идентифициран. Всеки ред остава `NOT_ASSESSED` или `PENDING`, докато няма
> clause-level mapping, evidence и определени legal и technical reviewers.
> Автентичният Official Journal акт е единственият binding source за
> съответното EU задължение. Consolidation, ARF, EUDI technical material,
> EDPB/EDPS guidance, reference implementation или проект на акт не се
> преобразуват в `EU_REGULATION`/`EU_IMPLEMENTING_REGULATION` чрез проектно
> решение.

## Source-of-norm classification

| Код | Значение |
|---|---|
| `EU_REGULATION` | Пряко приложим акт на ЕС. Автентичният Official Journal текст е правният източник. |
| `EU_IMPLEMENTING_REGULATION` | Пряко приложим акт за изпълнение на ЕС в неговия материален и времеви обхват. |
| `EU_IMPLEMENTING_DECISION` | Решение за изпълнение на ЕС; адресати, правен ефект, преход и приложимост се определят от автентичния акт. |
| `EU_DIRECTIVE` | Изисква национално транспониране; конкретните задължения се проверяват и срещу действащото българско право. |
| `NATIONAL_LAW` | Приет и обнародван национален акт. Регистрираните horizontal privacy/electronic-communications laws не доказват български EUDI Wallet mandate или actor allocation. |
| `NATIONAL_DRAFT` | Консултационен или проектен текст без сила на действащ закон. |
| `OFFICIAL_GUIDANCE` | Официална, но сама по себе си необвързваща архитектура, препоръка или guidance. |
| `OFFICIAL_GUIDANCE_CANDIDATE` | Draft или moving technical item в официална guidance baseline; не е одобрен production избор. |
| `REFERENCE_IMPLEMENTATION` | Код и примерни конфигурации за interoperability; сами по себе си нямат нормативна сила. |
| `STANDARD_INCORPORATED_BY_LAW` | Стандарт/спецификация, който е нормативен само в границите на акта, който го посочва. |
| `PROJECT_POLICY` | Одобрена проектна мярка; не се представя като изискване на ЕС. |

При конфликт или неяснота агентите не прилагат автоматична „йерархия“, а
създават legal-review blocker. Lex specialis, преходни правила, национално право
и точният actor scope изискват човешка правна преценка.

## Core EUDI Wallet sources

| ID | Официален източник | Клас | Влизане в сила / прилагане | Проектна релевантност | Статус |
|---|---|---|---|---|---|
| `LAW-EU-001` | [Regulation (EU) No 910/2014, consolidated text at 18.10.2024](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A02014R0910-20241018) | `EU_REGULATION` (documentation view) | Consolidation date 18.10.2024; the consolidated text itself has no independent legal effect | Main readable eIDAS reference; use authentic amending acts for legal evidence | `NOT_ASSESSED` |
| `LAW-EU-002` | [Regulation (EU) 2024/1183](https://eur-lex.europa.eu/eli/reg/2024/1183/oj/eng), including the [official corrigendum of 09.04.2025](https://eur-lex.europa.eu/eli/reg/2024/1183/corrigendum/2025-04-09/oj/eng) | `EU_REGULATION` | Published 30.04.2024; in force 20.05.2024; corrigendum published 09.04.2025 without a separate application date | European Digital Identity Framework and EUDI Wallet duties; the corrigendum corrects the Article 5a(16)(b) unlinkability wording. Applicability and implementation impact remain `NOT_ASSESSED` pending Legal + Privacy review under `CHG-2026-001` | `NOT_ASSESSED` |
| `LAW-EU-003` | [Implementing Regulation (EU) 2024/2977](https://eur-lex.europa.eu/eli/reg_impl/2024/2977/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 04.12.2024; in force and applicable 24.12.2024 | PID/EAA data, issuance and lifecycle | `NOT_ASSESSED` |
| `LAW-EU-004` | [Implementing Regulation (EU) 2024/2979](https://eur-lex.europa.eu/eli/reg_impl/2024/2979/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 04.12.2024; in force and applicable 24.12.2024 | Wallet integrity, core functionality, logs, formats, pseudonyms and signing API | `NOT_ASSESSED` |
| `LAW-EU-005` | [Implementing Regulation (EU) 2024/2980](https://eur-lex.europa.eu/eli/reg_impl/2024/2980/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 04.12.2024; in force and applicable 24.12.2024 | Notifications to the Commission concerning the European Digital Identity Wallet ecosystem | `NOT_ASSESSED` |
| `LAW-EU-006` | [Implementing Regulation (EU) 2024/2981](https://eur-lex.europa.eu/eli/reg_impl/2024/2981/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 04.12.2024; in force and applicable 24.12.2024 | Wallet certification framework and national scheme dependency | `NOT_ASSESSED` |
| `LAW-EU-007` | [Implementing Regulation (EU) 2024/2982](https://eur-lex.europa.eu/eli/reg_impl/2024/2982/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 04.12.2024; in force and applicable 24.12.2024 | Protocols and interfaces; Annex pins ISO/IEC 18013-5:2021 and ISO/IEC TS 18013-7:2024 | `NOT_ASSESSED` |
| `LAW-EU-008` | [Implementing Regulation (EU) 2025/846](https://eur-lex.europa.eu/eli/reg_impl/2025/846/oj/eng) | `EU_IMPLEMENTING_REGULATION` | In force 27.05.2025; applies from 24.12.2026 | Cross-border identity matching; actor and pilot scope remain to be fixed | `NOT_ASSESSED` |
| `LAW-EU-009` | [Implementing Regulation (EU) 2025/847](https://eur-lex.europa.eu/eli/reg_impl/2025/847/oj/eng) | `EU_IMPLEMENTING_REGULATION` | In force 27.05.2025; Article 10 applies from 07.05.2026 | Security breach, suspension/withdrawal and CIRAS reporting | `NOT_ASSESSED` |
| `LAW-EU-010` | [Implementing Regulation (EU) 2025/848](https://eur-lex.europa.eu/eli/reg_impl/2025/848/oj/eng) | `EU_IMPLEMENTING_REGULATION` | In force 27.05.2025; applies from 24.12.2026 | RP registration, access/registration certificates and registrar records | `NOT_ASSESSED` |
| `LAW-EU-011` | [Implementing Regulation (EU) 2025/849](https://eur-lex.europa.eu/eli/reg_impl/2025/849/oj/eng) | `EU_IMPLEMENTING_REGULATION` | In force and applicable 27.05.2025 | Submission of certified-wallet information by Member States | `NOT_ASSESSED` |
| `LAW-EU-012` | [Implementing Regulation (EU) 2025/1567](https://eur-lex.europa.eu/eli/reg_impl/2025/1567/oj/eng) | `EU_IMPLEMENTING_REGULATION` | In force 19.08.2025; applies from 19.08.2027 | Remote qualified signature/seal creation-device management; principally QTSP scope | `NOT_ASSESSED` |
| `LAW-EU-013` | [Implementing Regulation (EU) 2025/1569](https://eur-lex.europa.eu/eli/reg_impl/2025/1569/oj/eng) | `EU_IMPLEMENTING_REGULATION` | In force and Article 5/Annex III applicable 19.08.2025; Articles 6–9 apply from 19.08.2026 | Article 5/Annex III PubEAA notification; Articles 6–9 QEAA/public-source EAA, catalogues and authentic-source verification | `NOT_ASSESSED` |
| `LAW-EU-014` | [Implementing Regulation (EU) 2026/798](https://eur-lex.europa.eu/eli/reg_impl/2026/798/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 08.04.2026; in force and applicable 28.04.2026 | Remote onboarding using LoA substantial eID plus additional procedures reaching LoA high; not the only LoA-high route | `NOT_ASSESSED` |
| `LAW-EU-015` | [Implementing Regulation (EU) 2015/1502](https://eur-lex.europa.eu/eli/reg_impl/2015/1502/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 09.09.2015; in force and applicable 29.09.2015 | Assurance-level controls referenced by the wallet acts | `NOT_ASSESSED` |
| `LAW-EU-016` | [Implementing Regulation (EU) 2025/1568](https://eur-lex.europa.eu/eli/reg_impl/2025/1568/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 30.07.2025; in force and applicable 19.08.2025 | Peer-review procedures for notified electronic-identification schemes; principally Member-State/Cooperation-Group scope, with candidate implications for national scheme evidence | `NOT_ASSESSED` |
| `LAW-EU-017` | [Implementing Regulation (EU) 2025/1571](https://eur-lex.europa.eu/eli/reg_impl/2025/1571/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 30.07.2025; in force and applicable 19.08.2025 | Annual reporting by wallet and trust-service supervisory bodies; national supervisory actor and project evidence dependency remain unallocated | `NOT_ASSESSED` |
| `LAW-EU-018` | [Regulation (EU) 2018/1724 — Single Digital Gateway](https://eur-lex.europa.eu/eli/reg/2018/1724/oj/eng) | `EU_REGULATION` | Key OOTS provisions in Articles 6 and 13–15 apply from 12.12.2023 | Candidate source boundary for the OOTS option named by `CAP-040`; exact evidence-requester/provider, procedure and wallet relation remain pending | `NOT_ASSESSED` |
| `LAW-EU-019` | [Implementing Regulation (EU) 2022/1463 — Once-Only Technical System](https://eur-lex.europa.eu/eli/reg_impl/2022/1463/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Applies from 12.12.2023 | OOTS technical and operational rules, including explicit request, preview, evidence exchange and actor/data-protection boundaries; not silently applied to every authentic-source connector | `NOT_ASSESSED` |

## Horizontal sources

| ID | Официален източник | Клас | Прилагане | Project applicability | Статус |
|---|---|---|---|---|---|
| `LAW-EU-020` | [Regulation (EU) 2016/679 — GDPR](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng) | `EU_REGULATION` | Applies from 25.05.2018 | All personal-data processing; exact controllers/joint controllers/processors, purposes, Articles 6/9 bases, Articles 12–14 notices, Article 17 handling, Article 30 records, Articles 35–36 DPIA/consultation, Articles 33–34 breach paths, retention, recipients and Chapter V transfers remain pending per processing activity | `NOT_ASSESSED` |
| `LAW-EU-021` | [Directive (EU) 2019/882 — European Accessibility Act](https://eur-lex.europa.eu/eli/dir/2019/882/oj/eng) | `EU_DIRECTIVE`; also referenced by eIDAS Article 5a(21) | National measures apply from 28.06.2025, subject to the Directive's scope and transitions | Wallet accessibility plus Bulgarian transposition mapping | `NOT_ASSESSED` |
| `LAW-EU-022` | [Directive (EU) 2022/2555 — NIS2](https://eur-lex.europa.eu/eli/dir/2022/2555/oj/eng) | `EU_DIRECTIVE` | National measures apply from 18.10.2024 | Actor-specific cybersecurity duties and Bulgarian transposition; do not assume every project component is an in-scope entity | `NOT_ASSESSED` |
| `LAW-EU-025` | [Directive 2002/58/EC — privacy and electronic communications](https://eur-lex.europa.eu/eli/dir/2002/58/oj/eng) | `EU_DIRECTIVE` | Published 31.07.2002; EUR-Lex current consolidated view is dated 19.12.2009; obligations depend on national transposition and exact material/actor scope | Candidate confidentiality, traffic/location data, terminal-equipment storage/access and unsolicited-communication boundary for web/mobile SDKs, telemetry, notifications and communications providers. It is not assumed that every wallet component is a publicly available electronic communications service | `NOT_ASSESSED` |
| `LAW-EU-026` | [Directive (EU) 2016/2102 — Web Accessibility Directive](https://eur-lex.europa.eu/eli/dir/2016/2102/oj/eng) | `EU_DIRECTIVE` | Article 12(3) national measures apply to new public-sector websites since 23.09.2019, older public-sector websites since 23.09.2020 and public-sector mobile applications since 23.06.2021 | Candidate public-body wallet/web/mobile scope, accessibility statement, feedback and monitoring duties; separate from `LAW-EU-021` and subject to Bulgarian transposition/actor review | `NOT_ASSESSED` |
| `LAW-EU-027` | [Regulation (EU) 2024/2847 — Cyber Resilience Act](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng) | `EU_REGULATION` | Chapter IV (notifying authorities and conformity-assessment bodies) applies from 11.06.2026; Article 14 reporting applies from 11.09.2026; general application from 11.12.2027 | Candidate product/manufacturer and vulnerability-handling boundary for wallet software; commercial activity, public-administration own use, Chapter-IV actor relevance, sectoral overlap and exact product scope remain pending | `NOT_ASSESSED` |
| `LAW-EU-028` | [Regulation (EU) 2024/903 — Interoperable Europe Act](https://eur-lex.europa.eu/eli/reg/2024/903/oj/eng) | `EU_REGULATION` | Applies from 12.07.2024; Article 3(1)–(4) applies from 12.01.2025 | Candidate interoperability-assessment/publication duty for a public body imposing new or substantially modified binding requirements for trans-European digital public services | `NOT_ASSESSED` |
| `LAW-EU-029` | [Implementing Regulation (EU) 2024/2690 — NIS2 technical and incident rules](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 18.10.2024; in force and applicable 07.11.2024 | Technical/methodological cybersecurity measures and significant-incident criteria for in-scope trust-service and other listed providers; project actor/entity scope remains pending | `NOT_ASSESSED` |

## Payment SCA candidate sources

Тези актове са регистрирани като candidate legal sources, защото локално
наблюдаваният TS12 v1.0.1 при exact `GUIDE-EU-002` pin-а във
[`versions.lock`](versions.lock) ги посочва за payment SCA и dynamic linking.
Това е source-discovery provenance, не live legal verification. Актовете не
превръщат wallet или `ADP-SCA` в PSP и не доказват regulatory compliance:
приложимият PSP остава отговорен да определи дали SCA е задължителна, дали е
приложимо изключение и дали конкретната transaction authentication изпълнява
sectoral requirements. Exact actor allocation, българското транспониране и
clause-level mapping остават `NOT_ASSESSED`.

| ID | Официален източник | Клас | Прилагане | Candidate scope | Статус |
|---|---|---|---|---|---|
| `LAW-EU-023` | [Directive (EU) 2015/2366 — PSD2](https://eur-lex.europa.eu/eli/dir/2015/2366/) | `EU_DIRECTIVE` | National transposition generally applies from 13.01.2018; exact Bulgarian transposition and actor scope remain pending | Articles 4(30) and 97(1)–(2): candidate basis for two independent authentication factors, confidentiality and dynamic linking; PSP compliance determination is not delegated to the wallet | `NOT_ASSESSED` |
| `LAW-EU-024` | [Commission Delegated Regulation (EU) 2018/389 — PSD2 SCA RTS](https://eur-lex.europa.eu/eli/reg_del/2018/389/) | `EU_REGULATION` (delegated act) | Applies from 14.09.2019 subject to Article 38 transitions; current consolidated applicability requires legal review | Articles 4(1), 5(1)–(2), 6–8 and 9(1)–(3): candidate authentication-code, exact amount/payee dynamic-linking, factor safeguards, confidentiality and compromise-isolation controls; applicable PSP retains compliance determination | `NOT_ASSESSED` |

## QES, validation, timestamp and preservation sources

Тези актове са добавени, защото project scope включва rQES, validation report,
qualified timestamp и optional preservation. Actor mapping е `PENDING`: част от
задълженията могат да принадлежат на външен QTSP, а не на wallet provider или
project-operated validator.

Official Journal текстовете и temporal metadata за `LAW-EU-038`–`LAW-EU-041`
са проверени през immutable ELI/OJ страниците на 20.07.2026 г. Това потвърждава
само publication, entry/application dates и посочените operative Articles/
Annexes; exact Bulgarian actor allocation, project applicability и clause-level
legal/technical mapping остават `NOT_ASSESSED`.

| ID | Официален източник | Клас | Влизане в сила / прилагане | Candidate scope | Статус |
|---|---|---|---|---|---|
| `LAW-EU-030` | [Implementing Regulation (EU) 2025/1566](https://eur-lex.europa.eu/eli/reg_impl/2025/1566/oj/eng) | `EU_IMPLEMENTING_REGULATION` | In force 19.08.2025; applies from 19.08.2027 | Identity/attribute verification for qualified certificates and QEAAs | `NOT_ASSESSED` |
| `LAW-EU-031` | [Implementing Regulation (EU) 2025/1929](https://eur-lex.europa.eu/eli/reg_impl/2025/1929/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 30.09.2025; in force and applicable 20.10.2025 | Qualified electronic timestamps | `NOT_ASSESSED` |
| `LAW-EU-032` | [Implementing Regulation (EU) 2025/1942](https://eur-lex.europa.eu/eli/reg_impl/2025/1942/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 30.09.2025; in force and applicable 20.10.2025 | Qualified validation services | `NOT_ASSESSED` |
| `LAW-EU-033` | [Implementing Regulation (EU) 2025/1943](https://eur-lex.europa.eu/eli/reg_impl/2025/1943/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 30.09.2025; in force and applicable 20.10.2025 | Qualified signature/seal certificates | `NOT_ASSESSED` |
| `LAW-EU-034` | [Implementing Regulation (EU) 2025/1945](https://eur-lex.europa.eu/eli/reg_impl/2025/1945/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 30.09.2025; in force and applicable 20.10.2025 | Validation of qualified and advanced signatures/seals | `NOT_ASSESSED` |
| `LAW-EU-035` | [Implementing Regulation (EU) 2025/1946](https://eur-lex.europa.eu/eli/reg_impl/2025/1946/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 30.09.2025; in force and applicable 20.10.2025 | Qualified preservation services | `NOT_ASSESSED` |
| `LAW-EU-036` | [Implementing Regulation (EU) 2025/2162](https://eur-lex.europa.eu/eli/reg_impl/2025/2162/oj/eng) | `EU_IMPLEMENTING_REGULATION` | In force and applicable 17.11.2025; specific grandfathering to 17.05.2027 | CAB accreditation and QTSP conformity assessment | `NOT_ASSESSED` |
| `LAW-EU-037` | [Implementing Regulation (EU) 2025/2530](https://eur-lex.europa.eu/eli/reg_impl/2025/2530/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 17.12.2025; in force and applicable 06.01.2026 | General requirements for QTSPs providing qualified trust services | `NOT_ASSESSED` |
| `LAW-EU-038` | [Implementing Regulation (EU) 2025/1570 — certified qualified signature/seal creation-device notifications](https://eur-lex.europa.eu/eli/reg_impl/2025/1570/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 30.07.2025; in force 19.08.2025; applies from 19.12.2025 | Article 1 and Annex define the Member-State notification channel/minimum information; Bulgarian notifying authority and project-consumer mapping are not assessed | `NOT_ASSESSED` |
| `LAW-EU-039` | [Implementing Regulation (EU) 2025/1572 — initiation of qualified trust services](https://eur-lex.europa.eu/eli/reg_impl/2025/1572/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 30.07.2025; in force 19.08.2025; applies from 19.08.2026 | Articles 1–4 define intention notification and supervisory verification; the act has no Annex. Exact service types, Bulgarian actors and project-consumer scope are not assessed | `NOT_ASSESSED` |
| `LAW-EU-040` | [Implementing Decision (EU) 2025/2164 — common trusted-list template standard](https://eur-lex.europa.eu/eli/dec_impl/2025/2164/oj/eng) | `EU_IMPLEMENTING_DECISION` | Published 28.10.2025; in force 17.11.2025; applies from 29.04.2026 | Article 1 and Annex amend Decision (EU) 2015/1505 and reference ETSI TS 119 612 V2.4.1; exact list-type/actor scope is not assessed and is not extended to ETSI TS 119 602 LoTEs or every EUDI list | `NOT_ASSESSED` |
| `LAW-EU-041` | [Implementing Regulation (EU) 2026/248 — advanced signature/seal formats recognised by public-sector bodies](https://eur-lex.europa.eu/eli/reg_impl/2026/248/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 03.02.2026; in force 23.02.2026; Articles 1(1) and 3(1) apply from 23.02.2027; Article 1(2)/3(2) requires recognition of Annex II legacy-format artefacts created before 23.02.2028 | Direct candidate boundary for UEP/AdES/QES/seal creation and public-sector validation; Annex I uses updated XAdES/CAdES/PAdES/JAdES profiles and ASiC containers and must be reconciled with the wallet-act signing API profile | `NOT_ASSESSED` |
| `LAW-EU-042` | [Implementing Regulation (EU) 2025/2160 — risk management for non-qualified trust services](https://eur-lex.europa.eu/eli/reg_impl/2025/2160/oj/eng) | `EU_IMPLEMENTING_REGULATION` | Published 28.10.2025; in force and applicable 17.11.2025 | Candidate binding source if project-operated `SVC-ATTEST` or another component is a non-qualified trust-service provider; classification, actor and control mapping require Legal + Security review | `NOT_ASSESSED` |

## Official technical guidance

| ID | Източник | Клас | Pin | Правило | Статус |
|---|---|---|---|---|---|
| `GUIDE-EU-001` | [EUDI Wallet Architecture and Reference Framework](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework) | `OFFICIAL_GUIDANCE` | Release `v2.9.0` is the candidate design baseline; exact observed checkout is in [`versions.lock`](versions.lock) | ARF informs architecture and test coverage but does not replace EU or national law | `NOT_ASSESSED` |
| `GUIDE-EU-002` | [EUDI standards and technical specifications repository](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications) | `OFFICIAL_GUIDANCE` | Exact observed commit in [`versions.lock`](versions.lock) | Draft/in-progress specifications do not become production requirements without an approved profile and source classification | `NOT_ASSESSED` |
| `GUIDE-EU-003` | [EUDI Functional Conformance Assessment repository](https://github.com/eu-digital-identity-wallet/eudi-doc-functional-conformance-assessment) | `OFFICIAL_GUIDANCE` | Exact observed commit in [`versions.lock`](versions.lock) | Test material is evidence support, not a legal or certification verdict | `NOT_ASSESSED` |
| `GUIDE-EU-004` | [EUDI Attestation Rulebooks Catalog — PID Rulebook](https://github.com/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog/tree/main/rulebooks/pid) | `OFFICIAL_GUIDANCE_CANDIDATE` | Observed PID Rulebook 1.6 at exact catalog commit in [`versions.lock`](versions.lock); release/tag approval is `PENDING` | Separate source for PID attributes, ISO/IEC 18013-5 and SD-JWT VC encoding, trust and revocation guidance. Its claim of alignment with an updated CIR 2024/2977 and the portrait gate 24 months after the unidentified amending act's entry into force remain a temporal legal-review blocker under `CW-001`; the Rulebook does not amend `LAW-EU-003` and is not a production profile until approved | `NOT_ASSESSED` |
| `GUIDE-EU-005` | [Recommendation (EU) 2026/1035 on age verification](https://eur-lex.europa.eu/eli/reco/2026/1035/oj/eng), [Commission age-verification blueprint](https://digital-strategy.ec.europa.eu/en/factpages/blueprint-age-verification-solution-help-protect-minors-online) and [AV technical specification repository](https://github.com/eu-digital-identity-wallet/av-doc-technical-specification) | `OFFICIAL_GUIDANCE` (non-binding recommendation and moving blueprint/specification) | Recommendation adopted 29.04.2026 and published 08.05.2026; repository snapshot `3a213e8f3b3e02eb97b31961da6fa725c4cf9247`, observed 04.05.2026, is pinned in [`versions.lock`](versions.lock) without release/tag approval | For `SYNTHETIC_E2E_V1` the snapshot is bounded input only for the `eu.europa.ec.av.1` mdoc data model, recommended batch of 30 and single-use semantics. The active QR/BLE route is a separate project synthetic ISO/IEC 18013-5 profile: the upstream white-label scope expressly excludes proximity. The source does not activate `CAP-031`/ZKP, remote age verification, real identity proofing, a national implementation, production conformity or legal-compliance claims | `NOT_ASSESSED` |

### Interpretive-guidance intake gate

EDPB guidance за Article 25, controller/processor roles, DPIA и breach
notification и EDPS technical privacy guidance могат да подпомогнат
интерпретацията и state-of-the-art анализа, но сами по себе си не са binding
EU regulations, ARF profile или certification verdict. Тези materials все още
нямат controlled source ID. Преди проектът да се позове нормативно на тях,
добавянето изисква exact version/date, immutable official URL,
`OFFICIAL_GUIDANCE` classification, traceability или `PENDING_REVIEW`
disposition и named legal/technical review. До тогава те са само
unregistered review inputs и не могат да поддържат production claim.

Техническа мярка, избрана с помощта на guidance — например rotating batch или
per-RP credential material, cached status list, telemetry denylist или
crypto-agility за бъдещ ZKP profile — се записва отделно като
`PROJECT_POLICY`, освен ако exact binding clause или одобрен incorporated
profile не я изисква пряко. Binding privacy outcome и избраната engineering
техника не се сливат в един provenance ред.

## Bulgarian national source

| ID | Източник | Клас | Applicability | Статус |
|---|---|---|---|---|
| `LAW-BG-001` | [Закон за защита на личните данни — official КЗЛД publication](https://cpdp.bg/%D0%BF%D1%80%D0%B0%D0%B2%D0%BD%D0%B0-%D1%80%D0%B0%D0%BC%D0%BA%D0%B0-%D0%BD%D0%B0%D1%86%D0%B8%D0%BE%D0%BD%D0%B0%D0%BB%D0%BD%D0%B0/%D0%B7%D0%B0%D0%BA%D0%BE%D0%BD-%D0%B7%D0%B0-%D0%B7%D0%B0%D1%89%D0%B8%D1%82%D0%B0-%D0%BD%D0%B0-%D0%BB%D0%B8%D1%87%D0%BD%D0%B8%D1%82%D0%B5-%D0%B4%D0%B0%D0%BD%D0%BD%D0%B8/) | `NATIONAL_LAW` | In force since 01.01.2002; official page observed 20.07.2026 and its displayed amendment list reaches State Gazette 70/20.08.2024. Exact current consolidation, project actors and provisions supplementary to GDPR require Bulgarian Legal review under `CW-015` | `NOT_ASSESSED` |
| `LAW-BG-002` | [Закон за електронната търговия — official Ministry of Transport and Communications publication](https://www.mtc.government.bg/bg/category/324/zakon-za-elektronnata-trgoviya) | `NATIONAL_LAW` | In force since 24.12.2006; official page observed 20.07.2026 lists amendments through State Gazette 99/21.11.2025. Article 4a is a candidate terminal-equipment storage/access rule for information-society services; exact wallet/mobile/web actor, information/consent-or-necessity exception and relationship with Directive 2002/58/EC require Legal review | `NOT_ASSESSED` |
| `LAW-BG-003` | [Закон за електронните съобщения — official Ministry of Transport and Communications publication](https://www.mtc.government.bg/bg/category/324/zakon-za-elektronnite-sobshcheniya-0) | `NATIONAL_LAW` | Official consolidated publication observed 20.07.2026 includes amendments through State Gazette 55/16.06.2026 and Constitutional Court Decision No 8 in State Gazette 60/01.07.2026. Candidate communications confidentiality, traffic/location data, security and notification rules apply only when an exact project actor/service is in the law's material and personal scope; no blanket wallet-provider duty is inferred | `NOT_ASSESSED` |
| `BG-DRAFT-001` | [Public consultation 12172-K — draft Law on the European Digital Identity Wallet](https://www.strategy.bg/bg/public-consultations/12172) | `NATIONAL_DRAFT` | Consultation 17.02–09.04.2026; **not a production legal basis**. Replace with an official State Gazette citation only after adoption and promulgation are independently verified. | `PENDING` |

## Required review fields

Clause-level entries derived from this register must include:

```text
source_id | article_or_annex | actor | effective_from | requirement_or_child_control_id
implementation_target | verification | evidence | legal_reviewer | legal_reviewed_at
technical_reviewer | technical_reviewed_at | status
```

Източник без traceability ред не се приема мълчаливо за неприложим. Той има
контролирано `PENDING_REVIEW` disposition в [evidence
workspace](../docs/evidence/README.md#source-coverage-и-disposition), докато
human review не определи actor scope и следващия mapping gate.

Allowed assessment statuses at this stage are `NOT_ASSESSED` and `PENDING`.
`COMPLIANT` is prohibited until implementation evidence, legal review and the
applicable certification process support that conclusion.

## Refresh control

- Last official-source check: **2026-07-20**.
- Next scheduled weekly check: **2026-07-24**.
- Mandatory extra checks: before privacy/profile freeze, before first
  production-like or real-data processing, before every release candidate,
  before CAB/certification handoff and after any `change-watch.md` C1 trigger.
- `CW-001`, `CW-002`, `CW-006`, `CW-007`, `CW-008` and `CW-015` are release-affecting
  legal/currentness gates. Draft initiative, consultation text or Rulebook
  claim remains guidance/watch input until an adopted act is published with
  immutable OJ/ELI identity and its temporal provisions are reviewed.
- Each check records source URL, immutable identifier, publication and
  application dates, detected date, actor/material scope, reviewer and impacted
  requirements/controls. Absence of a detected change is evidence only for the
  recorded check time, not a permanent legal conclusion.
- Record a source change as a new review event; do not silently rewrite an
  already-used baseline. A material change freezes affected capabilities,
  invalidates their currentness gate and returns affected trace rows at least
  to `PLANNED` until clause diff, regression and legal/technical review finish.
