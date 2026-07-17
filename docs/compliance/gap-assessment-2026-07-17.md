# Documentation and compliance gap assessment — 17.07.2026

**Assessment date:** 17.07.2026 · **Last revised:** 18.07.2026 · **Status:**
current working assessment; Git history is the change record.

[← Compliance workspace](README.md) · [Wiki начало](../README.md) ·
[Traceability](../evidence/README.md)

> **Заключение:** документацията е по-добре структурирана за бъдеща оценка, но
> проектът **не е оценен като compliant, certified или production-ready**.
> Всички 61 controlled requirement groups и 123 candidate source mappings са
> `NOT_ASSESSED`, техническият profile е
> `PENDING`, а implementation и evidence още липсват. Това е engineering gap
> assessment, не правно становище.

## Текуща maturity картина

```mermaid
flowchart LR
    Sources["Official-source register<br/>наличен"] --> Mapping["61 controlled requirement groups / 123 source mappings<br/>NOT_ASSESSED"]
    Mapping --> Profile["Conformance profile<br/>PENDING"]
    Profile --> Build["Implementation<br/>not started"]
    Build --> Evidence["Test evidence<br/>missing"]
    Evidence --> Review["Independent legal / technical / CAB review<br/>missing"]
    Review --> Claim["Bounded compliance claim<br/>not permitted yet"]
```

## Коригирани документационни проблеми

| Област | Предишен риск | Текуща корекция |
|---|---|---|
| Upstream baseline | Candidate release и checkout на `main` можеха да изглеждат като една версия | [`versions.lock`](../../baseline/versions.lock) отделя candidate release от observed local gitlink и маркира липсващите shallow-clone objects като непроверени локално |
| WUA terminology | WIA беше описвана като самостоятелен toggle/обща attestation | WUA е umbrella за отделните WIA и KA; lifecycle и revocation chaining са разделени |
| TS3 evidence coverage | WIA/KA privacy, TTL, single-use, status horizon и polling бяха само prose/open-question material | `SRV-020` и `ACC-039` контролират <24h WIA TTL, linkability limits, KA/key single-use, ≥31-day horizon, strict PID-validity-end-before-both-horizons gate, issuance-time check и ≤24h cadence за по-дълго валиден PID; при PID validity под 24h observed TS3 допуска само issuance check |
| Lifecycle | Wallet Solution suspension, Wallet Unit revocation и local safety hold бяха слети | Solution и unit имат отделни ARF state machines; project hold е orthogonal control, replacement е relation |
| Unit revocation | User authentication и independent notification channel не бяха testable clauses | `WAL-010`/`SRV-005` изискват registered-user authentication; `SRV-017`/`ACC-044` изискват канал извън revoked Wallet Unit |
| Activation | Wallet Unit activation неправилно доказваше civil identity на LoA High и не правеше ARF Topic 40 prerequisites testable | Unit activation установява provider/instance trust, independent recovery authentication, LoA-High-certified WSCA/WSCD gate, per-keystore KA/private-key control и WIA; PID identification/delivery/activation има отделен LoA High gate |
| Wallet-to-wallet | WIA/KA неправилно се използваха за mutual authentication | TS3 artefacts остават issuance-only; W2W е disabled до одобрен механизъм за verifier-wallet authentication в TS9 |
| PID lifecycle | Issuer state, Wallet Unit transition и activation се сливаха | ARF issuer/unit lifecycle-ите са отделни; local `ACTIVATION_PENDING` блокира употребата, но не променя issuer/unit state; pre-provisioned `ISSUED` edge остава explicit profile decision |
| RP governance | Access и optional registration certificates се смесваха; terminal state се различаваше | Ролите са разделени и каноничният registry terminal state е `CANCELLED` |
| RP implementation boundary | Registry можеше да изглежда като signer и custodian на двата certificate типа | Отделни access-CA/registration-CA adapters и ownership paths пазят provider keys извън `SVC-RPREG` |
| Credential formats | SD-JWT VC можеше да се чете като автоматично изпълнение на W3C VCDM 1.1 референцията, а moved PID Rulebook се приписваше на ARF repository pin-а | Съответствието остава неустановено до exact standard/Rulebook pin, clause mapping и independent review; `GUIDE-EU-004` и отделният observed Rulebook 1.6 lock пазят provenance-а отделен |
| rQES authorization | Project AER и SAD можеха да изглеждат еквивалентни, а detached evidence — като доказано QTSP enforcement | `WAL-027`/`ACC-009`/`ACC-010` държат AER като отделен project artefact; production остава blocked до contractually testable AER-to-SAM/SAD mapping, докато pilot detached evidence не носи sole-control claim |
| Recovery | Lost-device flow обещаваше безусловно reissuance | Нови keys/attestations са задължителни; credential reissuance следва policy на конкретния issuer |
| Migration object | Generic data/configuration беше смесено с TS10 `MigrationData`, а ARF Mig_03a fallback изглеждаше representable без доказателство | `WAL-023`/`ACC-022` запазват ARF metadata-or-transfer semantics и mandatory JWE algorithms, но capability-то е disabled до Q-27/DEC-027, защото observed TS10 няма очевидно поле за non-device-bound metadata fallback |
| Transparency trace | `SVC-TLOG`/`SVC-WIT`, binary release publication и `ACC-012` нямаха complete controlled requirement ownership | `SRV-018`/`SRV-019`, `SUP-001` и `ACC-014` дават explicit issuance/signing/release log-gating, inclusion/checkpoint и witness/gossip trace rows; reverse acceptance coverage се валидира |
| Trust publication | Commission-owned TLPub duties бяха приписани на national `SVC-TRUST` | Commission artefacts са external validated inputs; national/project mirror behavior е отделна project policy |
| Privacy/evidence | „Opaque“ и успешен тест можеха да се приемат за достатъчни | Linkability/personal-data classification, DPIA, reviewer и immutable evidence са отделни gates |
| Dashboard deletion | Minimum retention беше описан като забрана за user deletion | User може да изтрие всеки transaction след warning; non-user/capacity deletion има отделни ограничения и export guidance |
| Certification wording | Evidence pack можеше да изглежда като certification result | Pack-ът е само certification-relevant; TOE и verdict се определят от приложимата схема/CAB |

## Отворени compliance blockers

| ID | Blocker | Защо блокира | Необходим резултат | Required owner/reviewer role |
|---|---|---|---|---|
| <a id="gap-01"></a>`GAP-01` | Български роли и действаща национална рамка | Draft текст не определя production mandate, registrar, supervisor или controllers/processors | Official national source + Q-01 decision + actor/data-controller map | Legal / institution / DPO |
| <a id="gap-02"></a>`GAP-02` | Clause-level legal review | Seed mapping-ът е candidate interpretation от агенти | Всеки приложим ред да има reviewer, applicability решение и approved interpretation | Legal + technical reviewer |
| <a id="gap-03"></a>`GAP-03` | Exact technical profile | OpenID, HAIP, PID Rulebook, SD-JWT VC, TS1/TS3/TS9/TS10, ISO, ETSI, status, crypto options, W2W authentication и ARF Mig_03a representability са pending | Одобрен immutable version set, Q-26/Q-27 decisions и conformance profile | Architecture / security / interop |
| <a id="gap-04"></a>`GAP-04` | Local verification на candidate releases | Трите recorded candidate commit objects не са в shallow local clones | Controlled fetch/update, local object/tag verification, dependency locks and diff review | Baseline owner |
| <a id="gap-05"></a>`GAP-05` | Certification scheme и TOE | Evidence scope не може да се самодефинира от проекта | National scheme, CAB liaison, TOE boundary и evidence-format decision | Certification lead / CAB |
| <a id="gap-06"></a>`GAP-06` | Privacy governance и real data | Няма approved DPIA, lawful-basis/retention/controller map или real-data authority | Data inventory, DPIA, notices, access/retention controls и written approval | DPO / legal / institution |
| <a id="gap-07"></a>`GAP-07` | LoA High и authentic sources | Synthetic adapter не доказва production identity proofing или register authority | Approved onboarding routes, source contracts, evidence and failure handling | PID/WP owners / institution |
| <a id="gap-08"></a>`GAP-08` | RP ecosystem | Registrar, certificate providers, intended-use review и alternative path не са operational | Approved RP profile, CA/registrar contracts, records and negative tests | RP governance / legal |
| <a id="gap-09"></a>`GAP-09` | QES entitlement и QTSP contract | Sandbox signing и detached AER не изпълняват production free-QES, liability, SAD/SCAL или AER-to-SAM enforcement obligations | Approved QTSP/provider profile, testable contract mapping, entitlement/funding policy and conformance evidence | QES / legal / procurement |
| <a id="gap-10"></a>`GAP-10` | Incident and notification operation | Timelines са описани, но national contacts, CIRAS route и authority are pending | Exercised runbooks, recipient register, notification adapter and reviewed drill evidence | Security ops / authority |
| <a id="gap-11"></a>`GAP-11` | Implementation evidence | Няма product code, deployed controls, test results, SBOM или independent assessment | Изпълнени work packages и immutable evidence chain | Engineering / verification |
| <a id="gap-12"></a>`GAP-12` | Requirement decomposition | Някои parent IDs събират независимо имплементируеми или оценими obligations; един row-level status би скрил partial implementation | `WP-00` child controls с отделни provenance, tests, owners и status; parent aggregation rule | Requirements / verification |

Последната колона описва необходимата роля, не текущо назначен owner. Докато
decision/risk register-ът показва `UNASSIGNED`, съответният blocker остава
отворен.

## Status interpretation

```mermaid
stateDiagram-v2
    [*] --> NOT_ASSESSED
    NOT_ASSESSED --> PLANNED: approved mapping + owner
    PLANNED --> IMPLEMENTED: implementation reference
    IMPLEMENTED --> VERIFIED: reviewed test evidence
    VERIFIED --> COMPLIANT: authorised scope-specific review
    NOT_ASSESSED --> NOT_APPLICABLE: reviewed applicability decision
    PLANNED --> DEVIATION: approved exception where legally possible
    IMPLEMENTED --> PLANNED: failed test + finding + remediation
    IMPLEMENTED --> DEVIATION: independently approved exception
    DEVIATION --> PLANNED: accepted remediation
```

`COMPLIANT` е допустим само за точно определено requirement, actor, version,
environment и temporal scope. Дори всички редове да бъдат `VERIFIED`, това не
създава автоматично wallet certification, notification или national legal
authority.

## Следващ контролиран refinement ред

1. `WP-00` decomposition на coarse parent groups до независимо оценими child
   controls, без промяна на source meaning.
2. Human legal review на [`legal-sources.md`](../../baseline/legal-sources.md),
   61-те primary реда и всички 123 source-mapping реда в
   [`traceability.csv`](../evidence/traceability.csv).
3. Q-01/Q-02 decisions и локално проверим immutable technical baseline.
4. Exact conformance profile за PID, WUA, RP, status/trust, QES и crypto.
5. DPIA/data inventory и explicit synthetic-to-real-data gate.
6. `WP-00` contracts/testkit, след което implementation work packages по
   [dependency graph](../delivery/work-packages.md).
7. Independent verification, CAB/DPO/legal review и само тогава ограничени
   status/claim updates с evidence URI.

## Evidence за този assessment

- [Controlled source register](../../baseline/legal-sources.md)
- [Candidate version lock](../../baseline/versions.lock)
- [Candidate conformance profile](../../baseline/conformance-profile.md)
- [Exceptions register](../../baseline/exceptions.md)
- [Controlled requirement groups](../requirements/README.md)
- [Acceptance scenarios](../requirements/acceptance-criteria.md)
- [Traceability rules and seed matrix](../evidence/README.md)
