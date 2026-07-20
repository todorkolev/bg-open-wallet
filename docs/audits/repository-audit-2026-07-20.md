# Repository audit — 20 July 2026

[← Audit records](README.md) · [Documentation](../README.md)

**Audit basis:** initially clean `main` at `c7394fa`, followed by the
uncommitted audit-remediation working tree described below.

**Assessment type:** engineering, architecture, documentation, governance,
legal-source and comparative-policy desk audit.

**Important limitation:** this is **not legal advice, a conformity assessment,
wallet certification, security certification or production approval**.

> **Follow-up:** the “uninitialised upstream” statements below are preserved as
> point-in-time evidence for this audit basis. All actual root and nested
> gitlinks were subsequently materialised and reviewed in the
> [upstream source audit](upstream-source-audit-2026-07-20.md). That follow-up
> supersedes the current source-availability status, but not this report's
> original findings or its unresolved legal/privacy/certification blockers.

## Executive conclusion

The repository is unusually strong as a pre-implementation specification. It
has broad requirement, architecture, contract, journey, threat, evidence and
governance coverage, and its existing documentation/automation gates passed at
the start of the audit. It is nevertheless **not an implemented wallet** and
must not be presented as compliant, certified or production-ready:

- there is no locally auditable product implementation, deployment or product
  test evidence;
- all 115 upstream repositories are uninitialised git submodules, so their
  recorded source objects, transitive dependencies and licences were not
  available for code-level review;
- the implementation backlog is empty and no implementation campaign exists;
- all 264 candidate source mappings covering the 86 controlled requirement
  groups are `NOT_ASSESSED`; the exact technical/conformance profile remains
  `PENDING`;
- 14 P0 governance decisions remain open, 29 risks have no assigned owners,
  and the national institutional, controller, certification and supplier
  boundaries remain unresolved.

No confirmed critical defect was found in the material that could be audited,
but absence of local product code makes a critical product vulnerability
assessment impossible. Several high-impact automation, legal-currentness and
scope-consistency defects were found. The mechanically safe ones have been
patched in the audit working tree. A fresh independent procedural diff review
and the full repository verification pass; the patches remain uncommitted and
still require repository-owner approval before integration.

## Scope and evidence reviewed

The audit covered the tracked repository, including `docs/`, `baseline/`,
`automation/`, backlog configuration, Git history/configuration, CI workflows,
dependency manifests, gitlinks and the upstream inventory. The review included
cross-document semantic comparison, not only ID/path validation.

| Inventory item | Audited snapshot |
|---|---:|
| Markdown documents in `docs/` and `baseline/` at base `c7394fa` | 111 |
| Controlled requirement groups | 86 |
| Candidate source-mapping rows | 264 |
| Acceptance items | 70 |
| Decisions | 29 total; 14 open P0 |
| Contracts | 43 |
| Journeys | 27 |
| Risks | 29 |
| System capabilities | 57 |
| Component dossiers | 38 |
| Integration dossiers | 20 |
| Upstream gitlinks | 115; all uninitialised |

Initial verification results:

- `make verify` passed, including 59 automation tests at the initial base;
- JSON, TOML and YAML inputs parsed successfully;
- `git diff --check` was clean;
- `git fsck --full` found no repository corruption; only unreachable/dangling
  objects were reported;
- the repository-wide high-confidence credential/secret-pattern scan found no
  hit;
- CI actions were pinned and workflow permissions were narrow;
- `npm ls --all` resolved the pinned automation dependency tree cleanly, and
  the live install-time registry audit performed by `npm ci` returned an empty
  advisory report for that automation tree on 20 July 2026; this date-bound
  result is not a product SBOM, transitive source review or future-vulnerability
  guarantee;
- a Python package vulnerability audit could not be run because `pip` is not
  available in the local audit environment.

Passing these gates proves internal document/automation consistency only. It
does not prove the correctness of legal interpretations, deployed controls,
mobile security, protocol interoperability, performance, accessibility or
certification readiness.

## Working-tree corrections made during the audit

These are remediation patches in the audit working tree, **not yet merged or
approved by the repository owner**. A fresh independent procedural diff review
and the repository gates pass; that is not legal, certification or authority
approval.

| Area | Defect | Working-tree correction |
|---|---|---|
| Campaign planning | Any unrelated open P0 decision globally blocked all tasks, including the synthetic planning work intended to resolve decisions. | Preflight/status now calculate runnable work from each task's declared decision blockers; global P0s still block final completion. |
| Candidate integrity | Net-diff checks allowed a multi-commit candidate to add and later remove forbidden content while presenting an acceptable final diff. | A candidate must be exactly one non-merge commit directly on its assigned base. Regression tests cover multi-commit and merge candidates. |
| Done-state integrity | A task's state-only commit could be separated from its reviewed candidate by hidden history. | Done-history validation binds the state commit directly to the exact candidate and requires it to change only the task ledger file. |
| Final-review integrity | Final closure used ancestry plus a net diff, permitting add/remove history between the reviewed commit and final state. | Completion now requires the final state commit to be one direct, non-merge child of the exact reviewed commit. |
| Verification race | A repository gate could mutate or move the tree and completion would still use its earlier snapshot. | Completion re-reads `HEAD` and worktree cleanliness after the repository gate and fails closed on any change. |
| Ledger parsing | Markdown headings or evidence-looking fields inside fenced examples could be interpreted as task control data. | The parser now masks CommonMark fenced-code content before section, checkbox and evidence parsing; regression tests cover forged examples. |
| Candidate tree types | An in-scope change could introduce, replace or remove a symlink or gitlink without a separately reviewed trust boundary. | Candidate verification now inspects both base and candidate trees and rejects changed non-regular Git entries unless a future controlled workflow explicitly authorises them. |
| Upstream fetch boundary | Recursive update trusted nested `.gitmodules` files from mutable third-party branches and could fetch unreviewed hosts. | Root-catalog operations now explicitly disable recursion and never materialise nested third-party submodules; any nested dependency requires a separate URL/licence/commit review. |
| Legal register | Relevant EU sources were absent and three existing implementing acts had stale provisional dates. | The source register now includes peer-review/reporting, SDG/OOTS, accessibility, CRA, Interoperable Europe, NIS2/trust-service and age-verification sources; official metadata for 2025/1570, 2025/1572 and 2025/2164 is corrected. |
| Signature/seal transition | The 2026 public-sector recognition-format act and its transition were not represented. | Regulation 2026/248 is registered, with its 2027 application and 2028 Annex II artefact-creation cutoff explicitly left `NOT_ASSESSED` pending reconciliation. |
| Evidence completeness | Registered sources and nine incorporated standards had no explicit adoption disposition. | Explicit `PENDING_REVIEW` dispositions record what evidence and human approval are still required. |
| Conformance summary | Accessibility/cyber scope, OOTS and binary-vs-identity transparency boundaries were incomplete or conflated. | Candidate gates were added and the transparency entries were separated without enabling a new release capability. |
| Release/profile summaries | QES, local export and core account/recovery gates diverged from the canonical release matrix. | V1-A now consistently proves QES disabled, future V1-B requires at least two equally admitted QTSPs, Q-27 gates only migration, and Q-29 directly gates account/recovery activation. |
| Privacy and lifecycle journeys | Presentation omitted mandatory controller/basis/recipient display fields, while the lost-device diagram changed state before holder authentication. | Presentation now fails closed on missing policy/display fields; user-requested hold/revocation authenticates first and remains separate from an independently evidenced security-risk hold. |
| Provisional authority and operational wording | Component dossiers claimed approved roles; iOS notarisation and project-side volumetric-DDoS wording overstated the design. | Roles are explicitly candidates pending decisions; iOS evidence names signing/provisioning/store receipts, and application-layer controls are separated from external scrubbing. |

Post-remediation `make verify` passes: the documentation gate validates 116
Markdown files and all 264 source mappings, and the automation suite passes 70
tests. `git diff --check` is clean. The separate `scripts/upstreams verify`
check correctly remains red and lists all 115 uninitialised gitlinks; it cannot
be counted as source verification until those objects are materialised and
reviewed.

## Material findings still requiring correction or decision

### P0 — production, legal and certification blockers

1. **No product or evidence exists locally.** There is no basis for a runtime,
   security, performance, privacy, accessibility, recovery or interoperability
   claim. The backlog must first decompose the current documents into atomic,
   reviewable implementation tasks.
2. **Bulgarian authority and data-governance roles are unresolved.** The draft
   national wallet text is not enacted law. The competent wallet provider,
   registrar, supervisor, controllers/joint controllers/processors, DPO role,
   incident recipients and rights owners need an approved institutional map.
3. **The exact normative profile is unpinned.** ARF, PID Rulebook, OpenID4VCI,
   OpenID4VP, HAIP, SD-JWT VC, ISO mdoc, status/trust, W2W, migration and crypto
   options need immutable versions, clause mappings and conformance tests.
4. **Privacy authorisation for real data is absent.** There is no approved
   processing-purpose/legal-basis/Article 9 map, DPIA, notices, RoPA,
   retention/deletion/backup schedule, recipient/subprocessor/transfer map or
   signed synthetic-to-real-data authority.
5. **Certification and hardware boundaries are open.** The applicable national
   scheme, CAB, target of evaluation, WSCA/WSCD/TEE boundary, device support
   matrix and key-recovery/loss model must be fixed before implementation
   claims.
6. **QES and trust-service sourcing is unresolved.** Production QES requires a
   provider contract and directly testable evaluated SAD/SCAL-to-SAM
   enforcement. `SVC-ATTEST` must be legally classified before deciding whether
   non-qualified trust-service duties apply. The current “at least two QTSPs”
   resilience policy is preferable to project operation of a QTSP, but needs a
   procurement result and an explicit temporary exception process if only one
   suitable provider qualifies.

### High — integrity, supply-chain and scope risks

- The 115 uninitialised submodules prevent verification of recorded candidate
  commits, licences, dependency locks, SBOMs and maintenance quality. The
  updater's nested-fetch boundary is corrected, but root candidates still need
  controlled initialisation/fetch, immutable-object verification and review.
- Release scope and readiness are not consistently represented. `CAP-053` is
  disabled for a production resilience claim while milestones/operations still
  require restore evidence. Split pilot/staging restore capability from a
  production HA/DR claim.
- Several contracts combine active and disabled feature branches behind one
  readiness status. Split readiness/evidence by release-profile branch so a
  disabled capability neither blocks core delivery nor acquires a false claim.
- Fixed P-256/ES256/HMAC choices appear in contracts while the normative crypto
  profile says production algorithms are unselected. Until the profile is
  approved, exact algorithm names must be explicitly labelled test candidates,
  not production decisions.

### Medium — document accuracy and operability

- The evidence schema stores acceptance IDs in a `test_id` field. Split
  `acceptance_ids` from executable test IDs so evidence cannot be credited to a
  requirement without an actual test execution.
- The WUS boundary has no explicit standalone architecture decision/profile
  gate, and several multi-profile contracts still expose one coarse readiness
  status for both active and disabled branches.
- Mobile build constraints name Android 29/iOS 17 while Q-04 still owns the
  supported-user/device floor. The text now labels these as candidates, but a
  population/security/support/accessibility study must close Q-04 before they
  become product policy.
- There is no root code/documentation licence, `NOTICE`, `SECURITY.md`,
  contribution policy or `CODEOWNERS`. These cannot be guessed: the owning
  authority must approve licensing, disclosure and review governance before
  public code release.
- Development tooling is not fully reproducible: the Python requirement is
  version-pinned but not hash-locked, local Python has no `pip`, and the native
  Backlog CLI needs retained provenance/SBOM assessment.
- Cooperative manager/reviewer claims are explicitly unauthenticated. They are
  useful development controls, not national-wallet release authority; protected
  branches, authenticated independent reviewers and signed SHA/gate-bound
  attestations remain external governance requirements.
- The roadmap's near-term milestone is not credible while 14 P0 decisions, 43
  non-ready contracts, an empty backlog and 29 unowned risks remain. Rebaseline
  only after owners, supplier lead times and an executable critical path exist.
- Missing explicit risks include mobile-store rejection/delay, HSM or signing
  key loss, operator complexity/cost, dependency and upstream abandonment,
  accessibility failure, and unbounded volumetric attack cost.

## EU legal and technical currentness review

The project's central direction remains aligned with the amended eIDAS/EUDI
framework and the Commission's [EUDI Wallet overview](https://ec.europa.eu/digital-building-blocks/sites/spaces/EUDIGITALIDENTITYWALLET/pages/915931811/The%2BEuropean%2BDigital%2BIdentity%2BRegulation).
The [Architecture and Reference Framework](https://digital-strategy.ec.europa.eu/en/library/european-digital-identity-wallet-architecture-and-reference-framework)
is essential technical guidance, but it must not be treated as a substitute for
binding acts or national actor allocation. The Commission's [implementing-act
collection](https://digital-strategy.ec.europa.eu/en/library/implementing-regulation-european-digital-identity-wallets)
should be a monitored source, not a one-off baseline.

Official-date corrections recorded during this audit are:

- [Implementing Regulation (EU) 2025/1570](https://eur-lex.europa.eu/eli/reg_impl/2025/1570/oj/eng)
  was published 30 July 2025, entered into force 19 August 2025 and has applied
  since 19 December 2025;
- [Implementing Regulation (EU) 2025/1572](https://eur-lex.europa.eu/eli/reg_impl/2025/1572/oj/eng)
  was published 30 July 2025, entered into force 19 August 2025 and applies from
  19 August 2026;
- [Implementing Decision (EU) 2025/2164](https://eur-lex.europa.eu/eli/dec_impl/2025/2164/oj/eng)
  was published 28 October 2025, entered into force 17 November 2025 and has
  applied since 29 April 2026;
- [Implementing Regulation (EU) 2026/248](https://eur-lex.europa.eu/eli/reg_impl/2026/248/oj/eng)
  entered into force on 23 February 2026 and introduces the newer public-sector
  signature/seal recognition formats. Articles 1(1)/3(1) apply from 23 February
  2027, with continued recognition
  for Annex II legacy-format artefacts created before 23 February 2028. Its
  XAdES, CAdES, PAdES, JAdES and ASiC profile must
  be reconciled with the older wallet-signing profile before selection.

The following relevant sources were absent or insufficiently dispositioned and
are now registered as `NOT_ASSESSED`/`PENDING_REVIEW`, not silently declared
applicable:

- peer review and supervisory reporting:
  [2025/1568](https://eur-lex.europa.eu/eli/reg_impl/2025/1568/oj/eng) and
  [2025/1571](https://eur-lex.europa.eu/eli/reg_impl/2025/1571/oj/eng);
- cross-border public-service evidence:
  [Single Digital Gateway Regulation 2018/1724](https://eur-lex.europa.eu/eli/reg/2018/1724/oj/eng)
  and [OOTS Implementing Regulation 2022/1463](https://eur-lex.europa.eu/eli/reg_impl/2022/1463/oj/eng);
- accessibility and public-sector delivery:
  [Web Accessibility Directive 2016/2102](https://eur-lex.europa.eu/eli/dir/2016/2102/oj/eng);
- horizontal cyber/interoperability scope:
  [Cyber Resilience Act 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng),
  [Interoperable Europe Act 2024/903](https://eur-lex.europa.eu/eli/reg/2024/903/oj/eng),
  [NIS2 trust-service technical rules 2024/2690](https://eur-lex.europa.eu/eli/reg_impl/2024/2690/oj/eng)
  and [non-qualified trust-service risk rules 2025/2160](https://eur-lex.europa.eu/eli/reg_impl/2025/2160/oj/eng);
- the non-binding [2026/1035 age-verification Recommendation](https://eur-lex.europa.eu/eli/reco/2026/1035/oj/eng)
  and Commission [age-verification blueprint](https://digital-strategy.ec.europa.eu/en/factpages/blueprint-age-verification-solution-help-protect-minors-online).

The age-verification Recommendation's suggested 30 June 2026 national-plan
date has already passed, and its suggested 31 December 2026 solution date is
not a binding wallet enablement or certification deadline. The Bulgarian
response and exact blueprint pin remain unassessed under `CW-019`.

The difficult part is not adding citations; it is determining the exact
Bulgarian actor, product, channel and processing applicability, then deriving
testable controls without mixing binding law, standards incorporated by law,
Commission guidance and project policy. That work needs a named Bulgarian legal
reviewer plus technical, privacy, accessibility and security reviewers.

## Member-state comparison and design implications

Official public information shows a common pattern: phased delivery, continued
alternative channels, state-backed infrastructure with room for admitted
private wallets, and reuse of existing national identity/super-app ecosystems.
Public announcements are **not evidence of EUDI certification**. This is a
representative seven-country architecture/policy comparator, not an exhaustive
legal/status survey of all 27 Member States.

| Country | Observed direction as of the audit | Implication for Bulgaria |
|---|---|---|
| [Netherlands](https://www.digitaleoverheid.nl/overzicht-van-alle-onderwerpen/identiteit/id-wallet/) | Public wallet first, with future private-wallet admission; existing service channels remain. A shared source connector has also been tested for wallet/OOTS evidence exchange. | Keep provider admission and source connectors modular; do not force exclusive wallet use. See the official [source-data/OOTS test](https://www.digitaleoverheid.nl/nieuws/gemeentelijke-brondata-succesvol-gekoppeld-aan-digitale-identiteitswallet/). |
| [Germany](https://www.sprind.org/en/actions/strategic-projects/eudi-wallet) | A state wallet is developed alongside a framework for recognition of non-state wallets. | Separate state service obligations from a neutral admission/certification interface. |
| [Italy](https://innovazione.gov.it/progetti/sistema-it-wallet/) | The public wallet is integrated into IO while future private wallets remain part of the model. | A staged integration into an existing public-service app can reduce adoption cost, but precursor use must not be labelled EUDI certification. |
| [Sweden](https://www.digg.se/om-oss/nyheter/digital-identitet/nyheter/2026-04-15-stegvis-utveckling-for-den-digitala-identitetsplanboken) | Delivery is explicitly stepwise: a test environment and the first wallet version are distinct milestones, with certification a later target. | Publish a staged claim matrix and keep pilot evidence separate from certification evidence. |
| [Poland](https://www.gov.pl/web/cyfryzacja/europejski-portfel-tozsamosci-cyfrowej-zmierza-do-mobywatela) | The EUDI pilot is being brought into mObywatel. The current service also offers limited free private-use qualified signing through a choice of providers. | A neutral multi-QTSP adapter is more proportionate than making operation of a QTSP a wallet prerequisite. See the official [qualified-signature service description](https://info.mobywatel.gov.pl/en/uslugi/podpis-kwalifikowany). |
| [France](https://www.interieur.gouv.fr/actualites/communiques-de-presse/france-identite-voyage-avec-vous-lapplication-est-desormais-utilisable-lors-de-lenregistrement-des) | France Identité is scaling through domestic French-airport check-in/boarding, with a Geneva cross-border experiment planned for September 2026. | Add bounded use cases incrementally and measure adoption; do not infer certification from scale. |
| [Austria](https://www.id-austria.gv.at/de/verwenden/eausweise) | eAusweise builds on ID Austria and demonstrates QR/offline licence and selective age-proof experiences. | Reuse national eID onboarding where legally supportable and prioritise selective disclosure/offline verification tests. |

The repository's proposed state-led, vendor-neutral, adapter-oriented approach
is therefore directionally sound. Its insistence on alternative channels,
external QTSP boundaries, issuer/verifier separation and reusable source
connectors is consistent with the comparator pattern. No reviewed comparator
source supports making a project-operated QTSP a prerequisite for a first
wallet release.

## Is the proposed solution optimal?

It is **architecturally defensible but not yet demonstrably optimal**. The
modular boundaries, fail-closed release profiles, evidence-first controls,
external trust-service adapters and separation of binding law from guidance are
good choices. The design also avoids assuming that a pilot, open-source
checkout or test result creates legal qualification.

The main optimisation concern is disproportionate operational complexity for a
first release of roughly 10,000 users. Four Ceph clusters, three separate
three-node Keycloak deployments, around twenty evidence/artifact families and
custom security plugins may be justified later, but the repository contains no
total-cost model, staffing proof, capacity benchmark or bake-off showing that
this is the smallest safe architecture. Before procurement or build:

1. define measurable availability, recovery, throughput, privacy and isolation
   requirements for the active profile;
2. compare a minimal shared-control-plane pilot topology with the proposed
   topology, including failure domains and migration cost;
3. price 24/7 operation, HSM/QTSP, object storage, observability, mobile release,
   certification and incident-response staffing;
4. retain a component only when it satisfies a traced requirement better than
   a simpler managed or shared alternative;
5. preserve clean adapters and data export so the pilot can scale without a
   rewrite.

“Universal unlinkability” should also not be used as an architecture promise.
Use format-, actor- and observer-specific privacy properties with negative
collusion/linkability tests. Similarly, an in-cluster control cannot substitute
for carrier/CDN volumetric protection, and a TEE label cannot substitute for a
certified hardware and key-lifecycle boundary.

## Decisions requiring explicit discussion

Priority order for a controlled restart:

| Priority | Decision | Minimum decision evidence |
|---:|---|---|
| 1 | Bulgarian institutional, legal and controller map | Enacted sources, competent authorities, per-processing RACI, independent legal/DPO review |
| 2 | Release scope and claim vocabulary | Canonical enabled/conditional/disabled matrix; pilot-vs-production-vs-certification claim rules |
| 3 | Real-data privacy gate | DPIA/RoPA/notices, purpose/basis/recipients/retention/transfers, written expiring authority and kill switch |
| 4 | Immutable technical/conformance profile | Exact standards/ARF/Rulebook commits or editions, legal provenance, algorithms and executable tests |
| 5 | Certification and device boundary | Scheme/CAB/TOE, mobile device/OS matrix, WSCA/WSCD/TEE evidence and key-loss/recovery model |
| 6 | Supplier strategy | PID/authentic-source authority, at least two viable QTSP paths or approved exception, CAs, HSM, OOTS and exit plans |
| 7 | Resilience and operational topology | Staging-vs-production objectives, benchmark, threat/cost model, staffing and disaster-recovery exercise |
| 8 | Roadmap and risk ownership | Atomic backlog, dependencies, supplier/store lead times, named owners/triggers and an evidence-based critical path |

## Audit limits and exit criteria

This audit did not and could not perform mobile/source review, dependency and
licence review of the uninitialised submodules, penetration testing, fuzzing,
protocol conformance testing, accessibility testing with assistive technology,
load/chaos/recovery testing, deployment inspection, privacy re-identification
testing, HSM/QTSP/CAB due diligence or a Bulgarian legal opinion.

The repository should report engineering completion only after:

- every current-document obligation is represented by an atomic backlog task;
- all P0 decisions and task-specific blockers are resolved with immutable
  evidence;
- the exact candidate code and dependencies are locally available and reviewed;
- all applicable acceptance, security, privacy, accessibility,
  interoperability, performance and recovery tests pass on that exact commit;
- repository gates pass without mutating the reviewed tree;
- independent technical, legal, DPO and certification/CAB reviews cover their
  respective scopes; and
- the final review remains bound to the exact final commit.

Until then, the accurate status is: **well-developed pre-implementation design,
materially improved by this audit, but implementation, compliance,
certification and production readiness remain unproven**.
