# Onboarding implementation plan

[← Изпълнение и assurance](README.md) ·
[Journeys](../architecture/journeys.md#activation-и-pid-issuance) ·
[Contracts](../architecture/interfaces.md) ·
[Decisions](../governance/decision-register.md) ·
[External integrations](../integrations/README.md)

> **Статус:** executable `PREPARATION_ONLY` delivery plan; не е provider
> selection, accepted national profile, production activation или compliance
> claim
>
> **Scope:** Wallet Unit/account/recovery bootstrap и PID
> proofing/issuance/local activation
>
> **Основен инвариант:** synthetic и real adapters изпълняват едни и същи
> reviewed provider-neutral contracts. Simulator success никога не става
> production assurance evidence и няма runtime mock fallback.

Този plan описва как repository-то преминава от controlled documentation към
детерминистичен synthetic onboarding, provider sandbox и production admission.
Той не преформулира normative requirements и не създава нови stable `WAL-*`,
`SRV-*`, `ACC-*`, `CAP-*`, `CTR-*`, `EXT-*` или `WP-*` identifiers. Когато
delivery текст и controlled catalog се разминават, controlled catalog-ът печели
и plan-ът се коригира.

Текущият R0 lifecycle е `LOCKED`; plan-ът не разрешава autonomous campaign.
До отделно reviewed activation implementation и human authorization са
допустими само preparation tasks според
[`backlog/README.md`](../../backlog/README.md).

## Source-of-truth routing

| Семантика | Каноничен дом | Този plan добавя само |
|---|---|---|
| product obligations и atomic controls | [controlled requirements](../requirements/README.md) | dependency/order за materialisation |
| observable pass/fail behavior | [acceptance criteria](../requirements/acceptance-criteria.md) | scenario grouping и promotion reuse |
| Wallet Unit/PID lifecycle | [journeys](../architecture/journeys.md) | execution stages, не втори state machine |
| protocol/service/device boundaries | [interfaces](../architecture/interfaces.md) | target artefact order и portable suite |
| authority, LoA, device, WIA/KA и recovery choices | [decision register](../governance/decision-register.md) | closure dependencies за Q-04–Q-07/Q-29 |
| external provider ownership/trust/data/outage | [integration dossiers](../integrations/README.md) | общ provider-admission package |
| synthetic oracle/fixtures/simulators/evidence | [PKG-TESTKIT](../components/pkg-testkit.md) | onboarding topology и manifest profile |
| real-data admission | `DAT-001`, Q-14 и `ACC-042` | stage gate, не ново правно основание |

## Target execution model

Onboarding остава два последователни, но семантично независими процеса:

1. **Wallet Unit/account activation:** fresh device key, provider/instance
   mutual authentication, `CTR-043` device evidence, pseudonymous account,
   independent recovery enrollment, WIA/KA и `INSTALLED → OPERATIONAL`.
2. **PID onboarding:** successful LoA High proofing, authoritative-source result,
   current WIA/KA and target-key binding, PID issuance/storage,
   `ACTIVATION_PENDING` и Q-06-approved activation result.

Wallet Unit activation не доказва civil identity. PID proofing не превръща
Wallet Provider account в identity registry. Между proofing, source, wallet key
и issuer transaction се използват opaque, purpose-bound handles; persistent
account↔person graph, PID attributes в `SVC-WP` и reusable source identifiers са
забранени без отделно Q-06/Q-29 решение и controlled contract.

## Delivery gates

| Gate | Резултат | Зависимости | Exit condition |
|---|---|---|---|
| `G0 — semantic freeze` | reviewed flow/bindings, atomic project controls, Q/contract allocation и owner matrix | WP-00; current controlled docs | docs/spec-bridge green; Q-04–Q-07/Q-29 имат owner, review date и minimum output; unresolved choices остават visibly blocked |
| `G1 — synthetic contracts` | candidate schemas, error/state vocabulary, valid/invalid examples, deterministic reference traces и `onboarding-synthetic-v1` profile | G0 | schema/meta/compatibility tests; profile/contract digests; `production_use: PROHIBITED` |
| `G2 — deterministic lab` | versioned semantic oracle, scenario manifests и isolated protocol simulators in `PKG-TESTKIT` | G1; WP-10 build foundation for every executable lab artefact | repeatable positive/negative/replay/outage suite with immutable state trace |
| `G3 — synthetic vertical slice` | Android+iOS + independent self-care → SVC-WP → SVC-PID → synthetic external roles | G2; WP-10 and applicable feature WPs `READY`; `DOR-001`–`DOR-012`; selected Q-04–Q-07/Q-29 decisions accepted; every invoked contract `READY` | both mobile consumers pass deep-link/callback/retry; `CTR-024` lost-unit/recovery path passes independently; no LoA High, certified WSCD or WIA/KA conformance claim |
| `G4 — provider sandbox` | provider-specific profiles/adapters and test tenant | G3; accepted relevant Q-04–Q-07/Q-29 decisions; every invoked contract `READY`; provider package complete | portable suite passes with synthetic sandbox identities plus provider-specific cases |
| `G5 — real-data/pre-production` | approved data processing and real device/provider evidence | G4, Q-14, `ACC-042`, institutional authority | DPIA/roles/retention/incident/support/rollback and independent review accepted |
| `G6 — production admission` | production configuration/artifact contains only approved providers/roots/routes | G5, `DOD-009` and all release gates | startup/admission and SBOM/config checks reject every simulator/test artefact; staged rollout/rollback exercised |

Calendar milestones do not skip a gate. If G0/G1 is incomplete at M1, the
available result remains a WP-00 headless contract/profile/reference-trace
slice; Android/iOS or backend feature code does not become ready merely because
a simulator exists.

## G0 semantic freeze

Before schemas or feature code, WP-00 records:

- Q-04 device/WSCD/API/root/support-matrix owner and minimum evidence;
- Q-05 authentic sources, canonical PID mapping and ambiguity owner;
- Q-06 proofing routes, role of еАвтентикация and exact activation owner;
- Q-07 WIA/KA profile, algorithms, status/reuse/horizon semantics;
- Q-29 account/recovery methods, enrollment/change/loss/high-risk-reset and
  optional account-bound activation confirmation;
- whether holder authentication/recovery is local/platform-mediated,
  `SVC-WP`-owned or an external provider boundary; an external choice requires
  a new controlled `EXT-*` dossier and `CTR-*` before G4 rather than reusing
  `CTR-001`, `CTR-024` or `CTR-043`;
- whether activation remains an operation in `CTR-002` (`SVC-PID` owner) or
  first requires a new controlled contract for `SVC-WP`/external authority;
- whether PID activation uses only a project-owned operation or a distinct
  external activation authority/provider; an external choice requires its own
  controlled `EXT-*` dossier and `CTR-*` before G4;
- atomic child-control owner/test/evidence mappings for every executable slice;
- positive and negative expected binding traces for
  proofing→source→wallet-key→issuance.

`UNASSIGNED`, `UNSCHEDULED`, `PENDING` and `BLOCKED` remain valid visible
outputs. G0 never converts an unresolved institutional choice into an
implementation default.

## G1 contract-first synthetic profile

The target candidate artefacts are:

```text
packages/contracts/wallet-provider/v1/
packages/contracts/pid-issuance/v1/
packages/contracts/device-evidence/v1/
packages/contracts/identity-proofing-result/v1/
packages/contracts/identity-proofing-provider/v1/
packages/contracts/authentic-source/v1/
packages/contracts/identity-matching/v1/   # only when CAP-007 is selected
packages/contracts/holder-selfcare/v1/
packages/policy-model/onboarding/v1/
baseline/test-profiles/onboarding-synthetic-v1.yaml
```

Paths are targets, not evidence that artefacts exist. A synthetic schema can be
reviewed while its production contract remains `BLOCKED`; passing the lab never
marks a decision-gated contract `READY`.

G1 may add data-only scenario manifests and deterministic reference traces under
`packages/testkit/onboarding/`. They define inputs and expected results but
are not an executable oracle, a network mock or evidence that the G2 lab exists.

If Q-29 selects an external holder-authentication/recovery provider, G1 first
registers its dedicated contract and dossier; only then may a target such as
`packages/contracts/holder-authentication/v1/` enter this list. It is not
silently folded into the wallet-provider, self-care or device contract.

### Normalized binding envelope

The shared contract vocabulary contains only fields justified by the controlled
requirements and selected profile. The candidate minimum is:

| Field family | Purpose | Constraint |
|---|---|---|
| transaction | opaque request/idempotency ID and contract/profile digest | unique within the bounded service; not a global subject key |
| authority/profile | provider/source ID, exact version and trust metadata reference | approved allowlist; synthetic IDs are visibly namespaced |
| authorization | purpose, audience, state, nonce, issue/expiry time | exact match and freshness required; replay is terminal/non-success |
| wallet target | opaque Wallet Unit and public-key/key-attestation reference | no hardware serial/user graph; D4 key never crosses |
| proofing subject | opaque provider session/subject reference and method/assurance outcome | no raw document/biometric artefact or reusable cross-provider ID |
| authentic source | canonical record/profile version, provenance and freshness decision | minimum fields; no source dump or natural-key URL |
| result | typed success/non-success, stable reason/remediation code and evidence URI | ambiguous/partial/downgraded never maps to success |
| activation | request/PID/credential/wallet-key binding and idempotent result | only when Q-06 allocates the operation; timeout/outage remains pending |

Provider-specific wire fields terminate in the adapter/profile. `SVC-PID`,
`SVC-WP` and mobile state machines consume the normalized contracts and do not
branch on a provider name.

## G2 deterministic onboarding lab

The reusable, versioned and non-production onboarding lab belongs to
`PKG-TESTKIT`. Its source uses an unversioned domain root; released packages,
images and run manifests carry their exact versions and digests. After the WP-10
build foundation is `READY`, its executable artefacts are materialised together
under:

```text
packages/testkit/onboarding/
  oracle/
  manifests/
  scenarios/
  fixtures/
  simulators/
    device-evidence/
    holder-auth/
    identity-proofing/
    authentic-source/
    pid-activation/
```

A path-level `vN/` is reserved for serialized contract/schema families whose
incompatible major versions must coexist. The onboarding testkit spans several
independently versioned contracts, so a single directory-level `v1/` would be
ambiguous and would obstruct mixed-version compatibility scenarios.

The semantic oracle is a pure evaluator of contract/profile rules, state
transitions and expected results. It exposes no provider endpoint and is not
called by the phone or backend. The protocol simulators are the mock systems
that expose HTTP/OIDC/device/source endpoints consumed by the prototype and by
contract tests. Both are maintained test assets rather than temporary
implementation-process scripts, and neither is production code.

Cross-component composition stays separate under
`integration/onboarding/`: it starts the selected apps, services and simulator
images and runs the end-to-end vertical slice, but owns no oracle or simulator
semantics. The selected synthetic/provider profile is pinned by the run
manifest, not encoded as a version directory. An optional convenience launcher
may live under `scripts/`, provided it remains a thin wrapper around the
versioned testkit.

The implementation follows the selected test stack in the
[technology baseline](../architecture/implementation-technology-stack.md):
JUnit 5/Spring Test/WireMock for service contracts and Playwright/MSW for web/
callback UX. A parallel language/runtime requires an ADR; the plan does not
silently introduce one.

### Scenario manifest

Every scenario pins:

- fixed clock, timezone and random seed;
- scenario-manifest schema version and testkit package/image version plus digest;
- all contract, policy and profile versions plus digests;
- synthetic namespace, provider IDs and trust roots;
- initial Wallet Unit, account/recovery, proofing, issuance and activation phase;
- injected dependency/failure and permitted retry;
- expected ordered state trace and stable result/failure code;
- applicable child requirement controls, ACC IDs and expected evidence files.

### Minimum portable scenarios

| Scenario group | Required outcomes |
|---|---|
| technical happy path | provider/instance mutual auth, independent recovery enrollment, synthetic evidence valid against the candidate `onboarding-synthetic-v1`/`CTR-043` schema, WIA and per-keystore KA precede `OPERATIONAL` |
| bootstrap negatives | missing/device-only recovery, wrong provider/app/key binding, stale device evidence, unsupported profile, partial WIA/KA and user-control failure remain `INSTALLED` |
| duplicate/abandoned bootstrap | retry is idempotent; cancel/abandon/replay creates no second active account/unit and no orphan becomes `OPERATIONAL` |
| proofing positive | for initial issuance and any reissuance profile requiring renewed proofing, the signed/fresh provider result has exact audience/state/nonce/purpose/transaction binding and joins one canonical source result and target wallet key |
| proofing negatives | cancel, expiry, replay, wrong audience/state/nonce/transaction, downgrade, liveness/evidence failure, subject mismatch, ambiguity and remediation-required never issue PID |
| authentic source | exact/provenance-valid result succeeds; partial/stale/ambiguous/schema-drift/outage/tamper fails closed |
| identity matching (conditional) | when `CAP-007` is selected, approved attributes produce exact/no-match/ambiguous without silent merge; otherwise only disabled/gate evidence is emitted |
| issuance idempotency | repeated request/key returns the same bounded result or safe conflict and never creates a second credential event |
| activation | Android/iOS gate usage while pending; exact success lifts it; timeout/outage stays pending; wrong binding/replay fails; retry creates no duplicate event |
| privacy | raw proofing/source payloads, stable subject/account joins and prohibited telemetry never appear in service logs or evidence |
| production exclusion | production profile rejects simulator image/route, `.test` endpoint, synthetic provider/profile ID, test root and synthetic credential before traffic |

The suite covers at minimum `ACC-001`, `ACC-002`, `ACC-016`, `ACC-038`,
`ACC-039`, `ACC-042`, `ACC-055`, `ACC-059`, `CTR-043` and `DOD-009`.
`ACC-054` is required only when `CAP-007` is selected; otherwise the suite
emits disabled/gate evidence rather than a synthetic success claim. `ACC-042`
governs admission of production-like/real personal data;
the independent `DOD-009` verdict governs exclusion of simulators, test roots,
credentials, endpoints and runtime fallback from the production artefact.

## G3 synthetic vertical slice

The vertical slice begins only after WP-10 supplies the reviewed build/runtime
foundation, every applicable feature work package passes the normal
`DOR-001`–`DOR-012`, the selected Q-04–Q-07/Q-29 decisions are accepted and
every invoked contract is `READY`. G1/G2 candidate schemas and simulators do not
satisfy those gates or unlock feature code. Ownership stays:

| Slice | Existing owner |
|---|---|
| Android consumer and deep-link/callback UX | WP-20 |
| iOS consumer and universal-link/callback UX | WP-21 |
| account/recovery confirmation and Wallet Unit activation | WP-30 |
| proofing/source orchestration, PID issuance and selected activation operation | WP-40 |
| independent self-care, lost-unit action and `CTR-024` recovery consumer | WP-80 |
| shared contracts, profiles, oracle and simulators | WP-00 |
| immutable result/evidence review | WP-90; integrated decision in WP-99 |

The `WP-40` integration owner coordinates composition and end-to-end scenarios
under `integration/onboarding/` but does not take ownership of the reusable
oracle/simulators or component code. Consumer changes remain separate commits
owned by their component WP. A green slice is labelled `SYNTHETIC_ONLY` and
does not claim LoA High identification, certified WSCD, conformant WIA/KA or
production provider enforcement.

## Provider integration package

Every selected device platform profile, identity-proofing provider, authentic
source, distinct external PID-activation authority/provider and—if Q-29 chooses
an external boundary—holder-authentication/recovery provider gets a separately
versioned package. Each external holder-auth or PID-activation provider first
requires its own controlled `EXT-*` dossier and `CTR-*`; this checklist cannot
invent that boundary. It is an admission checklist, not an `EXT-*` dossier replacement.

| Package section | Required content |
|---|---|
| authority and RACI | legal/institutional mandate, provider/source owner, project owner, controller/processor/subprocessor roles and approval evidence |
| exact profile | contract/profile/version/digest, supported operations, algorithms, assurance mapping and deliberately unsupported modes |
| transport and trust | endpoints, discovery, authentication/mTLS/OIDC/SAML/JAR/JARM as applicable, signing chains, roots/status/freshness and rotation/rollback |
| test tenant | synthetic-only identities, namespaces, quotas, callback/deep-link allowlists, clocks and provider support contacts |
| field mapping | provider wire fields/errors to normalized contract, required/optional data, provenance and no-copy fields |
| state/failure mapping | success, cancel, expiry, replay, ambiguity, downgrade, outage, retry/idempotency and assisted-remediation behavior |
| data protection | processing inventory, purpose/lawful basis, location/transfers, retention/deletion/hold, access, incident and rights routes |
| operations | SLA/SLO, rate limits, monitoring without payload, incident escalation, maintenance/change notice and key/endpoint rollover |
| evidence | portable-suite result, provider-specific conformance/security/privacy tests, review identities and immutable evidence URIs |
| exit | credential/session disposition, credential/secret revocation, cache deletion, export/transition, rollback and pause-issuance procedure |

Suggested provider-specific target layout after selection:

```text
packages/contracts/<boundary>/profiles/<provider-id>/
adapters/holder-auth/<provider-id>/        # only after the Q-29 external boundary exists
adapters/identity-proofing/<provider-id>/
adapters/authentic-sources/<source-id>/
adapters/pid-activation/<provider-id>/     # only after the Q-06 external boundary exists
integration/onboarding/                    # composition and E2E orchestration only
```

The selected `<profile-id>` and its digest live in the run manifest rather than
creating a version-shaped integration source directory.

The same portable suite from G2 runs against the provider sandbox using
synthetic identities. Provider-specific cases may extend it but cannot remove or
weaken shared cases. Switching providers changes adapter/profile packages, not
the `SVC-PID`, `SVC-WP` or mobile state machines. If a provider cannot implement
the normalized contract without weakening an invariant, the integration stays
blocked and the controlled contract/decision is reviewed first.

## Real-data and production promotion

| Stage | Data and trust | Claim allowed | Promotion evidence |
|---|---|---|---|
| semantic oracle | generated values; no network/provider | schema/state semantics only | deterministic manifest/result |
| isolated simulators | visibly synthetic identities, roots and endpoints | contract-compatible synthetic flow | portable positive/negative suite |
| provider sandbox | provider test tenant with synthetic identities | provider sandbox interoperability only | shared suite plus provider-specific result |
| physical-device pre-production | approved test devices/roots and synthetic or explicitly permitted test persons | exact pre-production profile only | device matrix, key non-export, callback, outage and rollback evidence |
| limited real-data pilot | only after Q-14/`ACC-042` and institutional permission | bounded pilot claim named in the approved profile | DPIA, role/retention map, support/incident and independent review |
| production | exact approved devices/providers/sources/configuration | only the independently evidenced production claim | admission/SBOM/config gates, staged rollout, monitoring, rollback and exit drills |

Real identities never enter fixtures. Provider sandbox access alone is not legal
authority for real data. A successful provider response is not proof of LoA,
source authority or certification until the exact decision/profile/evidence is
accepted.

## Synthetic isolation and release rejection

Synthetic substitution is a build/deployment profile, not a user-visible or
operator-toggleable production mode:

- test trust roots, credentials, provider IDs, tenants and endpoints are
  separately namespaced and never bundled into production configuration;
- simulator images and routes are absent from production deployment manifests
  and production SBOM/config inventory;
- production startup/admission fails on `.test` endpoints, synthetic profile or
  credential markers, test roots and simulator dependencies;
- there is no `mock=true`, hidden debug route or automatic fallback from a real
  provider/source/device failure to a simulator;
- provider outage fails according to the controlled domain state; it never
  manufactures a success or silently changes authority;
- each run uses isolated tenants, fixed seeds and per-run roots; published
  evidence is privacy-minimised and keeps no oracle-only subject labels;
- real production packets, identifiers or payloads are not copied into fixtures
  or defect bundles.

## Evidence and promotion criteria

Each gate emits a content-addressed manifest containing source commit, contract/
profile digests, tool/image digests, scenario set, fixed clock/seed, result
codes, ordered state trace, privacy scan, reviewer and immutable evidence URI.
The evidence label names the exact stage; `SYNTHETIC_ONLY`, `SANDBOX` and
`PRE_PRODUCTION` cannot be promoted by relabelling.

An authorised feature slice may leave `PREPARATION_ONLY` and start G3 only
when:

1. Q-04–Q-07 and Q-29 have accepted decisions for the selected slice;
2. every invoked contract is `READY`, with reviewed artifact and tests;
3. remaining conjunctive parent requirements are decomposed to atomic controls
   with one accountable component, test oracle and evidence target;
4. G2 portable scenarios are deterministic and the applicable feature work
   packages pass `DOR-001`–`DOR-012`.

Promotion beyond the resulting `SYNTHETIC_ONLY` G3 evidence additionally
requires:

1. both mobile consumers pass G3 for the exact contract/profile digests;
2. the selected providers complete their versioned integration packages and G4;
3. Q-14/`ACC-042` and institutional authority explicitly permit the intended
   data/stage;
4. production admission satisfies `DOD-009` and proves simulators, test
   roots/endpoints/credentials and
   fallback paths are absent;
5. independent security, privacy, protocol and operational reviewers accept the
   exact evidence pack.

Failure of any item keeps the dependent feature slice `BLOCKED`; it does not
invalidate useful WP-00 contract/profile, reference-trace or G2 testkit work and
does not invite an ad-hoc provider branch.
