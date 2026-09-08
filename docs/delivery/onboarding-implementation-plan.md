# Onboarding implementation plan

[← Изпълнение и assurance](README.md) ·
[Journeys](../architecture/journeys.md#activation-и-pid-issuance) ·
[Contracts](../architecture/interfaces.md) ·
[Decisions](../governance/decision-register.md) ·
[External integrations](../integrations/README.md)

> **Статус:** `AUTHORIZED_SYNTHETIC_IMPLEMENTATION` чрез `DEC-003` за `SYNTHETIC_E2E_V1` и `DEC-030`/scoped decisions за `SYNTHETIC_FULL_V1`; разрешава
> WP-00/WP-10 и, след G1/G2/DOR, G3 production-shaped feature implementation.
> Не е provider selection, national profile, production activation или
> compliance claim.
>
> **Scope:** Wallet Unit/account/recovery bootstrap и PID
> proofing/issuance/local activation, плюс exact `SYNTHETIC_FULL_V1` extensions по Run 2 overlay section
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

Техническият scope вече е разрешен; repository campaign се активира само при
изрична user команда за започване на имплементацията и следва
[`backlog/README.md`](../../backlog/README.md). Самият този document change не
стартира worker-и и не заобикаля task/contract/review gates.

## Source-of-truth routing

| Семантика | Каноничен дом | Този plan добавя само |
|---|---|---|
| product obligations и atomic controls | [controlled requirements](../requirements/README.md) | dependency/order за materialisation |
| observable pass/fail behavior | [acceptance criteria](../requirements/acceptance-criteria.md) | scenario grouping и promotion reuse |
| Wallet Unit/PID lifecycle | [journeys](../architecture/journeys.md) | execution stages, не втори state machine |
| protocol/service/device boundaries | [interfaces](../architecture/interfaces.md) | target artefact order и portable suite |
| source/use cases/authority, LoA, device, WIA/KA, RP и recovery choices | [decision register](../governance/decision-register.md) | accepted technical decisions и separate G4–G6 promotion dependencies |
| external provider ownership/trust/data/outage | [integration dossiers](../integrations/README.md) | общ provider-admission package |
| synthetic oracle/fixtures/simulators/evidence | [PKG-TESTKIT](../components/pkg-testkit.md) | onboarding topology и manifest profile |
| real-data admission | `DAT-001`, Q-14 и `ACC-042` | stage gate, не ново правно основание |

## Target execution model

Onboarding остава два последователни, но семантично независими процеса:

1. **Wallet Unit/account activation:** fresh device key, provider/instance
   mutual authentication, `CTR-043` device evidence, pseudonymous account,
   independent recovery enrollment, keystore/user-control verification,
   authorization of future attestation capability and `INSTALLED → OPERATIONAL`.
   Activation issues no credential-flow WIA/KA; those are created only inside a
   later issuer-nonce-bound issuance process.
2. **PID onboarding:** successful profile-specific proofing and authoritative-
   source result, current WIA/KA and target-key binding, PID issuance/storage,
   `ACTIVATION_PENDING` и atomic `DEC-006` pair activation by `SVC-PID` through
   `CTR-002`: two target-key proofs over the ordered pair and one pair receipt.
3. **Derived-age pool and presentation:** after active pair, SVC-PID gives the
   wallet one privacy-safe five-minute predicate grant; the wallet presents it
   to SVC-ATTEST for exactly 30 single-use PoA mdocs. Online identity uses the
   exact same-device OpenID4VP/HAIP lane, while proximity age check uses the
   exact wallet-owned QR/BLE ISO lane and crash-safe local consumption.

В active synthetic overlay proofing/source резултатите са visibly
`SYNTHETIC_ONLY` и не доказват LoA High или Bulgarian source authority. Същите
state/binding/failure contracts приемат real provider profile едва след G4/G5.

Wallet Unit activation не доказва civil identity. PID proofing не превръща
Wallet Provider account в identity registry. Между proofing, source, wallet key
и issuer transaction се използват opaque, purpose-bound handles; persistent
account↔person graph, PID attributes в `SVC-WP` и reusable source identifiers са
забранени. Всяко бъдещо предложение за такова свързване изисква нов
Q-06/Q-29 review и controlled contract; то не е unresolved choice в active
profile.

## Delivery gates

| Gate | Резултат | Зависимости | Exit condition |
|---|---|---|---|
| `G0 — semantic freeze` | reviewed flow/bindings, atomic project controls, Q/contract allocation и owner matrix | WP-00; accepted DEC-002–010/014/015/017/021/023/028/029 | docs/spec-bridge green; exact implementation choices са приети, а open G4–G6 dependencies са visibly excluded/triggered |
| `G1 — synthetic contracts` | reviewed schemas, error/state vocabulary, valid/invalid examples, deterministic reference traces и adopted `onboarding-synthetic-v1` projection | G0 | schema/meta/compatibility tests; profile/contract digests; all invoked contracts satisfy their readiness inputs; `production_use: PROHIBITED` |
| `G2 — deterministic semantic lab` | versioned semantic oracle, deterministic non-security fixtures, OS-CSPRNG runtime security material, scenario manifests и isolated protocol simulators in `PKG-TESTKIT` | G1; WP-10 build foundation for every executable lab artefact | repeatable semantic positive/negative/replay/outage suite with immutable state trace and uniqueness/entropy-shape checks without recorded security seed |
| `G3 — synthetic vertical slice` | Android+iOS + independent self-care → SVC-WP → SVC-PID → synthetic external roles → registered synthetic RP presentation/validation | G2; WP-10 and applicable feature WPs `READY`; `DOR-001`–`DOR-012`; all invoked accepted decisions/profiles; every invoked contract `READY` | both mobile consumers pass activation/issuance/presentation/callback/retry; `CTR-024` loss/replacement passes independently; no LoA High, certified WSCD or conformance claim |
| `G4 — provider sandbox` | provider-specific profiles/adapters and test tenant | G3; current Q-04–Q-07/Q-29 technical decisions plus accepted provider-specific admission changes where required; every invoked contract `READY`; provider package complete | portable suite passes with synthetic sandbox identities plus provider-specific cases |
| `G5 — real-data/pre-production` | approved data processing and real device/provider evidence | G4; new Q-01/Q-03/Q-14 decision explicitly changing `real_data` to `YES`; Q-16/Q-25; `ACC-042`; written authority | DPIA/roles/bases/retention/transfers/incident/support/rollback and independent review accepted |
| `G6 — production admission` | production configuration/artifact contains only approved providers/roots/routes | G5, `DOD-009` and all release gates | startup/admission and SBOM/config checks reject every simulator/test artefact; staged rollout/rollback exercised |

Calendar milestones do not skip a gate. If G0/G1 is incomplete at M1, the
available result remains a WP-00 headless contract/profile/reference-trace
slice; Android/iOS or backend feature code does not become ready merely because
a simulator exists.

## G0 semantic freeze

Before executable schemas or feature code, WP-00 reads the accepted choices
from the immutable current canonical snapshot (`DEC-002`–`DEC-010`, `DEC-014`,
`DEC-015`, `DEC-017`, `DEC-021`, `DEC-023`, `DEC-028` and `DEC-029`; `SYNTHETIC_FULL_V1` additionally applies `DEC-013`, `DEC-022`, `DEC-026`, `DEC-027` and `DEC-030`) and materialises them
only as executable schemas, locks, vectors and tests in implementation paths,
including:

- Q-04 device/WSCD/API/root/support-matrix owner and minimum evidence;
- Q-05 authentic sources, canonical PID mapping and ambiguity owner;
- Q-06 active `synthetic-proofing-v1`, `SVC-PID` activation ownership through
  `CTR-002`, exact 5-minute/256-bit challenge, 1/2/4-second bounded retry and
  binding/failure semantics; еАвтентикация and real LoA route stay outside the
  active overlay until provider admission;
- Q-07 WIA/KA profile, algorithms, status/reuse/horizon semantics;
- exact TS3 WIA/KA `typ`, `x5c` and claim shapes; WP signing ES256, PID/AP
  verification ES256/384/512; synthetic `iso_18045_high` values are fixture-only;
- inherited `SYNTHETIC_E2E_V1` PID OpenID4VCI wallet-initiated auth-code path: PKCE S256, PAR, fresh P-256
  DPoP/`cnf.jkt`/nonce retry, same WIA at PAR/token, fresh per-request Client
  Attestation PoP with RFC8414-AS-issuer audience, `jwt`+`attestation` advertised
  and `jwt` active; offer same/cross-device supported but unused, while
  PID pre-authorized/general refresh/deferred remain disabled in both overlays; the separate `SYNTHETIC_FULL_V1` generic domain uses `synthetic-generic-attestation-v1` immediate/deferred≤15m/batch-of-two/reissue with fresh keys and separate catalogue/status state under `DEC-022`;
- exact `pid_mdoc_v1`/`pid_sd_jwt_vc_v1` wire claims/types/status and
  tag-24-MSO/DS/IACA/CRL issuerAuth, including RP/DS CRL `nextUpdate`≤24h;
- Q-29 random opaque account, exact independent WebAuthn enrollment/change/loss
  and high-risk-reset ceremony; `SYNTHETIC_E2E_V1` has one operational unit, while `SYNTHETIC_FULL_V1` `DEC-013` permits at most two independently activated units with fresh keys and separate lifecycle, no primary/cloning/SVC-WUS;
  terminal one-for-one replacement and anti-enumeration/rate limits apply in both, with no account-bound PID activation
  confirmation;
- holder authentication/recovery is internal to `SVC-WP` through existing
  `CTR-001`/`CTR-024`; active code has no external holder-auth provider route;
- PID activation remains a project-owned `SVC-PID` operation in `CTR-002`;
  active code has no `SVC-WP` confirmation or external activation-authority
  route;
- activation scope is the whole ordered PID pair: separate proofs by both
  target keys bind exact wire digests/thumbprints and yield one receipt; no
  format can become usable independently;
- PoA derivation has two non-substitutable contracts: wallet↔SVC-PID `CTR-002`
  requests/returns the one-time ES256 grant with same-binding idempotency, then
  wallet→SVC-ATTEST `CTR-026` presents/consumes it for the 30-item batch. Grant
  carries only `age_over_18=true` plus opaque substitution/replay bindings,
  never DOB, exact age, PID/source/person/account identifier; SVC-ATTEST does
  no direct source lookup. Both grant messages and both batch messages use the
  exact fixed-size `bgow-pad-v1` cover-transport profile;
- PoA local lifecycle is `AVAILABLE→RESERVED→CONSUMING→CONSUMED`, commits
  `CONSUMING` before first response byte, consumes every post-byte/ambiguous/
  crash outcome and releases only a pre-consuming failure/denial;
- inherited `SYNTHETIC_E2E_V1` online HAIP A128/A256 advertisement with wallet A256→A128 preference,
  DCQL AKI/JAR/x509_hash/fresh response key/same-session follow-up and no issuer-
  metadata image rendering; exact proximity four-key roles and wallet final
  `SessionData status=20` containing encrypted `DeviceResponse status=0`; `SYNTHETIC_FULL_V1` adds exact synthetic-browser-intermediary-v1, `DEC-026` proximity W2W with two KVM emulators and the separate `AgeAtLeast18V1` proof lane, without real actor/platform/conformance claims;
- exact 16 384-entry type-separated 1-/2-bit status lists, zlib/decoys/random-
  unused indices/no reuse/multiple-list 75% rollover, TTL-vs-exp distinction and
  teardown invalidation/mapping deletion/non-identity tombstone lifecycle for inherited WIA/KA/PID/PoA; `SYNTHETIC_FULL_V1` additionally applies type-separated generic/PSP/provider status, preserving the original signed internal PSP status and each domain's exact policy;
- any future external holder-auth or PID-activation boundary requires a new
  controlled `EXT-*` dossier, `CTR-*` and Q-06/Q-29 review before G4; it cannot
  be improvised by reusing `CTR-001`, `CTR-002`, `CTR-024` or `CTR-043`;
- atomic child-control owner/test/evidence mappings for every executable slice;
- positive and negative expected binding traces for
  proofing→source→wallet-key→issuance.

`UNASSIGNED`, `PENDING` и `BLOCKED` остават валидни за promotion dependencies
и за артефакти, които още не са materialised. G0 никога не превръща unresolved
institutional choice в implementation default; exact overlay просто го държи
извън synthetic execution path.

## G1 contract-first synthetic profile

G1 candidate-ът материализира exhaustive registry
`contract_binding.g1_contract_artifacts` от machine profile-а, не само
onboarding subset. Всеки `CTR-001`–`CTR-044` присъства точно веднъж. `READY`
означава reviewed schema/model/example/portable contract test за active
boundary; `DISABLED_GATE` допуска само schema/model и negative no-route
fixture/stub, без capability implementation, process, endpoint или state in SYNTHETIC_E2E_V1. FULL admitted branches require their separate G1 positive/negative artefacts and effective READY; they do not inherit this parent no-route disposition.

| Contract | Exact G1 artefact | Intended SYNTHETIC_E2E_V1 execution disposition |
|---|---|---|
| `CTR-001` | `packages/contracts/wallet-provider/v1/` | `READY` |
| `CTR-002` | `packages/contracts/pid-issuance/v1/` | `READY` |
| `CTR-003` | `packages/contracts/authentic-source/v1/` | `READY` |
| `CTR-004` | `packages/contracts/identity-proofing-result/v1/` | `READY` |
| `CTR-005` | `packages/contracts/rp-registry/v1/` | `READY` |
| `CTR-006` | `packages/contracts/rp-access-ca/v1/` | `READY` |
| `CTR-007` | `packages/contracts/rp-registration-ca/v1/` | `DISABLED_GATE` |
| `CTR-008` | `packages/contracts/presentation/v1/` | `READY` |
| `CTR-009` | `packages/contracts/trust/v1/` | `READY` |
| `CTR-010` | `packages/contracts/status/v1/` | `READY` |
| `CTR-011` | `packages/contracts/validation/v1/` | `READY` |
| `CTR-012` | `packages/contracts/qualified-signature/v1/` | `DISABLED_GATE` |
| `CTR-013` | `packages/contracts/transparency/v1/` | `READY` |
| `CTR-014` | `packages/contracts/witness/v1/` | `READY` |
| `CTR-015` | `packages/contracts/notification/v1/` | `READY` |
| `CTR-016` | `packages/contracts/support/v1/` | `READY` |
| `CTR-017` | `packages/contracts/data-protection-reporting/v1/` | `READY` |
| `CTR-018` | `packages/contracts/meta/v1/` | `READY` |
| `CTR-019` | `packages/policy-model/onboarding/v1/` | `READY` |
| `CTR-020` | `packages/testkit/control-plans/synthetic-e2e-v1.json` | `READY` |
| `CTR-021` | `packages/contracts/platform/v1/` | `READY` |
| `CTR-022` | `packages/contracts/regulatory-incident-notification/v1/` | `READY` |
| `CTR-023` | `packages/contracts/data-erasure/v1/` | `READY` |
| `CTR-024` | `packages/contracts/holder-selfcare/v1/` | `READY` |
| `CTR-025` | `packages/contracts/wallet-unit-service/v1/` | `DISABLED_GATE` |
| `CTR-026` | `packages/contracts/attestation-issuance/v1/` | `READY` |
| `CTR-027` | `packages/contracts/verifier/v1/` | `READY` |
| `CTR-028` | `packages/contracts/verifier-validation/v1/` | `READY` |
| `CTR-029` | `packages/contracts/identity-proofing-provider/v1/` | `READY` |
| `CTR-030` | `packages/contracts/provider-notification/v1/` | `DISABLED_GATE` |
| `CTR-031` | `packages/contracts/catalogue/v1/` | `DISABLED_GATE` |
| `CTR-032` | `packages/contracts/identity-matching/v1/` | `DISABLED_GATE` |
| `CTR-033` | `packages/contracts/payment-sca/v1/` | `DISABLED_GATE` |
| `CTR-034` | `packages/contracts/incident-orchestration/v1/` | `READY` |
| `CTR-035` | `packages/contracts/iam/v1/` | `READY` |
| `CTR-036` | `packages/contracts/key-management/v1/` | `READY` |
| `CTR-037` | `packages/contracts/observability/v1/` | `READY` |
| `CTR-038` | `packages/contracts/evidence/v1/` | `READY` |
| `CTR-039` | `packages/contracts/external-attestation-issuer/v1/` | `DISABLED_GATE` |
| `CTR-040` | `packages/contracts/provider-registry/v1/` | `DISABLED_GATE` |
| `CTR-041` | `packages/contracts/qualified-preservation/v1/` | `DISABLED_GATE` |
| `CTR-042` | `packages/policy-model/data-rights/v1/` | `READY` |
| `CTR-043` | `packages/contracts/device-evidence/v1/` | `READY` |
| `CTR-044` | `packages/contracts/synthetic-signing-ca/v1/` | `READY` |

G1 добавя и двата aggregate manifests за exact selected overlay:
`packages/contracts/evidence/implementation-control-plan/v1/`,
`packages/contracts/readiness/contract-readiness/v1/`; parent `SYNTHETIC_E2E_V1` exact instances са
`packages/contracts/readiness/synthetic-e2e-v1.json` и
`packages/testkit/control-plans/synthetic-e2e-v1.json`. Registry path/disposition
drift или липсващ/duplicate CTR е documentation/preflight failure. `SYNTHETIC_FULL_V1` материализира отделни profile/digest-bound instances под същите readiness/control-plan roots за своя delta и positive/negative tests; не reuse-ва E2E no-route result като FULL readiness.

`baseline/test-profiles/onboarding-synthetic-v1.yaml` и `baseline/test-profiles/synthetic-full-v1.yaml` са read-only source inputs,
не campaign output. Target paths сами по себе си не доказват, че artefacts
съществуват. A synthetic schema can be reviewed while its production contract
remains `BLOCKED`; passing the lab never marks a decision-gated contract
`READY`.

G1 may add data-only scenario manifests and deterministic reference traces under
`packages/testkit/onboarding/`. They define inputs and expected results but
are not an executable oracle, a network mock or evidence that the G2 lab exists.
The control-plan instance performs a bijective join over every applicable
canonical atomic child and binds its exact traceability-row/snapshot digest,
concrete component, ACC IDs, executable oracle and expected evidence. Missing
canonical decomposition is a specification blocker; G1 never invents a child
only in the generated manifest.
The contract-readiness instance uses `contracts[]` to cover every
`CTR-001`–`CTR-044` exactly once, bind the canonical row/snapshot and reviewed
artifact/profile/compatibility/test evidence plus `required_reviewer_role`, and
permit a task-declared invoked contract only with
`execution_disposition=READY`. Separate
`external_standard_dispositions[]` entries cover every standard referenced by
the selected profile/active contracts exactly once, bind sorted impacted CTRs,
checksum/status, exact project-profile digest, reason, required evidence and
`required_reviewer_role`, and never reuse a contract status. Candidate `READY`
becomes effective only after the later fresh review `PASS` bound to exact G1 C
and the evidence-bearing G1 `Done` task commit; C does not self-report that
future verdict. `SPEC_FROZEN`
identifies an unresolved execution option/schema/
decomposition or missing executable input; `DISABLED_GATE` entries remain
executable exclusions. `PROMOTION_BLOCKED` identifies external compatibility,
production or conformity evidence that is deliberately outside the accepted
synthetic contract. G2/G3 may invoke only `READY` contracts, but a `READY`
project-only contract may coexist with a separate standard entry
`implementation_disposition=LOCKED_PROJECT_PROFILE` and
`promotion_disposition=PROMOTION_BLOCKED` when the machine profile exhaustively
fixes the wire and rejects every conformity claim. ISO 18013-5 uses that split:
the exact accepted QR/BLE synthetic contract is implementable, while its
controlled licensed artefact and independent clause/compatibility review remain
mandatory before promotion. Disabled ISO 18013-7 is
`DISABLED_GATE + NOT_APPLICABLE` with exact no-route evidence and is not a G1/G2
source dependency.

`DEC-029` избира independent WebAuthn holder authentication/recovery за
active profile. G1 materialises enrollment/bootstrap fields under existing
`CTR-001` in `packages/contracts/wallet-provider/v1/` and self-care/loss/
replacement ceremonies under existing `CTR-024` in
`packages/contracts/holder-selfcare/v1/`; no unregistered third contract is
invented. Бъдещ external provider изисква new controlled contract/profile
change, но не блокира текущия WebAuthn path.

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
| atomic PID-pair activation | profile/issuance/activation IDs, 256-bit challenge, ordered mdoc-CBOR/SD-JWT-compact SHA-256 digests and RFC7638 target-key thumbprints | wallet signs the exact `BGOW_PID_PAIR_ACTIVATION_V1` payload with each target key; `SVC-PID` returns one pair receipt only after both proofs. Timeout/unknown/outage leaves the whole pair `PENDING`; same binding is idempotent, conflict rejects |
| PoA predicate grant | one-time `jti`, profile/request/run, random one-time `derivation_reference` as base64url/no-padding of exactly 16 OS-CSPRNG octets, WIA/KA and ordered 30-key-set digests, `age_over_18=true`; source-profile snapshot digest is prohibited | ES256, audience SVC-ATTEST, TTL5m, payload≤15m/no-backup and replay state≤24h; SVC-PID keeps source evidence protected-internal bound to `jti`/request/reference, while DOB/exact age/PID/source/person/account identifiers and SVC-ATTEST reference/source lookup are prohibited |

Тези два project-defined реда не оставят encoding design за G1. Те използват
exact `bgow-project-wire-v1`: RFC 8785 JCS UTF-8/no BOM и compact embedded JWS
с JCS protected header от `alg`, exact `kid`, exact `typ`. PID-pair и PoA
target-key-set aggregates са named-domain JCS objects; credential/WIA/KA/CSR
raw inputs са точно посочените wire bytes; всеки SHA-256 output е 64 lowercase
hex без prefix. Pair receipt включва ordered digests на двата target-key compact
proof JWS-а. Grant-ът има domain claim и purpose key. G1 само materialise-ва
schemas/vectors и трябва да отхвърля non-canonical encoding, extra member,
wrong input/order/domain/key/type и high-S — няма избор на друг container или
digest encoding.

Provider-specific wire fields terminate in the adapter/profile. `SVC-PID`,
`SVC-WP` and mobile state machines consume the normalized contracts and do not
branch on a provider name.

## G2 deterministic semantic onboarding lab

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

- fixed injectable clock and timezone;
- an optional fixed seed scoped only to non-security persona/content fixtures;
  runtime keys, salts, nonces, challenges, identifiers, certificate serials,
  mdoc random and status indices use unseeded/unrecorded OS CSPRNG and expose
  only uniqueness/entropy-shape verdicts;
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
| technical happy path | provider/instance mutual auth, independent recovery enrollment, synthetic evidence valid against `onboarding-synthetic-v1`/`CTR-043`, keystore/user-control verification and attestation-capability authorization precede `OPERATIONAL`; activation proves no credential-flow WIA/KA was issued. Later issuance-process fixtures prove exact TS3 WIA/KA wire claims/chains/algorithms, target-issuer-nonce binding and 15-minute one-use/status policy; `iso_18045_high` produces no certification verdict |
| bootstrap negatives | missing/device-only recovery, wrong provider/app/key binding, stale device evidence, unsupported profile, attempted activation-time WIA/KA pre-issuance or user-control failure remain `INSTALLED` |
| duplicate/abandoned bootstrap | `SYNTHETIC_E2E_V1` retry is idempotent; cancel/abandon/replay creates no second active account/unit. `SYNTHETIC_FULL_V1` `DEC-013` permits at most two units only through distinct fresh activations/keys; duplicate/cancel/replay cannot create another unit or bypass that quota, and no orphan becomes `OPERATIONAL` in either overlay |
| proofing positive | for initial issuance and any reissuance profile requiring renewed proofing, the signed/fresh provider result has exact audience/state/nonce/purpose/transaction binding and joins one canonical source result and target wallet key |
| proofing negatives | cancel, expiry, replay, wrong audience/state/nonce/transaction, downgrade, liveness/evidence failure, subject mismatch, ambiguity and remediation-required never issue PID |
| authentic source | exact/provenance-valid result succeeds; partial/stale/ambiguous/schema-drift/outage/tamper fails closed |
| identity matching (SYNTHETIC_E2E_V1 no-route; FULL DEC-030) | FULL generated country-pair inputs produce MATCH/NO_MATCH/AMBIGUOUS/INSUFFICIENT with provenance; only exact MATCH continues issuance, no manual result/merge, raw≤15m/replay≤24h/no backup. SYNTHETIC_E2E_V1 emits only disabled/gate evidence; real matching authority remains promotion-gated |
| OpenID4VCI transport/proof | PID PKCE/PAR/fresh-transaction DPoP, nonce retry, same WIA at PAR/token and fresh Client Attestation PoP per HTTP request validate exact `typ`/claims/audience/challenge errors. Both proof types advertise but active JWT path is used. Each ordered PID format uses the same still-valid one-process WIA and exact nonce→fresh nonce-bound single-key KA→Credential Endpoint subflow; the proof header/body and four-member `crv,kty,x,y` JWK membership are exact. One `invalid_nonce` restarts only that affected three-leg subflow with replacement KA/proof, never PAR/token/other format; second/expiry applies partial compensation. PoA performs Nonce Endpoint first, then fresh WIA+30-key KA whose required nonce equals the fresh `c_nonce`, token rotation, grant and one standard Credential Endpoint request with no separate batch endpoint. Its sole `proofs.jwt` is signed by `attested_keys[0]`; protected header exact `alg,typ,jwk,key_attestation` with `jwk=attested_keys[0]` as the exact four-member `crv,kty,x,y` public object and no `alg,use,key_ops,kid`, body exact `aud,iat,nonce`, KA/proof nonce equal, and top-level/separate KA rejects. In `SYNTHETIC_E2E_V1`, same/cross-device offers parse and initiate correctly but are not used in the active happy path; pre-authorized/general refresh/deferred/mixed-format batch reject. The inherited PID/PoA lane preserves these restrictions in `SYNTHETIC_FULL_V1`; its separate `synthetic-generic-attestation-v1` domain under `DEC-022` tests immediate issuance, deferred≤15m, batch of two with fresh keys, display/delete/reissue and separate catalogue/status/key state, without real issuer authority |
| PID wire/issuerAuth | exact mdoc/SD-JWT configuration IDs, scopes, docType/vct, claim names/types/clear-policy and status bindings round-trip from one canonical record. Mdoc MSO `signed=validFrom=authenticated DS-version activation timestamp`, tag24/digest IDs/random/device key, one-leaf DS/direct IACA/x5c and fresh CRL validate; DS replacement in-run and every mutation/stale CRL reject |
| PID issuance idempotency | ordered mdoc then SD-JWT requests use one still-valid one-process WIA but distinct target keys and exact per-format nonce→fresh nonce-bound single-key KA→Credential Endpoint subflows. Each sole JWT proof has exact `alg,typ,jwk,key_attestation` header, exact `aud,iat,nonce` body, exact four-member `crv,kty,x,y` JWK equal to `attested_keys[0]` and matching KA/proof nonce. One `invalid_nonce` restarts only that affected subflow with new nonce/replacement KA/proof; PAR/token/other format are untouched. Second nonce error, expiry or failure terminates and compensates any partial first credential before a wholly new authorization. Repeated same binding returns the same bounded result; conflicts and mixed order/batch/key reuse reject |
| atomic pair activation | Android/iOS gate both formats while pending; two exact target-key proofs bind profile, exact 16-octet base64url run ID, request/challenge/kind/predecessor and ordered wire digests/thumbprints. Receipt binds same run/proofs/disposition/outbox, `activated_at` and exact +24h expiry and lifts only exact pending pair/run. Fresh same receipt is idempotent; expired is historical-only/no gate lift. Cross-run/one proof/format/nonpending/different pair/conflict rejects; timeout/outage/ambiguity stays pending |
| PoA privacy-safe issuance | active pair yields one five-minute PID grant through wallet to SVC-ATTEST with only `age_over_18=true` and opaque digests; DOB/exact age/PID/source/person/account identifiers/direct source lookup are absent. Fresh nonce precedes one WIA/nonce-bound KA over exactly 30 fresh keys; one standard Credential Endpoint response returns exactly 30 credentials/status indices in KA order. Before release exact upstream refs + ordered 30 PoA refs are durably registered; no identity/credential/derivation ref. False/unknown ends terminal non-enrolled after four normal legs with fixed padded HTTP 200 typed `PREDICATE_NOT_SATISFIED` and no grant/reference; atomic family revocation, idempotent SVC-WP-owned WIA/all-KA cleanup receipt and wallet key/token deletion precede the stored response/schedule disable. Re-enrollment is all-fresh explicit authorization; no dummy/fake pool. Wrong/replayed grant/nonce/proof/cardinality/schema or partial/conflicting association/result rejects |
| PoA crash-safe use and fixed replenishment | concurrency permits one `AVAILABLE→RESERVED`; `CONSUMING` is durable before first byte; post-byte/ambiguous/crash consumes, only pre-consuming denial/failure releases. Initial bootstrap is once after PID activation; daily fixed epoch uses independent persisted `0..86399` offset/journal. Release-bound NONCE/WP/PID/PID/ATTEST/STATUS endpoints have exact authorities/paths/22-char run segment, including standard `/openid4vci/{run_id}/credential`. Each service exchange opens a new dedicated non-coalesced TLS1.3 connection with one HTTP/2 stream then closes: admitted-true initial=5; daily=6 with STATUS at +120s. Ordered body pairs are 16 384/16 384, 65 536/65 536, 65 536/32 768, 16 384/16 384, 65 536/1 048 576 and 32 768/32 768; HPACK literal-never-indexed/no-Huffman/table-zero, no compression, exact headers, DATA 16 384 except final and response 5000–5100ms. Nonce/WIA/token/grant recover at UTC-minute slots; retirement alone at UTC-five-minute slots. Token Endpoint rejects expired WIA/KA and committed-token replay ends at earliest first request+24h/teardown/pre-rotation refresh absolute expiry/`WIA.exp`/`KA.exp`. A committed credential body has at most the first next UTC-minute replay slot while access token, KA, `c_nonce` and proof (`iat+60s`) remain valid and nonce state is unused or identical-digest committed; later/expired/different binding fails run and invalidates committed-unclaimed credentials, with no recovery endpoint or 24h credential replay. One authenticated precommit `invalid_nonce` permits one all-fresh five-leg restart after durable server/client cleanup, outside 5/6; second/other/ambiguous protocol error, old material or insufficient 150s initial/300s daily window fails closed. Initial gates are 150/120/90/60/30s before nonce/WIA/token/grant/credential; daily 300/270/240/210/180s plus 30s before retirement. Stage all 30 then sole-active/prior-draining cutover; at +120s fixed all-30 retirement, old keys only after terminal leases/durable status. Low watermark/presentation/reconnect cause no send/catch-up |
| online HAIP | `SYNTHETIC_E2E_V1` exact `vp_token`/`direct_post.jwt`, DCQL AKI, JAR-by-reference, `x509_hash`, ECDH-ES P-256, verifier A128/A256 advertisement and wallet A256→A128 preference pass with fresh request/response key and same-session follow-up. A128 fallback succeeds; unlisted algorithms/remote mdoc/cross-device/DC API and issuer-metadata image fetch/render reject. `SYNTHETIC_FULL_V1` additionally tests exact `synthetic-browser-intermediary-v1` browser/DC-API, combined minimal PID+membership and named-intermediary flows with separate actor/request/origin/audience/nonce binding, encrypted forwarding only and no intermediary persistence/outbox/retry; remote mdoc and metadata-image fetch/render stay disabled in both. Its separate `AgeAtLeast18V1` proof lane verifies the pinned circuit but unresolved holder/status remains `INDETERMINATE`/`NON_PRODUCTION`, never business-RP success; real actor authority remains promotion-gated |
| ISO proximity | `SYNTHETIC_E2E_V1` RP lane: wallet displays QR and acts BLE peripheral/server; reader is central/client. Four key purposes remain distinct. ReaderAuth/DeviceSignature/transcript/item/status/CRL checks pass only for one `age_over_18` request with no retention; wallet final status20 wraps encrypted DeviceResponse status0. Wrong roles/key reuse/extra request/reader termination/transport/network/downgrade reject. `SYNTHETIC_FULL_V1` keeps that RP lane and adds only `DEC-026` proximity W2W between two actual SDK 37 x86_64 KVM emulators: offer/subset and explicit user approval, run-allowlisted P-256 ReaderAuth plus independently refreshed signed unit status, no WIA/KA disclosure, restart-safe 5/hour–20/day–50/week quotas and local type-specific history. Real/generic W2W and physical RF/TS9 conformance remain promotion-gated |
| status lifecycle/privacy | For inherited `SYNTHETIC_E2E_V1` WIA/KA/PID/PoA, each 16 384-entry type-separated list has exact 4 096 reserved decoys/12 288 allocatable; one-bit decoys=4 096 code1, PID=2 048 code1+2 048 code2; CSPRNG unused-only CAS and rollover exactly at assignment 9 216. JOSE header is exact RFC8785 `{alg,kid,typ,x5c}`, `typ=statuslist+jwt`, one leaf/root omitted, no unprotected/extra/remote key. Numeric `ttl=900` schedules refresh while exact `exp=iat+2678400` is the 31-day hard age; LOW/ELEVATED 24h/1h presentation freshness is independent. Producer `CURRENT`, time-valid fresh retired verifier and atomic PID snapshot/list cache apply. WIA/KA invalid/missed≤24h cascades all associated PoA in same outbox. Teardown invalidates all and retains only required non-identity history through the final +31d horizon. `SYNTHETIC_FULL_V1` additionally tests exact type-separated generic/PSP/provider namespace/key/status policies with internal synthetic peers, original signed PSP status and no cross-domain status substitution, external-source fetch or presentation-triggered phone-home |
| privacy | In both `SYNTHETIC_E2E_V1` and `SYNTHETIC_FULL_V1`, raw proofing/source payloads and stable subject/account joins never appear in logs/evidence. Online PID explicitly records disclosed-value/credential residual without extra handle; PoA exposes only boolean plus shared signer/coarsened cohort. Mobile diagnostics stay local≤24h/end-test with zero endpoints/uploads/manual export/remote support/analytics/crash/third-party SDK/stable install ID; inherited E2E domain state purges≤24h/no backup subject to status tombstones, while FULL-only state follows its exact DEC/profile retention, including the DEC-026 encrypted timestamp-only quota ledger≤7d/teardown; logs/audit/evidence obey 30d/180d. E2E permits only its user-authorized encrypted local-history export, with migration no-route; FULL `DEC-027` additionally tests synthetic-ts10-migration-v1 encrypted `transactionLog`, metadata/reissue default and explicit non-device-bound full-transfer choice, fresh destination activation/keys and no private-key/factor export, central history sync or plaintext residue |
| release publication/recovery/rollback | every exact-24h manifest sequence has a ≤4MiB digest-addressed bundle with parsed Rekor C2SP origin/tree/root under distinct current P-256 type0x02 key and 2-of-3 full UTF-8 timestamped witness lines under distinct-domain Ed25519/`CKM_EDDSA` type0x04 keys, all separate from paired project JWS keys. Exact names/IDs/versions and `issued≤integrated≤witnessed≤expires` inside key/run intervals pass; durable quorum≤15m and fetchable manifest+bundle precede atomic head CAS. Tuple XOR/KILLED apply; rollback uses earliest genesis/artifact-changing tuple origin and original bundle, never later heartbeat. Full transitive closure is byte-identical/retrievable until the later of teardown+31d and last referencing expiry, and deletes only with no current-head/rollback reference; release D0 history is indefinite |
| synthetic run horizon | verified bootstrap authenticates immutable `generated_at<run_start<expires_at`, preparation gap≤15m and duration strictly >24h≤30d from run start. Initial generation has only `CURRENT`/zero `NEXT` plus immutable sequence-zero RP-registry/PID-status/trusted-time bytes effective at run start and unavailable before it. Bootstrap at generated time binds their digests; its signer retires durably before run start, then trust successor stages as sole `NEXT`. Initial trust projection is signed/issued exactly at run start with `CURRENT+NEXT`; missed deadlines recreate the run without backdating. Cutover is exactly +24h with non-zero successor interval. Local extension rejects; early shutdown blocks issuance without rewriting signed horizons or fabricating cutover |
| device-signing cutover | fresh handle/CSR/leaf stages nonselectably; new operations block and predecessor operations terminalize≤120s. Ambiguity aborts, destroys staged key and orphan-revokes. Otherwise local atomic successor selection/predecessor terminal/revocation outbox leaves exactly one handle; old key destroys before successor use. Testkit CRL≤15m gates completion. Until fresh CRL only prior unexpired cache may validate old leaf; then current authoritative B-B validation is `INVALID_REVOKED`, without inferred pre-revocation time. Crash recovery is predecessor-only or successor-only |
| PoA durable ambiguity recovery | `CTR-026` binds profile/run/grant-jti/key digest/exact 30 keys, persists prepared bytes, commits status association, then atomically commits receipt/credentials/response/grant consumption. Credential Endpoint rejects expired access token/KA/`c_nonce`/proof. Same committed body replays exact bytes at most at the first next UTC-minute slot while all remain valid (proof `iat+60s`) and nonce is unused or identical-digest committed; conflict/later/expiry returns fixed terminal, fails run, blocks presentation and invalidates committed-unclaimed, with no recovery endpoint or 24h credential replay. Retirement ambiguity separately retries original body+byte-identical response over one dedicated connection at each UTC 5m slot; recovery connections neither add to nor replace normal exact 5/6 counts. Retirement binding/bytes may remain internally through confirmation+24h, but HTTP retry/replay is only pre-teardown; at/after teardown fixed terminal-gone performs no mutation. Retirement confirmation blocks presentation/all later generations; no partial/duplicate/stacked prior/early delete |
| final status tombstone | status root+WIA/KA/PID/PoA leaves and trust/time verification keys are exact-valid run-start→teardown+31d/max61d. At exact teardown SVC-STATUS/SVC-TRUST freeze and prepare/fetch all all-invalid final lists with decoys unchanged, final PID snapshot and final trusted-time anchor, all with exact teardown issue time and teardown+31d expiry; one final trust projection binds every digest. Only after all bytes are durable/fetchable does one CAS from the exact trust predecessor commit the all-or-none public set. Stored bytes replay only; custody seals until final expiry then destroys. Post-final successor/status mutation/sign/allocation/issuance/reactivation/non-identical republication rejects. Partial/missed exact-second publication fails without backdating. Early shutdown deletes identity state but maintains the anonymous plane to the original horizon |
| release-verification trust capsule | every manifest sequence binds one pre-signature immutable content-addressed RFC8785 JCS capsule≤1MiB in both manifest and transparency bundle. It contains only exact bootstrap JWS and external caller-pinned bootstrap-signer SPKI digest, initial projection, required-head sequence/digest/compact JWS, release key IDs and `created_at`. Intervening trust projections are separate immutable content-addressed compact-JWS objects≤262 144 bytes, fetched backward by `previous_digest` and verified forward from sequence zero. Capsule/history D0 bytes are indefinite; missing/gapped/forked/key/time-invalid history rejects |
| post-run release-history archive | strictly before teardown, manager atomically exports outside Compose the complete D0 manifest/transparency/capsule/projection and retained release-object closure, then verifies a second full read. Exact JCS index≤16MiB has only exact fields, ≤10 000 sorted unique release rows and ≤1 000 000 sorted unique SHA-256 object digests per release; exact bytes are regular content-addressed files only at `sha256/xx/rest` under existing caps. A separate caller-held profile/release/manifest/bootstrap-SPKI/capsule anchor supplies trust; archive/delivery does not. Links/devices/aliases/unreferenced/rewritten/oversize/partial content and mutable alias/delete/overwrite reject. Fresh-copy verification from an isolated verifier without access to run private keys, dynamic DNS/TLS routes or the control plane is mandatory and does not wait for the separate 31-day listener/key-destruction horizon; failure blocks completion. Valid D0 archive is indefinite and separate from non-referenced 31-day tombstones |
| portable conformance | mandatory project-owned `CAP-055` positive/negative/malformed/replay/downgrade/version-skew suite passes `ACC-036` for Android/iOS/server implementations and records suite/profile/implementation digests. External OpenID/independent ISO/certification suites remain separate promotion evidence and cannot change project PASS into an interoperability/certification claim |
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
`DOR-001`–`DOR-012`, all selected decisions are accepted and every invoked
contract is `READY`. `DEC-003` authorizes the exact `SYNTHETIC_E2E_V1` outcome and `DEC-030`/scoped decisions the `SYNTHETIC_FULL_V1` delta, but G1/G2
candidate schemas or a simulator alone do not satisfy those gates. Ownership stays:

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

Every selected production device platform profile, identity-proofing provider
and authentic source gets a separately versioned package. The active profile has
no external PID-activation or holder-authentication/recovery boundary:
`SVC-PID` owns activation through `CTR-002`, while `SVC-WP` owns WebAuthn through
`CTR-001`/`CTR-024`. A future proposal for either external boundary first needs
a new Q-06/Q-29 review plus its own controlled `EXT-*` dossier and `CTR-*`;
this checklist cannot invent it. It is an admission checklist, not an `EXT-*`
dossier replacement.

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
adapters/holder-auth/<provider-id>/        # only after a new Q-29 review creates the external boundary
adapters/identity-proofing/<provider-id>/
adapters/authentic-sources/<source-id>/
adapters/pid-activation/<provider-id>/     # only after a new Q-06 review creates the external boundary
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
- each run uses isolated tenants, an optional reproducible seed scoped
  exclusively to non-security fixtures, and per-run roots; all runtime security material comes independently
  from unseeded/unrecorded OS CSPRNG, and published evidence is privacy-minimised
  and keeps neither security seeds nor oracle-only subject labels;
- real production packets, identifiers or payloads are not copied into fixtures
  or defect bundles.

## Evidence and promotion criteria

Each gate emits a content-addressed manifest containing source commit, contract/
profile digests, tool/image digests, scenario set, fixed injectable clock,
optional non-security fixture seed and OS-CSPRNG uniqueness/entropy-shape
verdict, result codes, ordered state trace, privacy scan, reviewer and immutable
evidence URI. Runtime security seed recording/replay is prohibited.
The evidence label names the exact stage; `SYNTHETIC_ONLY`, `SANDBOX` and
`PRE_PRODUCTION` cannot be promoted by relabelling.

An authorised feature slice may start G3 only when:

1. all Q/DEC dependencies invoked by the slice are accepted for
   the exact selected `SYNTHETIC_E2E_V1` or `SYNTHETIC_FULL_V1` overlay; open real-authority promotion-only questions are absent from its runtime;
2. every invoked contract is `READY`, with reviewed artifact and tests;
3. remaining conjunctive parent requirements are decomposed to atomic controls
   with one accountable component, test oracle and evidence target;
4. G2 portable scenarios are deterministic and the applicable feature work
   packages pass `DOR-001`–`DOR-012`.

Promotion beyond the resulting `SYNTHETIC_ONLY` G3 evidence additionally
requires:

1. both mobile consumers pass G3 for the exact contract/profile digests;
2. the selected providers complete their versioned integration packages and G4;
3. a new Q-14 decision changes the current explicit `real_data: NO`, and
   Q-01/Q-03/Q-16/Q-25 plus `ACC-042` and written authority permit the intended
   data/stage;
4. production admission satisfies `DOD-009` and proves simulators, test
   roots/endpoints/credentials and
   fallback paths are absent;
5. independent security, privacy, protocol and operational reviewers accept the
   exact evidence pack.

Failure of any item keeps the dependent feature slice `BLOCKED`; it does not
invalidate useful WP-00 contract/profile, reference-trace or G2 testkit work and
does not invite an ad-hoc provider branch.

Ако по време на G1–G3 implementation или review открие необходима промяна в
canonical requirement, interface text, decision, source pin, machine profile
или traceability mapping, candidate-ът не я включва. Manager-ът спира
засегнатия dispatch, записва exact blocker и чака отделна human-controlled,
reviewed canonical промяна. След интегрирането ѝ G0/G1 planning и целият
remaining dependency graph се оценяват отново спрямо новия current snapshot;
старите generated locks и G2 evidence не се приемат автоматично.

## SYNTHETIC_FULL_V1 — Run 2 overlay

[`DEC-030`](../governance/decisions/DEC-030.md) и
[synthetic-full-v1 delta](../../baseline/test-profiles/synthetic-full-v1.yaml)
разширяват engineering scope, без да променят parent onboarding YAML или
`DEC-003`. Първо се materialise-ват overlay composition, новите scoped
decisions и contract/schema/negative fixtures; после pinned toolchain,
KVM emulator, Keycloak/registrar, demo DNS/TLS, mailbox и WebAuthn enrollment.
`SVC-PREG`/общият `SVC-CATALOG`/`ADP-PROVIDER-NOTIF` и operator portal
предхождат зависимите J-14/J-18/UI slices. J-09/J-11/J-12/J-15/J-17/J-19/J-24
са FULL-only extensions; J-25/J-26 са отложени по DEC-030.

G1/G2 и DOR остават необходими за invoked contracts. Scoped FULL readiness
не наследява E2E negative no-route disposition за изрично включените branches;
проверява се срещу новия profile и текущия interface register. G4–G6 остават
отделни provider, real-data и production gates. Това планиране не стартира
имплементация без отделно owner указание.

Completion прилага [FULL quality gates](quality-gates.md): human demo AC и
one automated smoke per task, hermetic build, unit/integration и web axe. UI
задачите не чакат DSSE chains, qualification locks, MobSF или evidence index.
Android KVM SDK 37 x86_64 emulator е приет qualification/run-context input;
iOS е core + web rendering без native/platform claim. Final review е internal
fresh native review на exact candidate, `synthetic engineering only`; E2E
external institutional keyholder/RC/INDEX/FINAL chain не блокира FULL финала
и никой Run 1 missing result не се преименува на PASS.

Tier B планирането следва [FULL contracts](../architecture/synthetic-full-v1.md):
source/SDK/Keycloak locks → common catalogue/provider/portal/mailbox → mobile
UI/emulator → J-09/J-11/J-12/J-14/J-15/J-17/J-19/J-24. G1 материализира exact
contract/circuit/transcript bytes преди feature build. J-25/J-26 са отложени
по `DEC-030`; липсващ native iOS или external interop evidence остава честно
неизпълнен, а internal final review прилага само FULL scope.
