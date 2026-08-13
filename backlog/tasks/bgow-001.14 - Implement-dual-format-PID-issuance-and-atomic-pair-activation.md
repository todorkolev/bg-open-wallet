---
id: BGOW-001.14
title: Implement dual-format PID issuance and atomic pair activation
status: In Progress
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-07-30 20:33'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.10
  - BGOW-001.12
  - BGOW-001.13
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/svc-pid.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-005.md
  - docs/governance/decisions/DEC-006.md
  - docs/governance/decisions/DEC-007.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/pid-provider
  - settings.gradle.kts
  - gradle/libs.versions.toml
  - gradle/verification-metadata.xml
parent_task_id: BGOW-001
type: task
ordinal: 15000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: implement SVC-PID one-authorization dual-format OpenID4VCI issuance, exact DPoP/WIA/KA proof binding, partial compensation and atomic mdoc plus SD-JWT VC pair activation.
requirement_ids: WAL-003; WAL-017; SRV-001–SRV-004; SRV-020–SRV-021; SRV-025–SRV-027
control_ids: SRV-001-C01; SRV-021-C02–C03
acceptance_ids: ACC-001–ACC-003; ACC-011; ACC-013–ACC-014; ACC-016; ACC-019; ACC-033; ACC-039; ACC-041; ACC-046; ACC-053–ACC-055; ACC-059; ACC-063–ACC-064; ACC-066; ACC-070
contract_ids: CTR-002–CTR-004; CTR-010; CTR-026; CTR-029
capability_ids: CAP-006; CAP-008–CAP-009
component_ids: SVC-PID
journey_ids: J-02
risk_ids: R-04–R-05; R-17; R-19; R-21–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 One PAR/code/token authorization covers both exact PID configurations with distinct ordinary and PoA DPoP keys and ordered mdoc then SD-JWT single-format credential subflows
- [ ] #2 Each format uses fresh issuer nonce, fresh nonce-bound single-key KA and exact JOSE proof; wrong endpoint/key/JKT/time/ath/header/body, key reuse, mixed batch or replay rejects, as does a proof bound to another run
- [ ] #3 One authenticated invalid_nonce restarts only the affected three-leg subflow with the same unissued target key; second/other/ambiguous failure applies complete partial compensation
- [ ] #4 Exact two-key receipt atomically activates the pair and predecessor status; pending, cross-run, expired, conflicting or partial activation never exposes one usable credential; retrying the same fresh receipt lifts the gate exactly once and is idempotent, and a retry that lifts it twice or activates a second time fails
- [ ] #5 Issued mdoc credentials satisfy the exact issuerAuth contract: MSO 1.0 with SHA-256 and P-256, absent keyAuthorizations and keyInfo, 32-byte OS-CSPRNG item random, deterministic digest identifiers, tag-24 MSO in ES256 COSE_Sign1, one document-signer leaf directly under the synthetic IACA and a non-stale document-signer CRL with nextUpdate at most 24 hours; MSO signed and validFrom are the one authenticated document-signer key-version activation timestamp shared by every credential under that version, validUntil equals the minimum of validFrom plus 30 days, environment teardown, DS notAfter and IACA notAfter, expectedUpdate is absent, and in-run document-signer replacement rejects while compromise or expiry fails closed
- [ ] #6 Both PID configuration identifiers, scopes, docType and vct, claim names, types and clear-policy and status bindings round-trip from one canonical record
<!-- AC:END -->

## Authorities and scope, settled before dispatch

**Scope is `services/pid-provider` only.** If the attempt believes it needs a
path outside it, stop and say so rather than widen the diff.

**Enumerate before implementing.** This task has six criteria across two
protocols, a compensation model, an atomic activation and a byte-level credential
contract. Before writing code, enumerate and put in the report: every endpoint
in the authorisation and issuance flow; every rejection case criterion 2 names;
every state the pair can be in and which transitions are permitted; and every
field of the mdoc issuerAuth contract in criterion 5 with the canonical source
for each. Attempts on this campaign that skipped enumeration spent their rounds
discovering one missed field at a time.

**Criterion 5 is where the mdoc contract is established, and nothing else
establishes it.** The Implementation Notes record that the G2 semantic lab leaves
five CTR-002 identities undecided — `CTR002.MDOC_MSO_SIGNED_VALID_FROM_EQUAL`,
`CTR002.MDOC_MSO_VALID_UNTIL_EXACT_MINIMUM`,
`CTR002.MDOC_MSO_EXPECTED_UPDATE_ABSENT`, `CTR002.MDOC_MSO_ACTIVATION_NOT_UTC_DAY`
and `CTR002.MDOC_MSO_ACTIVATION_NOT_ISSUANCE_TIME` — because their subject sits
inside a CBOR credential and the lab carries no decoder. The property must be
verified at the producer that creates the bytes. Prove each by decoding the
issued credential with a real CBOR/COSE decoder, never by asserting the value the
encoder was handed.

**The authorities that determine the answers:**

- `docs/components/svc-pid.md:64` (CTR-002) — one authorisation and token
  transaction with two ordered exact Nonce → nonce-bound fresh single-key KA →
  Credential subflows under the same valid one-process WIA. One authenticated
  `invalid_nonce` restarts **only** the affected subflow with the same
  still-unissued key and a new nonce, KA and proof, and never repeats PAR, Token
  or the other format. A second `invalid_nonce`, an expired WIA or access token,
  insufficient time, a mixed or reused key, KA or proof, or any other or
  ambiguous failure rejects and compensates any partial pair. Wrong pair order,
  digest, thumbprint or challenge, partial activation, replay, timeout, pending
  or idempotency conflict rejects success or leaves the whole pair pending.
- `docs/components/svc-pid.md:46` (CAP-SVC-PID-003) — the ordinary successor stays
  pending while the predecessor remains unchanged; activation then **atomically**
  commits successor active, the predecessor both-format invalid status outbox, and
  the opaque lineage and receipt. Lost-unit replacement invalidates the
  predecessor before new issuance and permits no overlap.
- `docs/components/svc-pid.md:53` (ELM-SVC-PID-001) — the single permitted
  authenticated `invalid_nonce` restart is scoped only to the affected subflow.
- `docs/components/svc-pid.md:57` (ELM-SVC-PID-005) — the lifecycle worker commits
  one atomic both-format status outbox and does **not** publish a list or
  snapshot head itself.
- `docs/governance/decisions/DEC-005.md`, `DEC-006.md` and `DEC-007.md` are cited
  by this task; read them and state in the report what each fixes for this
  implementation.

**The rules this campaign has paid for, restated as requirements.** No security
decision may rest on a value the caller asserts. The oracle must not import from
the implementation and must never supply the answer it is checking — a helper
that takes an expected value as a parameter and reports it as proof is banned.
Every canonical literal a test asserts is read at test time from `docs/` or
`baseline/`. No byte array crosses an API boundary without a defensive copy in
both directions. No state-mutating method commits state until every fallible step
has succeeded, and a guard must cover every path that can reach the state, not
only the paths under discussion.

## Blockers resolved after attempt 1

Attempt 1 produced no candidate and reported two blockers rather than widening
scope or inventing a security-sensitive route. Both were correct to raise, and
both are settled here.

**Scope widened by three paths.** `SVC-PID` is not registered in
`settings.gradle.kts`, and the verification runner builds only registered
projects, so the module cannot build without it. Canon names no CBOR or COSE
library for this component — `docs/architecture/implementation-technology-stack.md:439`
names the EUDI trust manager for SVC-VAL's mdoc *validation*, not for issuance —
so the mdoc encoder needs a dependency that must be pinned through
`gradle/libs.versions.toml` and `gradle/verification-metadata.xml`, as
BGOW-001.58 made legitimate. All three are declared now.

**The activation route is a stated decision, not a canon literal.**
`baseline/test-profiles/onboarding-synthetic-v1.yaml:1255-1266` closes
`endpoint_templates` over metadata, JWKS, PAR, authorization, token and the two
nonce and credential pairs, with no activation route, while
`docs/architecture/implementation-technology-stack.md:1713` states that SVC-PID
"owns `CTR-002` request-/credential-/wallet-key-bound activation". So activation
belongs to the wallet-facing `CTR-002` exchange and its payload, binding and
behaviour are fixed, but its URI is not.

The attempt must therefore choose one URI consistent with the established
`/openid4vci/{run_id}/…` shape, use it consistently, and record the choice
explicitly in its report as a decision canon does not fix — exactly as
BGOW-001.10 had to justify the PostgreSQL driver coordinate. The neighbouring
`alternate_HOST_PATH_QUERY_FRAGMENT_PORT_OR_REDIRECT: PROHIBITED` governs how the
enumerated templates are instantiated by a caller; it does not forbid the
component from serving the activation route canon requires it to own. Do not
advertise the route in issuer metadata, whose advertised set canon does fix.

**The CBOR and COSE library choice is likewise a stated decision.** Canon pins no
coordinate, so the attempt must name the one it selects, justify it, and pin it
with verification metadata. State it in the report rather than leaving it to be
discovered in review.

## Faults from review 1

Review 1 of candidate `f4d5e56e` confirmed the hardest part. Real CBOR and COSE
decoding established all five undecided CTR-002 identities and the remaining MSO
properties, and independently breaking each made its exact named test fail. All
eleven rejection inputs returned distinct reasons. The ordinary invalid-nonce
first retry, reversed activation proof order, cross-run proof, expired receipt
retry, pending gate and second-lift rejection all held, and the thirteen
committed regressions were shown load-bearing. Both decisions canon leaves open
were judged sound: the activation route is used consistently and is absent from
issuer metadata, and the `cose-java:1.1.0`, `cbor:4.0.1` and `numbers:1.4.3`
closure is checksum-pinned and resolves in the sealed offline build. Six faults
block, and the first five share one cause — the component is a library with an
invented surface rather than the service canon specifies.

**1. BLOCKING — it is not a runnable service and its HTTP contract is invented.**
`build.gradle.kts:1` applies only `base`; there is no application entry point, and
`:svc-pid:bootRun` reports `task 'bootRun' not found`. Only direct Kotlin calls
can be exercised. `Api.kt:16`, `:82` and `:105` accept invented JSON DTOs —
including JSON PAR and token bodies, a `configurations` list and a single `proof`
— instead of the canonical form fields, WIA headers, authorization redirect
parameters, `credential_configuration_id` and `proofs.jwt[]` that CTR-002 fixes.
Canon sets the technology at
`docs/architecture/implementation-technology-stack.md:1713`: Spring WebFlux,
R2DBC and PostgreSQL.

**2. BLOCKING — WIA and KA verification are reduced, and the one-process WIA rule
is absent.** `PidIssuanceService.kt:265` accepts a WIA carrying only header
`{alg,typ}` and payload `{cnf,exp,run_id,sub}`; a minimal hand-made WIA was
accepted, and the same exact WIA was then reused across two issuance processes.
The canonical `x5c`, issuer, audience, time, status and profile claims and
one-process admission are all missing. KA verification is reduced the same way at
`:291`.

**3. BLOCKING — exact KA and proof reuse is misclassified and leaves a partial
pair.** Issuing MDOC and then reusing its exact KA and proof for SD-JWT with a
fresh DPoP returned `INVALID_NONCE` and left state `READY_TO_ISSUE` with a
partial `[MDOC]` pair. The used-nonce check at `:154` runs before the key-reuse
check at `:157`. It must return the distinct reuse rejection and then compensate
completely, since criterion 3 permits the restart only for a genuine
`invalid_nonce`.

**4. BLOCKING — activation idempotency is not bound to the issuance transaction.**
`:193` returns a prior result after comparing only a proof-list digest, before
validating the transaction, payload or issuance binding. Submitting transaction
A's exact proofs and key against a different pending transaction B returned A's
successful receipt.

**5. BLOCKING — issuance and activation state are neither durable nor connected to
the schema.** Transactions, status, receipts, nonces and used keys are in-memory
maps at `:74`. After activating a pair, a fresh service instance with the same run
and signer material could not find it. `V1__pid_provider.sql:8` already defines
saga, status-outbox and receipt tables that no path uses.

**6. BLOCKING — the oracle can agree with the producer while both disagree with
canon.** `BaselineOracle` at `PidProviderTest.kt:66` reads only selected fields,
while the activation domain is hardcoded separately at `:412`. Changing
`pid.activation_payload_domain` in the baseline left the full suite passing. Every
canonical value the implementation depends on must be read from the authority at
test time; prove it by changing any one of them and requiring the suite to fail.

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Spring WebFlux/R2DBC PID provider with PAR/token/nonce/credential and activation endpoints, canonical claim/format encoders, DPoP and WIA/KA validators, durable idempotency/compensation and pair state. Add protocol vectors, crash/replay/nonce tests, dossiers, migrations and Docker verification.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-14-attempt-3
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check

Link recorded from the G2 semantic lab. The lab leaves exactly five semantic rule identities undecided, all on CTR-002 and all about mdoc MSO validity: CTR002.MDOC_MSO_SIGNED_VALID_FROM_EQUAL, CTR002.MDOC_MSO_VALID_UNTIL_EXACT_MINIMUM, CTR002.MDOC_MSO_EXPECTED_UPDATE_ABSENT, CTR002.MDOC_MSO_ACTIVATION_NOT_UTC_DAY and CTR002.MDOC_MSO_ACTIVATION_NOT_ISSUANCE_TIME. Their subject sits inside a CBOR credential and the lab carries no decoder, so each is emitted typed with its identifier and rationale and never as a pass, with the exact set pinned by a gate so a row entering or leaving it fails loudly.

The substance those five encode is this task's acceptance criterion on mdoc issuerAuth, and this is where it is proven: the property is verified at the producer that creates the bytes rather than at an oracle that would have to reparse them. None of the seven classes the G2 criterion names is semantic-layer, so the lab's coverage is not reduced by leaving them undecided - but the contract must hold, and nothing else in the profile establishes it.

Whoever implements this task should treat those five as the specific properties the mdoc criterion has to demonstrate, and should not assume the semantic lab covers them.
<!-- SECTION:NOTES:END -->
