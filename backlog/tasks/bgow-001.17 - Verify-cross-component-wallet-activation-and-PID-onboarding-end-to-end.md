---
id: BGOW-001.17
title: Verify cross-component wallet activation and PID onboarding end to end
status: Done
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-08-26 10:25'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.11
  - BGOW-001.15
  - BGOW-001.29
  - BGOW-001.32
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/delivery/onboarding-implementation-plan.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - integration/onboarding
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 18000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: integrate both mobile-neutral client fixtures through Wallet Provider, proofing, source and PID services for activation, initial issuance, atomic activation and reissuance fault matrices.
requirement_ids: WAL-001–WAL-003; WAL-017; SRV-001–SRV-005; SRV-020; SRV-026–SRV-027
acceptance_ids: ACC-001–ACC-002; ACC-008; ACC-016; ACC-038–ACC-039; ACC-042; ACC-053–ACC-055; ACC-059
contract_ids: CTR-001–CTR-004; CTR-010; CTR-025; CTR-029; CTR-031–CTR-032; CTR-043
journey_ids: J-01–J-02; J-07; J-19; J-21
risk_ids: R-03–R-05; R-14; R-17; R-22; R-24–R-25; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Portable clients complete activation, proofing/source, ordered dual-format PID issuance, atomic activation and ordinary/lost-unit reissuance against real component services
- [x] #2 Fault matrix covers cancellation, replay, mismatch, ambiguity, wrong WIA/KA/nonce/DPoP/callback, partial issuer failure, crash and exact idempotent recovery
- [x] #3 Matching, catalogue, WUS and real-provider attempts reject before external egress or durable state and only reserved generated data appears in stores/logs/evidence
- [x] #4 All component images run in the isolated Docker topology with no mock fallback and emit digest-bound integration results
- [x] #5 The end-to-end activation run proves mutual Wallet Instance and Wallet Provider authentication and produces an explicit SYNTHETIC_ONLY non-LoA-High outcome before the unit becomes OPERATIONAL; one-sided authentication, a missing outcome, or any LoA-High claim fails
- [x] #6 Before PID activation each portable client displays the issuer, credential type, exact attributes and expiry, and confirmation and cancellation are proved against those exact issued values; a missing or differing displayed value, or activation without the review step, fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Attempt 1 FAILED review — real-code traversal OK, but most ACs asserted not proved

Candidate `59cf8a19` established the RIGHT scaffold and the reviewer confirmed by external-scratch
mutation: production traversal of real `WalletProviderService` + `PidIssuanceService` reddens on a
WP/PID guard break; enum completeness (`FailureReason.entries`) reddens on an unprobed added value;
the topology manifest digest-binds the real compose bytes and its controls redden; the full sealed
gate is green. **Keep the scaffold, module wiring, topology manifest and the completeness oracles.**

### BLOCKING findings (independent review) — the ACs must be PROVED, not asserted
1. **AC#6 oracle is self-referential.** `Canon.canonicalClaims` (Canon.kt:67) seeds BOTH the fed
   `CanonicalPidRecord` (PidFlow.kt:389) AND the expected display value, so mutating the literal
   moves both sides and stays green. Also `ReviewScreen.from()` (PidFlow.kt:419) HARDCODES issuer
   and types instead of decoding them from the issued credential. Fix: decouple fed-input from the
   expected oracle; anchor the yaml-pinned subset to `onboarding-synthetic-v1.yaml` read at test
   time; decode issuer/type FROM the issued credential and compare to independent canon.
2. **AC#2 fault matrix is not valid-except-the-property / over-claims.** No dedicated wrong-WIA or
   wrong-KA probe though the PROOF line claims them; `WRONG_BODY` calls `view("unknown-issuance")`
   (not a malformed body); the callback probe supplies BOTH `{}` and a zero MAC (multi-fault);
   `SIGNER_UNAVAILABLE` changes the version AND supplies three empty arrays (multi-fault); "crash"
   flags throw BEFORE the commit (Support.kt:270/306) so no post-commit ambiguity/partial
   persistence is tested and the real PID restart support is unused. Fix: one single-fault probe per
   named fault, each valid except the property under test; add real wrong-WIA/wrong-KA; make
   crash/recovery a real post-commit cut + restart proving idempotent recovery.
3. **AC#1 does not drive the portable client fixtures.** Drive the committed
   `packages/testkit/onboarding/fixtures/onboarding-personas-v1.json` personas as the mobile-neutral
   clients through the activation+issuance journey.
4. **AC#3 is not proved.** It only checks method-name absence + WUS repo counts + `Canon` strings.
   Actually attempt matching/catalogue/real-provider boundary rejections and prove they reject
   BEFORE egress/durable state; instrument that no external egress occurs; scan the ACTUAL persisted
   store + emitted logs + evidence for only-reserved (`SYN`/synthetic) data.
5. **AC#5 mutual auth is one-sided and the SYNTHETIC_ONLY outcome is not a production condition.**
   Prove BOTH directions of WI<->WP authentication as production paths; couple the explicit
   SYNTHETIC_ONLY non-LoA-High outcome to the real activation path BEFORE `OPERATIONAL`; the
   "missing outcome" probe must remove the OUTCOME (not `assurance_claim`).
6. **AC#4 (manager ruling): the in-process + committed-digest-bound-manifest approach is CORRECT**
   and matches the accepted `.09` control-plane precedent — the sealed workload runs `--network none`
   with the Docker socket PROHIBITED (`baseline/test-profiles/onboarding-synthetic-v1.yaml`), so
   containers cannot be started inside the gate; the actual orchestrated run is a later runner's job.
   Strengthen AC#4 only by making the module emit an explicit digest-bound integration-results
   artifact and keep the no-mock-fallback absence proofs. Do NOT try to start containers.

Keep the oracle-completeness bar (independent literals + set-equality, every reason exercised) and
the two-part negative bar for every guard.

## Attempt 2 FAILED on two focused proof defects (5 of 6 finding-areas now PROVED)

Candidate `e137b46a` (528 assertions) fixed nearly everything and the reviewer confirmed by
external mutation: AC#3 persistence scan reddens on an injected non-reserved value; AC#4 compose-byte
AND results-artifact controls redden; AC#5 admission gate reddens when relaxed; AC#6 BOTH fed and
expected mutations redden (oracle no longer self-referential); the wrong-KA and post-commit
same-store recovery probes bite; reason-completeness bites. Keep all of it.

### Two BLOCKING findings remain
1. **foreign-authority WIA probe is intercepted by the wrong guard (AC#2 + AC#5).**
   `foreignResignedWia` (PidFlow.kt:437) re-signs the ORIGINAL header (keeping the trusted `x5c`)
   with a random key, so rejection is a signature/x5c mismatch, not a foreign authority. Proof:
   removing `certificate.verify(walletAuthority)` from svc-pid left the probe GREEN. Fix: build a
   full FOREIGN chain with the existing `leafChain(now, "foreign")` helper (root=null -> fresh
   foreign root+leaf), put the FOREIGN leaf in the `x5c`, and sign the JWS with the FOREIGN leaf key
   — so the JWS verifies against its cert but `certificate.verify(walletAuthority)` fails. Then
   removing that production guard MUST redden the probe. Fix the `foreign-authority-WIA` PROOF claim.
2. **AC#1 persona initial-phase gates are not driven.** Mutating persona02
   `UNIT_REGISTERED`->`UNIT_UNREGISTERED` stayed green: the harness builds a fresh greenfield fixture
   for every persona and ignores the six declared `initial_*_phase` values, so
   `six_initial_phase_gates=honored` (OnboardingTest.kt:267) overclaims. Fix: actually drive each
   persona per its declared phases (or assert the flow state against them) so mutating any persona
   phase reddens — persona01 greenfield full journey, persona02 already-registered, persona03
   proofing-verified/issuance-authorized. Prove the two-part bar: mutate a persona phase -> reddens.

Everything else PASSED (scope clean, gate green). These are the last two proof gaps.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Create black-box Docker orchestration and portable client drivers over the implemented services. Run complete happy and fault paths with network/database/process cuts, inspect state/outbox/log/evidence invariants, and assert all disabled boundaries have zero call/state.
<!-- SECTION:PLAN:END -->



## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-17-attempt-3
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 3
Assigned base: 59d882c929f642132885a51bd25d8ba205efa8c2
Candidate commit: af345c86f64532a3df518a642111335203167080
Reviewed candidate: af345c86f64532a3df518a642111335203167080
Review verdict: PASS
Verification result: PASS
Integration commit: af345c86f64532a3df518a642111335203167080
<!-- SECTION:SUMMARY:END -->
