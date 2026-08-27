---
id: BGOW-001.18
title: Verify Proof-of-Age issuance and replenishment end to end
status: Done
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-08-27 05:15'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.16
  - BGOW-001.17
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/components/pkg-testkit.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - integration/attestation
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 19000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: exercise initial and daily 30-item Proof-of-Age issuance sagas, no-grant branch, transport cover, recovery, retirement and lifecycle cascade against the real component services.
requirement_ids: WAL-016; WAL-034; WAL-036; SRV-020–SRV-021
control_ids: SRV-021-C01–C08
acceptance_ids: ACC-003; ACC-030; ACC-039; ACC-042–ACC-043; ACC-046; ACC-053–ACC-054
contract_ids: CTR-002; CTR-010; CTR-026; CTR-031–CTR-032; CTR-039
journey_ids: J-14
risk_ids: R-03–R-04; R-17; R-19; R-22; R-24–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Initial and daily admitted-true epochs issue exactly 30 credentials with exact 5/6 connection shapes, all padding/timing/proof bindings and no presentation-triggered refill
- [x] #2 False/unknown stops after grant leg four, returns fixed typed no-grant, destroys sensitive family/pool state and cannot create dummy credentials or a privacy oracle
- [x] #3 Every documented connection/commit/crash cut point, invalid_nonce restart, UTC retry gate, status association, generation cutover and all-30 retirement is deterministic and at most once
- [x] #4 Generic, real, catalogue, matching and qualification paths have zero calls/queues/state and the suite emits only digest plus typed outcome evidence
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Attempt 1 BLOCKED — real upstream KA-array production defect (must fix svc-pid + svc-attest first)

The worker correctly refused to fabricate: the real WP->PID->attest chain cannot pass at this base.
Verified by the manager:
- `svc-wp` emits the KA `key_storage`/`user_authentication` as one-element ARRAYS
  (`["iso_18045_high"]`, WalletProviderService.kt:427), which the baseline REQUIRES
  (`onboarding-synthetic-v1.yaml` synthetic_wire_assurance_values:
  `json_shape: EACH_IS_A_NON_EMPTY_ARRAY_WITH_EXACTLY_ONE_STRING_MEMBER`, `scalar...: REJECT`).
- But `svc-pid` `verifyKaProfile` (PidIssuanceService.kt:1084) and `svc-attest`
  (AttestationService.kt:251) read them with scalar `.asString()`, which THROWS on an ArrayNode.
  So the real WP-emitted KA is unconsumable by both PID (credential path .14 AND PoA path .15) and
  attest (.16).
- BGOW-001.17 MASKED this by driving a re-signed SCALAR `normalizedKa` (PidFlow.kt normalizeKaStatus)
  instead of the real WP array-KA, so its "against real component services" KA claim was not honest.

Remediation order (blocking this task): fix the two consumer sites to read one-element arrays and
reject scalar/empty/extra/reordered (per the baseline), fix their unit tests to drive the REAL
array-shaped KA, reopen BGOW-001.17 to remove the normalizeKaStatus workaround, THEN resume this
task driving the real WP->PID->attest chain. Do not re-introduce a scalar-KA workaround here.

## Attempt 2 BLOCKED — coupled WIA status-index defect (same class), fix under .75

The real PoA chain now runs (KA-array + KA-index fixed by .75) but exposed that the WIA status index
is ALSO CSPRNG-allocated (baseline `wia_status_index: ...CSPRNG_CAS_ALLOCATOR`): the real WP issues a
WIA at index 16, but PID `verifyWia`->`verifyStatus` still pins the fixed `wiaStatusIndex` (7), so
`refreshPoa` rejects the real WIA WRONG_BODY. .75 relaxed only the KA. Fix = one line in svc-pid
(WIA caller uses the same `0 until statusAllocatableCardinality` range), handled by reopening the
leaf task .75 (no cascade). Resume this task after .75 attempt 4 integrates; drive the real chain.

## Attempt 3 BLOCKED — PID<->attest PoA grant/token contract mismatch (profile_id, maybe more)

With the KA/WIA status contract fixed (.75), the real PID->attest PoA handoff now runs but svc-attest
rejects the PID-emitted PoA access token/grant `wrong_body`: PID stamps the ROOT profile_id
`onboarding-synthetic-v1` (Profiles.kt:45 -> PidIssuanceService.kt:528) but svc-attest expects the
nested PoA profile_id `synthetic-proof-of-age-mdoc-v1` (Profile.kt:29 -> AttestationService.kt:175/198).
Both are canonical (baseline:2 root, :520 nested PoA). The PID PoA grant/token was never driven into
real svc-attest before (both sides' unit tests fabricated matching inputs), so this and possibly other
field mismatches were never exercised. Resolve upstream (a new svc-pid/svc-attest reconciliation
remediation task that makes the REAL PID grantPoa/refreshPoa output accepted by real svc-attest,
proven by a cross-service test), then resume this task.

## Attempt 4 FAILED review on two focused proof gaps (real chain works)

Candidate `1fd36ca5` drives the REAL WP->PID->attest chain and the reviewer PASSED: real drives
(breaking the attest 30-count reddens), the MdocOracle decodes real issued bytes (value mutation
reddens), AC#4 absence (catalogue route reddens), Canon completeness (enum reddens), durable-intent
ordering, cutover, all-30 retirement, and the full sealed gate green. Keep all of it.

### Two BLOCKING findings (same missing-property/over-claim class as .17)
1. **AC#2 byte-identity not load-bearing.** `AttestationE2eTest.kt:94` compares only decoded
   `grantInner` bytes between false and unknown, NOT the RAW response bytes, and does no same-binding
   replay or release-time comparison with the TRUE branch. Proof: XOR the last stored response byte in
   the replay path -> the AC#2 test stayed green. Fix: assert the RAW no-grant response bytes are
   byte-identical to the true-branch PoA-grant response (and false==unknown), and add the same-binding
   replay + release-window comparison, so a response-byte/timing mutation reddens (the no-privacy-oracle
   property must be load-bearing in THIS e2e, not only in svc-pid's own suite).
2. **AC#3 invalid_nonce does not restart.** `AttestationE2eTest.kt:185` calls `chain.replay(epoch)` with
   the OLD request instead of restarting and executing a fresh five-leg flow after the invalid_nonce.
   Proof: making every nonce request on a reconstructed service return status_unavailable left the AC#3
   test green, so `invalid_nonce_single_restart=true` over-claims. Fix: after the invalid_nonce, actually
   RESTART the chain and drive a fresh five-leg issuance (new nonce-bound KA + proof), asserting the
   single permitted restart succeeds and a broken post-restart nonce path reddens; correct the PROOF token.

Everything else PASSED. These are the last two proof gaps.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the black-box attestation saga suite using G2 fault injection and the real WP/PID/ATTEST services. Capture exact wire sizes/timing and durable state at each cut point, validate cleanup/retirement/cascade and preserve only bounded typed evidence.
<!-- SECTION:PLAN:END -->





## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 5
Worker branch: codex/bgow-001-18-attempt-5
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 5
Assigned base: 8396794b3e5881ff500efe76b15c138bf132408a
Candidate commit: aedf6ecb7425e3dbd904772e0dcb660be4b06e21
Reviewed candidate: aedf6ecb7425e3dbd904772e0dcb660be4b06e21
Review verdict: PASS
Verification result: PASS
Integration commit: aedf6ecb7425e3dbd904772e0dcb660be4b06e21
<!-- SECTION:SUMMARY:END -->
