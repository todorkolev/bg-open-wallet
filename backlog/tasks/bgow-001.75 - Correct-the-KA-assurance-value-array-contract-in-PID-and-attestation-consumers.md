---
id: BGOW-001.75
title: >-
  Correct the KA assurance-value array contract in the PID and attestation
  consumers
status: Done
assignee: []
created_date: '2026-08-26 11:40'
updated_date: '2026-08-26 19:02'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.14
  - BGOW-001.16
  - BGOW-001.17
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/components/svc-pid.md
  - docs/components/svc-attest.md
  - docs/requirements/services.md
modified_files:
  - services/pid-provider
  - services/attestation-provider
  - integration/onboarding
  - infra/key-management
parent_task_id: BGOW-001
type: task
ordinal: 75000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: make the PID and attestation KA consumers read the key-attestation
`key_storage` and `user_authentication` fields as the one-element arrays the wallet
provider emits and the baseline requires, instead of as scalars, so the real
WP-issued KA verifies end to end. Fixes a masked cross-component defect that blocks
the real Proof-of-Age chain and was papered over in the onboarding e2e.
component_ids: SVC-PID; SVC-ATTEST
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 In services/pid-provider verifyKaProfile and services/attestation-provider, the KA key_storage and user_authentication fields are read as a non-empty one-element array whose single string member equals the canonical value, and scalar, empty, extra, duplicate or reordered values are rejected with WRONG_BODY, per the baseline synthetic_wire_assurance_values contract
- [x] #2 A controlled reproduction fails before the fix and passes after: the real svc-wp array-shaped KA verifies end to end through the PID credential path, the PID PoA grant path and the attestation issuer, where before the fix the scalar asString read throws on the array node
- [x] #3 The svc-pid and svc-attest unit-test KA builders emit the one-element arrays rather than scalars, and the BGOW-001.17 onboarding end-to-end drives the real WP-issued KA with no scalar normalize-KA workaround
- [x] #4 No consumer of these two KA fields reads them as a scalar anywhere in services or integration main sources, proven by grep in the evidence table, and the declared gate passes
- [x] #5 The KA key_storage_status index is verified as a CSPRNG-allocated per-KA value on the correct status list (uri + runId + valid range), not pinned to a fixed constant, so the real WP-issued distinct per-KA indices (e.g. 11 then 15 for the two credential KAs) verify; the same masked defect in the workaround is removed and no status check is weakened beyond dropping the incorrect fixed-index equality
- [x] #6 The WIA client_status index is verified the same CSPRNG-allocated way as the KA (uri + runId + valid range 0 until statusAllocatableCardinality), not pinned to a fixed constant, so a real WP-issued WIA at any allocated index (e.g. 16) verifies; no other status check is weakened
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Why this task exists

Three `Done` deliverables share one cross-component defect: the wallet provider
emits the key-attestation assurance fields `key_storage` and `user_authentication`
as one-element JSON arrays (`["iso_18045_high"]`), which the baseline explicitly
requires (`onboarding-synthetic-v1.yaml` `synthetic_wire_assurance_values`:
`json_shape: EACH_IS_A_NON_EMPTY_ARRAY_WITH_EXACTLY_ONE_STRING_MEMBER`,
`scalar_empty_extra_duplicate_or_reordered_value: REJECT`), but the two consumers
read them with scalar `.asString()`, which throws on an array node. So the real
WP-issued KA cannot flow WP->PID->attest; the components' own unit tests only passed
because they fabricated scalar KAs matching the buggy reader, and BGOW-001.17 masked
it by driving a re-signed scalar KA. It surfaced when the BGOW-001.18 worker drove
the real cross-service chain and it threw.

**Owner ruling: a `Done` task found defective is fixed immediately, because `Done`
must mean working.**

**Why a new task rather than reopening BGOW-001.14/.16/.17.** Reopening `.14` or
`.16` sets a foundational task back to active, and every `Done` task that depends on
it then has an unfinished dependency, which `automation/validate.py` correctly
rejects (BGOW-001.15 depends on `.14`); the serial runtime also permits only one
active task. The defect spans three components owned by three tasks, and none of
their original acceptance criteria are affected, so a dedicated task fixed now
satisfies the ruling without cascading — exactly the pattern of BGOW-001.65.

### The defect

`svc-wp` `issueKa` (`services/wallet-provider/.../WalletProviderService.kt:427`,
`:438`) emits both fields as arrays. The consumers read scalars:

- `services/pid-provider/.../PidIssuanceService.kt:1084` (`verifyKaProfile`, reached
  by both the credential path `verifyCredentialProof:1149` and the PoA `grantPoa`
  path) does `payload["key_storage"].asString() != CanonicalPidProfile.keyStorage`.
- `services/attestation-provider/.../AttestationService.kt:251` does
  `ka.payload["key_storage"].asString() != "iso_18045_high"`.

`JsonNode.asString()` (tools.jackson) throws on an `ArrayNode`. The array-aware idiom
already used in this repo is `services/pid-provider/.../Api.kt:284`
(`!node.isArray || node.size() != 1 || node[0] !is StringNode`).

BGOW-001.17 masked it in `integration/onboarding/.../PidFlow.kt`: its happy path used
`issueCredential(..., normalizeKaStatus = true)` and a re-signed scalar `normalizedKa`
(`:356`) instead of the real `walletIssue.ka.compactJwt`.

### Required fix

Read both fields as a non-empty one-element array whose single string member equals
the canonical value; reject scalar/empty/extra/duplicate/reordered with `WRONG_BODY`.
Update the svc-pid and svc-attest unit-test KA builders to emit arrays. Remove the
BGOW-001.17 `normalizeKaStatus` workaround so the real WP-issued KA flows through
(and fix the still-used `normalizedKa` helper to emit arrays). Do not weaken any
other KA check.

### Acceptance

1. **Controlled reproduction first.** Drive the real svc-wp-emitted array KA through
   the PID credential path, the PoA grant path and the attestation issuer, and show
   it throws/fails before the fix and verifies after.
2. Both readers accept exactly the one-element array and reject scalar/empty/extra/
   reordered.
3. The onboarding e2e drives the real WP KA with no scalar workaround and stays green.
4. Grep proves no scalar `.asString()` read of these two fields remains; the declared
   gate passes.

## Attempt 1 fixed the array shape but exposed a coupled masked defect (KA status index)

Attempt 1 candidate `0ac09a184243a61b62028b23e8a01014f72de767` correctly implemented all nine
array-shape changes (readers, test builders, workaround removal), with the controlled reproduction
(real array KA threw `ArrayNode.asString()` before, verified after), the two-part bar (revert a
reader -> reddens; scalar -> WRONG_BODY), and clean greps. KEEP that.

But removing the `normalizeKaStatus` workaround exposed a SECOND defect it also masked: the workaround
rewrote every KA `key_storage_status` to index 11, hiding that the real WP `allocateStatus`
(WalletProviderService.kt:463) allocates a DISTINCT CSPRNG index per KA (first KA 11, second KA 15 on
the same `ka/.../list-1`), while PID `verifyStatus` (PidIssuanceService.kt:1069) requires
`idx == attestationProfile.kaStatusIndex` (a fixed 11), so the second real KA is rejected WRONG_BODY.
Canon confirms the index is dynamic, not fixed: baseline `ka_status_index:
EXACT_TOKEN_STATUS_LIST_UNUSED_ALLOCATABLE_CSPRNG_CAS_ALLOCATOR` and repeated "per-KA
key-storage-status index". So PID's fixed-index KA check is wrong for the real multi-KA flow.

Attempt 2 (AC#5): fix the KA status verification to validate uri (correct list + runId) and a
well-formed in-range index, accepting the WP-signed allocated per-KA index, instead of pinning a
fixed constant — in svc-pid and, if it pins likewise, svc-attest. Do not weaken the uri/list/range
checks; only drop the incorrect fixed-index equality for the KA. Keep the array fix. Prove: the real
two-credential flow (two KAs, distinct indices) verifies; a wrong-list uri or out-of-range/malformed
index still rejects.

## Attempt 2 fixes proven; widened for the OpsKeysTest task-count literal

Attempt 2 proved BOTH fixes in the worktree: the KA-array readers, the verifyStatus per-KA index
predicate (WIA fixed, KA `it in 0 until statusAllocatableCardinality`), the svc-pid suite (46 tests),
the negative bar (out-of-range 12288/-1 -> WRONG_BODY, wrong list -> WRONG_BODY, wrong run ->
WRONG_RUN, scalar -> WRONG_BODY), and the array reader-revert two-part bar. Only blocker: the full
`verify` fails the repository-wide count `OpsKeysTest.kt:462 checkThat(taskFiles.size == 75 ...)`,
which is off by one because this remediation chartered a new task (now 76 task files). Standard
resolution: widen this task by the exact path `infra/key-management` and update the literal 75 -> 76
(it stays an exact literal; the control is not weakened). Carry both proven fixes forward.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add a controlled reproduction that drives the real svc-wp array-shaped KA through the PID credential path, the PID PoA grant path and the attestation issuer, and confirm it fails before any production change. Then change services/pid-provider verifyKaProfile and services/attestation-provider to read the KA key_storage and user_authentication fields as a non-empty one-element array whose single string member equals the canonical value, rejecting scalar, empty, extra, duplicate or reordered values with WRONG_BODY, using the existing repo array-aware idiom. Update the svc-pid and svc-attest unit-test KA builders to emit the one-element arrays. Remove the BGOW-001.17 normalizeKaStatus workaround so the real WP-issued KA flows through the onboarding end-to-end, and fix the still-used normalizedKa helper to emit arrays. Prove by grep that no scalar asString read of these two fields remains in services or integration main sources, and run the declared gate.
<!-- SECTION:PLAN:END -->




## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 4
Worker branch: codex/bgow-001-75-attempt-4
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Reopened (leaf task, no cascade) to complete the status-index contract: .18's real PoA chain exposed the WIA status index is also CSPRNG-allocated but PID still pins it fixed. Relax the WIA verifyStatus caller to the same range as the KA.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 4
Assigned base: 206f760d21aaabddf4e61c383c12c64ad465da63
Candidate commit: 9003d96b5a8b38c28826041082614c6b7bcf5759
Reviewed candidate: 9003d96b5a8b38c28826041082614c6b7bcf5759
Review verdict: PASS
Verification result: PASS
Integration commit: 9003d96b5a8b38c28826041082614c6b7bcf5759
<!-- SECTION:SUMMARY:END -->
