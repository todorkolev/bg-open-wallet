---
id: BGOW-001.20
title: Implement privacy-preserving status publication and lifecycle cascade
status: Done
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-08-28 07:20'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.11
  - BGOW-001.16
  - BGOW-001.19
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/svc-status.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-015.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/incidents.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/status-service
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 21000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: implement SVC-STATUS type-separated privacy lists, PID pair snapshots, lifecycle associations, WIA/KA/PoA cascade, heartbeats/rollover and exact final teardown tombstones.
requirement_ids: DAT-002; INC-002; INC-005; SRV-006; SRV-010; SRV-016–SRV-017; SRV-020–SRV-022; SRV-028; WAL-034
control_ids: DAT-002-C04; SRV-010-C01–C06
acceptance_ids: ACC-001; ACC-003; ACC-005–ACC-008; ACC-015–ACC-016; ACC-019; ACC-030; ACC-032; ACC-039; ACC-041; ACC-044; ACC-046–ACC-048; ACC-052; ACC-057; ACC-064; ACC-068
contract_ids: CTR-009–CTR-010; CTR-028
capability_ids: CAP-042
component_ids: SVC-STATUS
journey_ids: J-04; J-07; J-21
risk_ids: R-04; R-17; R-19; R-21; R-24–R-26; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Each 16,384-entry type-separated list reserves exactly 4,096 decoys, allocates only 12,288 UNUSED slots with CSPRNG CAS and seals/rolls over at assignment 9,216
- [ ] #2 PID publishes both complete list sets before one equal-epoch pair-snapshot CAS; consumers never accept mixed, missing or unpublished epochs
- [ ] #3 Identity-free associations drive exact WIA/KA plus ordered 30 PoA cascade and retirement; omission/conflict/partial state blocks terminal completion or new generation; a lost offline unit invalidates every unexpired Proof-of-Age status within 24 hours and without any contact with the device, and completion later than 24 hours or dependent on device contact fails
- [ ] #4 Exact teardown freezes allocation, invalidates every assigned index, preserves decoys and publishes immutable final status/PID snapshot through teardown+31d with mapping deletion; on a maximum 30-day run the final tombstone is valid and its root, leaf, key interval, iat and exp all cover the full final 31 days, and any of those five failing to cover it fails
- [ ] #5 The mdoc document-signer certificate revocation list publishes within 15 minutes of a change with nextUpdate at most 24 hours, and a stale or unavailable list fails closed for every consumer validating an issued mdoc
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the PostgreSQL allocation/outbox/association models and signed list/snapshot publication with typed key operations, monotonic heartbeat and final tombstone transaction. Add concurrency, rollover, mixed-epoch, cascade, omission, retry, teardown and privacy/no-phone-home tests.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-20-attempt-3
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 2 (candidate db9c7cee) closed four of the five attempt-1 defects (confirmed by independent
review) but FAILED on a narrower AC#5 gap: the CRL consumer now correctly binds freshness/CRLNumber to
the signed DER, but keeps only one global highest:Long instead of the canon per-namespace state
(baseline yaml:4207 x509_crl_v2: namespace_exact_fields = profile_id/run_id/issuer_root_key_version_id/
distribution_point_uri; consumer_state = HIGHEST_ACCEPTED_CRL_NUMBER_AND_SHA256_EXACT_DER_CRL;
same_crl_number = ACCEPT_ONLY_EXACT_SAME_DER_DIGEST; lower_number_or_same_number_different_digest =
REJECT_AS_ROLLBACK_OR_FORK). Consequences: (a) validating the identical signed DER twice with the same
consumer wrongly rejects the second as CRL_STALE (canon requires identical-DER replay accepted); (b) a
valid signed DER copied under another documentType/distribution_point is wrongly accepted (no namespace
binding); the committed repeat test masks (a) by building a fresh consumer per iteration. Attempt 3
fixes exactly this AC#5 per-namespace consumer state and its test.
Attempt 1 (candidate 09d6d615) failed independent review with five blocking defects (sealed gate was
green but escapes exposed): AC#1 oracle derives geometry/iteration from production STATUS_ENTRY_COUNT/
STATUS_ROLLOVER_ASSIGNMENTS and never independently asserts 12288; AC#3a a fresh association first
checked after 24h is accepted+cascaded instead of declined (no late-completion refusal); AC#3b no
production lifecycle-cascade @Scheduled bean (only the PID-snapshot heartbeat), so autonomous
no-device-contact completion is unproven; AC#4 TeardownService takes arbitrary bytes as the final PID
snapshot, hardcodes epoch 0, and does no PostgreSQL final-status/snapshot/outbox transaction (only a
test-double boolean commit); AC#5 the CRL consumer checks freshness/crlNumber against the unsigned
wrapper, not the signed DER thisUpdate/nextUpdate/CRLNumber, so a stale signed DER relabeled with fresh
wrapper is accepted. Attempt 2 fixes exactly these five.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 3
Assigned base: 150804ffae57cbe216a2f2ba3ac54a997d38f9b2
Candidate commit: d6df96f0f614a2f8519bb51a7fce7e8d42328950
Reviewed candidate: d6df96f0f614a2f8519bb51a7fce7e8d42328950
Review verdict: PASS
Verification result: PASS
Integration commit: d6df96f0f614a2f8519bb51a7fce7e8d42328950

Candidate == reviewed == integration commit. SVC-STATUS (PostgreSQL-backed signed status-list +
PID-pair-snapshot + identity-free lifecycle associations + 30-PoA cascade with production @Scheduled bean +
durable teardown-tombstone + mdoc CRLv2 per-namespace consumer). Converged in 3 attempts: attempt 1
(09d6d615) failed review on five blocking defects (impl-derived AC#1 oracle; after-24h late-completion
accepted; no production @Scheduled cascade bean; test-double teardown; CRL bound to the unsigned wrapper);
attempt 2 (db9c7cee) closed four and was returned only on the AC#5 per-namespace consumer-state gap
(baseline yaml:4207); attempt 3 implemented the per-namespace CRL consumer state (namespace as a signed
DER extension; HIGHEST_ACCEPTED_CRL_NUMBER_AND_SHA256_EXACT_DER_CRL; identical-DER replay accepted,
same-number-different-DER / lower-number / wrong-namespace declined; independent per-namespace state). All
guards proven load-bearing. Independent review PASS on the exact commit; full sealed gate green in the main
tree: BUILD SUCCESSFUL in 28m 55s, 82 tasks, B10 build-foundation passed, production-bean-closure missing=0,
offline npm(axe-core@4.10.3)/browser(chrome-headless-shell@152) verified, git diff --check clean.
<!-- SECTION:SUMMARY:END -->
