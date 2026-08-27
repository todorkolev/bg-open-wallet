---
id: BGOW-001.19
title: Implement synthetic trust projection and trusted-time service
status: Done
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-08-27 23:05'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.05
  - BGOW-001.11
  - BGOW-001.18
  - BGOW-001.22
  - BGOW-001.27
  - BGOW-001.30
  - BGOW-001.33
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/svc-trust.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-015.md
  - docs/governance/risks.md
  - docs/integrations/ext-eu-trust.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/trust-publication
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 20000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: implement SVC-TRUST generated-root trust projection, signed monotonic chain/history and challenge-bound trusted-time anchors with exact bootstrap/rotation/final-head semantics and no external ingestion worker.
requirement_ids: WAL-016; SRV-006; SRV-009; SRV-022
acceptance_ids: ACC-001; ACC-005–ACC-007; ACC-013; ACC-019; ACC-030; ACC-032; ACC-035; ACC-041; ACC-043; ACC-047–ACC-048
contract_ids: CTR-009; CTR-028; CTR-031
capability_ids: CAP-037; CAP-041
component_ids: SVC-TRUST
integration_ids: EXT-EU-TRUST
journey_ids: J-04
risk_ids: R-04; R-17; R-19; R-21; R-24–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Sequence-zero, sole NEXT, exact +24h rotation, chained heartbeat and final teardown projection follow authenticated run times and atomic current-head CAS; the prepublished successor's signing interval is strictly positive and ends before teardown, and a zero-length or post-teardown successor interval fails
- [ ] #2 Challenge-bound online trusted-time refresh seeds signed UTC plus monotonic state only after full key/head/time verification and rejects replay, skew, rollback, fork, reboot-loss and stale input
- [ ] #3 Bounded byte-aware chain recovery validates contiguous JCS pages and never uses expired historical decision data as current
- [ ] #4 No external trust/status ingestion worker, credential or egress exists and no qualified timestamp, external conformity or production-root claim is made
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the trust/time publisher and read APIs with typed key broker operations, immutable object storage, chain/CAS recovery and final-head preparation. Add virtual-clock boundary, rotation, challenge, page-limit, fork, reboot, stale and external-ingestion no-route tests.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 4
Worker branch: codex/bgow-001-19-attempt-4
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 3 (candidate 4f6a65a2) FAILED independent review on AC#2: the trusted-time refresh consumer
(TrustedTimeRefresh.verifyAndSeed) only digest-matches the captured ProjectionHead against the
anchor_digest field inside the signed proof; it never verifies the head's own JWS signature or chain
linkage, so a current signer can bind a fabricated/broken head and seed trusted time. REFRESH_CHAIN_BREAK
is a catch-all for parse exceptions and is unexercised by any test. Canon requires full head verification
and an explicit chain-break rejection. Attempt 4 fixes exactly this.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 4
Assigned base: c495e22fb60fbd8fc93cec72db587969b5ca7e50
Candidate commit: ebef4ca29703a64cd6802fab923f631c24a88eaa
Reviewed candidate: ebef4ca29703a64cd6802fab923f631c24a88eaa
Review verdict: PASS
Verification result: PASS
Integration commit: ebef4ca29703a64cd6802fab923f631c24a88eaa

Candidate == reviewed == integration commit. Attempt 3 (4f6a65a2) failed independent review on AC#2
(the trusted-time refresh consumer verified the captured head only by digest against the signed proof,
not the head's own JWS signature or chain linkage, and REFRESH_CHAIN_BREAK was unexercised); attempt 4
adds real head JWS + chain-linkage verification and a load-bearing refresh-head-chain-break-ac2 probe
(reverting the fix fails the test at TrustPublicationTest.kt:230). Independent review PASS; expected
constants (roots=9, +24h, 744h, challenge 32) confirmed compiled literals, not production-derived. Full
sealed gate green on the exact commit in the main tree: BUILD SUCCESSFUL in 28m 12s, 77 tasks executed,
B10 build-foundation passed, production-bean-closure missing=0, git diff --check clean. Canon corrected
during this task (commit dc343d21): docs bootstrap trust-root count eight -> nine to match baseline
trust_root_cardinality: 9 (nine active_trust_domain_templates).
<!-- SECTION:SUMMARY:END -->
