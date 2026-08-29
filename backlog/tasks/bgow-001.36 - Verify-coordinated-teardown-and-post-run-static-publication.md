---
id: BGOW-001.36
title: Verify coordinated teardown and post-run static publication
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-29 05:30'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.19
  - BGOW-001.20
  - BGOW-001.21
  - BGOW-001.34
  - BGOW-001.35
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/components/svc-status.md
  - docs/components/svc-trust.md
  - docs/delivery/operations.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - integration/presentation/lifecycle
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 36000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-60
Blocking decisions: none

Outcome: integrate final status, PID snapshot, trusted-time and trust-projection publication as one exact-teardown cutover followed by bounded anonymous static history only.
requirement_ids: WAL-016; SRV-006; SRV-009–SRV-010; SRV-020–SRV-022
contract_ids: CTR-009; CTR-010; CTR-021; CTR-028
acceptance_ids: ACC-006; ACC-007; ACC-030; ACC-032; ACC-043; ACC-064
journey_ids: J-04; J-21
risk_ids: R-04; R-17; R-19; R-21; R-24–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Exact-teardown all-invalid lists, PID snapshot, trusted-time anchor and final trust successor become current atomically only after every referenced byte is durable and fetchable. Current-head compare-and-swap is the only public atomic commit point, and a commit attempted from a wrong predecessor, or through any other public path, is refused.
- [ ] #2 Crash matrices around prepare, outbox and head CAS either recover the same complete candidate or retain the prior complete unexpired snapshot without partial visibility.
- [ ] #3 Dynamic routes and identity state disappear at teardown while byte-identical anonymous GET/HEAD final/history material remains only through the signed teardown-plus-31-day horizon.
- [ ] #4 Backdating, resigning, a nonidentical successor, post-teardown allocation/reactivation and retained listener/key custody after expiry all fail.
- [ ] #5 Implement the immutable automatic teardown controller and canonical release-teardown-controller-closure-v1 JCS manifest under the declared task path. The manifest bijectively binds every executable file and surface-specific controller adapter, exact DELETE/INSPECT_ABSENCE/RESTART_PROBE/RESTORE_PROBE operation set, entrypoint digest, ordering and candidate byte closure. The trigger is immutable and automatic at accepted bootstrap expires_at: task progress, operator delay, restart or clock/backdating attempt cannot postpone it. Disposable cloned projects exercise the exact one-shot inventory seal, controller/export and capability-destruction lifecycle plus the unsealed exact-project fail-safe path, but all clone bytes are fixture-only and never accepted by .47.
- [ ] #6 Build generator/verifier tooling for the exact release teardown inventory, controller closure and four post-teardown evidence schemas. Fixture inventories are finite and bijective with fixture routes/data surfaces and controller adapters; tests enforce exact order/cardinality, fixed 410 body/headers, no state mutation, embedded non-identity absence/restart/restore receipts, internal-access destruction, separate external create-if-absent upload capabilities, offline purge/archive verification, content addressing and 180-day retention. Accelerated clone evidence alone proves the separate plus-31-day listener/key termination without touching the accepted run.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build virtual-clock teardown integration with an immutable exact-expires_at scheduler, pre-stage exact final bytes, inject crash/restart at every transaction/CAS edge and verify atomic final status/trust/time publication, static-only edge routing, identity deletion, stored-byte replay and final-horizon listener/key termination. Implement the controller executable and its canonical JCS closure manifest with exact file and adapter registry, plus reusable inventory and static/GONE/purge/archive object generators/validators. Exercise one-way inventory sealing, every surface-specific controller operation, self-contained purge receipts, internal and upload capability destruction, the unsealed exact-project fail-safe path and all negatives only in clearly marked disposable clones. .47 must freshly capture public static/GONE and offline archive evidence for the accepted real run and offline-verify the purge root exported automatically by .50; it may never reuse clone bytes or gain controller/internal access.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-36-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 1 (candidate 4e97af42) passed AC1 + the gate but FAILED review on four blocking defects (AC1
atomic cutover is genuine; boundary/scope pass): (AC2) the crash matrix injects only on final_pid_snapshot
and status_outbox with fresh run ids — it does NOT inject at head CAS, does NOT retain a prior complete
snapshot, and does NOT run the fork-CAS probe, yet the obligation ledger declares them covered (over-claim).
(AC3/AC4) status/trust SEALING uses production classes, but dynamic routing (test-local AcceleratedStaticEdge),
identity deletion (a local linkedMapOf), and expiry listener/key destruction (boolean toggles before throwing
LISTENER_TERMINATED) are DISCONNECTED local substitutes — they do not prove those behaviors against real route/
identity/listener/key-custody implementations. (AC5) the trigger one-way state (fired + inventory slot) is
process-local; reconstructing the identical installation after one fire resets it and accepts a second fire
(REVIEW_PROBE restart_refire ACCEPTED) — not restart-durable/single-fire. (AC6) the static evidence verifier
does not enforce its closed JSON schema — a canonical object with an unknown member + outcome:FAIL was accepted.
Attempt 2 fixes all four with real/durable substance.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
