---
id: BGOW-001.36
title: Verify coordinated teardown and post-run static publication
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-29 11:30'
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
- [x] #1 Exact-teardown all-invalid lists, PID snapshot, trusted-time anchor and final trust successor become current atomically only after every referenced byte is durable and fetchable. Current-head compare-and-swap is the only public atomic commit point, and a commit attempted from a wrong predecessor, or through any other public path, is refused.
- [x] #2 Crash matrices around prepare, outbox and head CAS either recover the same complete candidate or retain the prior complete unexpired snapshot without partial visibility.
- [x] #3 Dynamic routes and identity state disappear at teardown while byte-identical anonymous GET/HEAD final/history material remains only through the signed teardown-plus-31-day horizon.
- [x] #4 Backdating, resigning, a nonidentical successor, post-teardown allocation/reactivation and retained listener/key custody after expiry all fail.
- [x] #5 Implement the immutable automatic teardown controller and canonical release-teardown-controller-closure-v1 JCS manifest under the declared task path. The manifest bijectively binds every executable file and surface-specific controller adapter, exact DELETE/INSPECT_ABSENCE/RESTART_PROBE/RESTORE_PROBE operation set, entrypoint digest, ordering and candidate byte closure. The trigger is immutable and automatic at accepted bootstrap expires_at: task progress, operator delay, restart or clock/backdating attempt cannot postpone it. Disposable cloned projects exercise the exact one-shot inventory seal, controller/export and capability-destruction lifecycle plus the unsealed exact-project fail-safe path, but all clone bytes are fixture-only and never accepted by .47.
- [x] #6 Build generator/verifier tooling for the exact release teardown inventory, controller closure and four post-teardown evidence schemas. Fixture inventories are finite and bijective with fixture routes/data surfaces and controller adapters; tests enforce exact order/cardinality, fixed 410 body/headers, no state mutation, embedded non-identity absence/restart/restore receipts, internal-access destruction, separate external create-if-absent upload capabilities, offline purge/archive verification, content addressing and 180-day retention. Accelerated clone evidence alone proves the separate plus-31-day listener/key termination without touching the accepted run.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build virtual-clock teardown integration with an immutable exact-expires_at scheduler, pre-stage exact final bytes, inject crash/restart at every transaction/CAS edge and verify atomic final status/trust/time publication, static-only edge routing, identity deletion, stored-byte replay and final-horizon listener/key termination. Implement the controller executable and its canonical JCS closure manifest with exact file and adapter registry, plus reusable inventory and static/GONE/purge/archive object generators/validators. Exercise one-way inventory sealing, every surface-specific controller operation, self-contained purge receipts, internal and upload capability destruction, the unsealed exact-project fail-safe path and all negatives only in clearly marked disposable clones. .47 must freshly capture public static/GONE and offline archive evidence for the accepted real run and offline-verify the purge root exported automatically by .50; it may never reuse clone bytes or gain controller/internal access.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-36-attempt-3
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 2 (candidate 78b8a2fd) passed the full sealed gate and independent review confirmed three of the
four attempt-1 fixes GENUINE + load-bearing: (AC2) real Postgres crash/head-CAS/fork-CAS matrix — the fork
loser is rejected by the real final_pid_snapshot primary key (SQLSTATE 23505) with exact single-winner state
(1 snapshot / 5 status / 1 outbox) and prior-complete retention; (AC5) real Postgres-backed durable single-
fire trigger (R2dbcTeardownTriggerStateStore) that survives restart and refuses reseal/refire; (AC6) all four
evidence verifiers enforce closed schemas + outcome==PASS; plus the AC3/AC4 identity-cascade (real
poa_association ON DELETE CASCADE) and key-custody (real TypedKeyBroker.destroy) halves. FAILED review on ONE
blocking point: the post-teardown read-route 503 is asserted as "post-seal" but is actually driven by snapshot
EXPIRY (routeClock advanced to head.expiresAt → PairSnapshotChain.current() → CHAIN_INVALID). StatusHttpHandler/
PairSnapshotChain have NO seal dependency, and the seal engaged in the test is on a different composition than
liveRoute — so the seal is not load-bearing on the read route. Canon reconciliation (investigated): production
has no seal→read-route wiring and none is required — the teardown seal governs WRITES only (PrivateOperationSeal.
requireOpen → TEARDOWN_SEALED), while the read route ceases serving via signed-head expiry (CHAIN_INVALID) at the
+31d horizon; AC#3 requires only that dynamic routes/identity disappear and byte-identical GET/HEAD survive to
+31d, and AC#4 owns the seal-caused refusal (post-teardown allocation/reactivation → TEARDOWN_SEALED). Attempt 3
corrects the mislabel: present the read-503 as the expiry/horizon (CHAIN_INVALID) mechanism it truly is (serve-
before-expiry 200 + byte-identical vs at-expiry 503 on the same liveRoute), anchor the seal proof on the real
sealed write path (add the literal StatusStateStore.allocate → TEARDOWN_SEALED alongside the existing publish
refusal), and assert seal/expiry orthogonality (engaging the seal alone does not change the read route). No canon
change and no out-of-scope file are required; the other three fixes are retained unchanged.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 3
Assigned base: 73fd942f23681f1adcda1506a060289d7f3be3da
Candidate commit: 3de42942429cfcd5866ac3b960e6028997be13c4
Reviewed candidate: 3de42942429cfcd5866ac3b960e6028997be13c4
Review verdict: PASS
Verification result: PASS
Integration commit: 3de42942429cfcd5866ac3b960e6028997be13c4

Candidate == reviewed == integration commit. :lifecycle-teardown-e2e (integration/presentation/lifecycle)
verifies the coordinated exact-teardown + post-run static publication by driving the REAL
svc-status/svc-trust/svc-pid/ops-keys teardown surfaces read-only, and builds an immutable automatic teardown
controller (executable bin/teardown-controller + Kotlin runtime), its canonical release-teardown-controller-
closure-v1 JCS manifest, and generator/verifier tooling for the teardown inventory + four post-teardown evidence
schemas. Converged over three attempts under independent review. AC1 atomic cutover drives the real
R2dbcFinalPublicationPersistence.commit (current-head CAS the sole commit point; wrong-predecessor refused).
AC2 real EmbeddedPostgres crash/head-CAS/fork-CAS matrix — the fork loser is rejected by the real
final_pid_snapshot primary key (SQLSTATE 23505) with exact single-winner state (1 snapshot / 5 status / 1
outbox) and prior-complete retention. AC3/AC4: dynamic/write plane is one-way sealed (real PrivateOperationSeal
→ TEARDOWN_SEALED on the literal StatusStateStore.allocate and publisher.publish), while the read route serves
byte-identical GET through the signed head and 503s only at expiry (CHAIN_INVALID) — seal/expiry orthogonality
proven (seal engaged + snapshot unexpired ⇒ read still 200); identity/subject-index deletion via real
poa_association ON DELETE CASCADE (row-count→0, MappingDeletionDeadline); listener/key custody via real
TypedKeyBroker.destroy (DESTROYED, reuse refused); the 410-GONE/edge routing is fixture-only, delegated to
BGOW-001.47. AC5 durable immutable single-fire trigger via real R2dbcTeardownTriggerStateStore (external
Postgres row keyed by profile/run/trigger/controller-digest; survives postgres.restart(); reconstructed
identical trigger refuses reseal/refire — INVENTORY_ALREADY_SEALED / ALREADY_FIRED). AC6 four evidence verifiers
enforce closed JSON schemas (additionalProperties:false + required + outcome==PASS); unknown-member / outcome:
FAIL / missing-required all rejected. All guards proven load-bearing via destructive-copy mutations (each broke
its assertion). Independent review PASS on the exact commit; full sealed gate green (BUILD SUCCESSFUL 30m26s,
331 tests OK, B10 build-foundation passed, git diff --check clean). Verification is the reviewer's independent
full sealed gate on the exact integration commit.
<!-- SECTION:SUMMARY:END -->
