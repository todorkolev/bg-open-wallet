---
id: BGOW-001.156
title: >-
  Replay the integrated FULL control-plane matrix and carry the OPS-IAM
  control-plane deferral evidence
status: To Do
assignee: []
created_date: '2026-09-11 06:36'
updated_date: '2026-09-29 22:44'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.127
  - BGOW-001.150
  - BGOW-001.153
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/components/ops-iam.md
  - docs/components/ops-keys.md
  - docs/components/ops-platform.md
  - docs/requirements/services.md
  - docs/requirements/cross-cutting.md
  - docs/delivery/work-packages.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/governance/decisions/DEC-030.md
modified_files:
  - integration/control-plane/synthetic-control-plane
parent_task_id: BGOW-001
type: task
ordinal: 147500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: the inherited parent component-runtime and integrated-runtime key and control-plane obligations are replayed against the running FULL composition, and the 299 OPS-IAM deferred rows of the control-plane categories settle through one verbatim, non-circularly validated carrier record per category.
Carried OPS-IAM deferral categories, quoted verbatim from the materialized artefact_needed values: "OPS-KEYS broker/provider PKCS#11 component-test report"; "real SPIRE registration, SVID, upstream-CA, and OPS-KEYS component-test report"; "real broker/provider/edge/SPIRE component-test report"; "OPS-KEYS inventory and key-custody component-test report"; "integrated startup/failure/partition/teardown trace"; "provider key-custody and randomness component-test report"; "integrated control-plane resilience, audit, and separation evidence"; "composed privileged-operation audit/evidence and integration trace"; "Keycloak-backed integrated control-plane authorization trace"; "real SPIRE SVID and OPS-KEYS component-test report"; "provider key-custody and secret-delivery component-test report"; "real SPIRE SVID, upstream-CA, registration, and OPS-KEYS component-test report"; "rendered integrated edge route and failure trace"; "OPS-KEYS inventory and SPIRE component-test report"; "real OPS-KEYS OpenBao and edge secret-mount custody component-test report"; "composed control-plane profile and authorization trace".
requirement_ids: SRV-030; GOV-002; OPS-001; SEC-001
acceptance_ids: ACC-013; ACC-033; ACC-041; ACC-058
contract_ids: CTR-035; CTR-036; CTR-037; CTR-038
component_ids: OPS-IAM; OPS-KEYS; OPS-EVIDENCE; OPS-OBS; OPS-PLATFORM
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Against the running FULL composition the task replays the inherited BGOW-001.22 component-runtime obligation (real provider, broker, bootstrap, edge and partition tests) and the BGOW-001.09 integrated-runtime obligation (the complete startup, exact direct-PKCS11 allowlist, partition, fallback and teardown matrix) from baseline/test-profiles/onboarding-synthetic-v1.yaml, together with SPIRE registration and SVID issuance, Keycloak-backed iam-controller authorization, the privileged-operation audit/evidence composition and the edge SPIFFE route and failure traces.
- [ ] #2 For exactly the 299 rows BGOW-001.150 assigns to this task, across the 16 categories quoted verbatim in the description, the worker hands the manager one BGOW-001.150 staging record per category in Demo Pending (IAM deferral staging: ..., JCS result STAGED) and, after the final walkthrough, one settlement record per category in Done (IAM deferral settlement: ..., JCS result SETTLED), both using the bgow.iam-deferral-settlement.v1 members - whose evidence entries use only the BGOW-001.150 kinds: IN_TREE_TEST selectors of tests present at this task's candidate that exercise the row's obligation, including accepted earlier G1/G2 foundation, release-gate and other components' randomness tests that the gate runs unchanged; ACCEPTED_CONTROL_RESULT entries equal to an exact-candidate result recorded verbatim in an earlier task's append-only Demo Pending engineering or Done Final Summary; a staged result is technical input only and cannot close the owner's human-demo AC or settle its row; and CONTENT_ADDRESSED_REPORT entries only for reports this replay itself produces and binds to its candidate. No entry cites this task's own carrier lines or a task that runs after it, and an earlier result is never presented as produced by this replay.
- [ ] #3 Before acceptance the task evaluates its exact carrier lines with BGOW-001.150 staged-engineering mode, substituting this task's Demo Pending status and exact Reviewed candidate in memory; it returns STAGED and writes no file. The manager records one line beginning IAM deferral staging: per category with result STAGED in the append-only Demo Pending Final Summary, and the first real gate after that checkpoint re-evaluates those bytes as staged. After the final walkthrough, the Demo Pending-to-Done checkpoint preserves them and appends one IAM deferral settlement: line per category with result SETTLED; the first real gate re-evaluates those bytes as settled.
- [ ] #4 No row is relabelled as a limitation: a row the running composition cannot honestly produce blocks this task with the exact row named. All prior test names and oracles are retained, and the count of test names is not lower than at the base; a deleted or weakened test is a lost regression.
- [ ] #5 A human executes the integrated control-plane replay and traces one carrier record per category back to its evidence in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 Before this task’s engineering acceptance, replay BGOW-001.151 Plan matrix rows #04 SHARED_WITNESS_IDENTITY_POLICY_CONTROL_OR_ADMIN_DOMAIN_REJECTED, #11 RUNTIME_INVENTORY_PROJECTION_DRIFT_REJECTED, #19 ROTATION_WITHOUT_DISTINCT_APPROVAL_REJECTED, #20 OLD_KEY_SIGNING_AFTER_CUTOVER_REJECTED, #22 RESTORE_OR_PROVIDER_FALLBACK_REJECTED, #23 DIRECT_APPLICATION_OR_WRAPPER_PKCS11_ACCESS_REJECTED, #28 FINAL_STATUS_TOMBSTONE_MISSING_LATE_RESIGNED_OR_NONIDENTICAL_REJECTED and #29 POST_TEARDOWN_STATUS_SIGN_ALLOCATE_ISSUE_OR_REACTIVATE_REJECTED against the running FULL composition. Join accepted .151/.86/.134/.153 subresults to actual identity/admin separation, cross-service key/token inventory, privileged rotation, projection cutover, provider/restore refusal, exact three-direct-caller allowlist and status/trust finalization/teardown-controller behavior. Use a separate verified-horizon disposable real-service run for terminal-state mutations; preserve the accepted run. Each intact positive, mutation, exact refusal and unchanged state yields its own candidate-bound content-addressed result. A missing or wrong-reason assigned row blocks this task, never becomes a staged IAM carrier PASS or a deferred RC limitation.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Replay the parent component-runtime and integrated-runtime key and control-plane matrices against the running FULL composition with the real broker, SPIRE, Keycloak, iam-controller, evidence and operations units, collect content-addressed results per deferred-condition category, and hand one carrier record per category for the exact 299 rows. Self-validate each exact carrier with the accepted BGOW-001.150 staged-engineering validator before Demo Pending; after the final walkthrough, preserve the staged bytes in Done and append SETTLED records validated by simulated-Done. Block rather than relabel any unproducible row.

Collect and self-validate carrier records through staged-engineering mode so downstream technical owners may proceed before the one final human walkthrough. Keep every source binding exact; a Demo Pending record is never described as a settled owner row. Final Done re-evaluation occurs only after the recorded human-demo AC is closed.

Write staged carrier lines with result STAGED before final-demo closure, then append the corresponding SETTLED lines only when the task reaches Done after the final walkthrough. Staging never closes a human AC or owner-row settlement.

During the already-required integrated FULL matrix, execute exact rows #04/#11/#19/#20/#22/#23/#28/#29 from AC6 through their running IAM, broker, status/trust and controller boundaries. Compare original accepted owner results to new composed observations; a separate disposable verified-horizon run handles final status and post-final operations without cutting the accepted campaign run. Store one causal result per row, and hand all eight accepted digests to BGOW-001.45 before this task’s own engineering acceptance.
<!-- SECTION:PLAN:END -->
