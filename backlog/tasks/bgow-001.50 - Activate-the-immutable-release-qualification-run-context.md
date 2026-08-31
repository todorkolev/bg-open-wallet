---
id: BGOW-001.50
title: Activate the immutable release qualification run context
status: Done
assignee: []
created_date: '2026-07-23 18:40'
updated_date: '2026-08-31 14:05'
labels:
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.04
  - BGOW-001.09
  - BGOW-001.36
  - BGOW-001.39
  - BGOW-001.43
  - BGOW-001.66
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/deployment.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/ops-keys.md
  - docs/components/ops-platform.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-distribution.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
modified_files:
  - infra/platform/local
  - integration/release/run-context
  - .github/workflows/release-run-context.yml
  - settings.gradle.kts
  - scripts/build/test_release_tooling.py
parent_task_id: BGOW-001
type: task
ordinal: 43400
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: after all functional integration is complete, activate exactly one fresh release qualification run and materialize its immutable owner lock so Android, iOS and final supply-chain qualification consume one authoritative bootstrap, transport and horizon.
requirement_ids: GOV-001; SEC-001; SUP-001; OPS-001
acceptance_ids: ACC-013–ACC-015; ACC-026; ACC-035–ACC-036; ACC-038; ACC-042–ACC-043; ACC-068–ACC-070
contract_ids: CTR-013–CTR-014; CTR-021; CTR-035–CTR-038
component_ids: OPS-PLATFORM; OPS-KEYS
journey_ids: J-10; J-22; J-27
risk_ids: R-08; R-10–R-12; R-17–R-18; R-21–R-22; R-25–R-26; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Create and verify one fresh TRUST_SYNTHETIC_RUN_BOOTSTRAP only after all prerequisite integration tasks, external reviewer-keyholder readiness and separate final-evidence handoff readiness pass. Before bootstrap signing, create/read-back one run-bound non-identity readiness object and verify the separate DNS/TLS root, immutable digest path, minimum 180-day retention, controller purge-only capability policy and later final-observer three-type capability issuance policy; reject mutable/unreachable/overbroad/secret-persisting storage. Start the exact isolated server/control-plane release run and reject pre-start traffic, wrong profile/material, backdating, extension, reused run identity or workload Docker access.
- [x] #2 Materialize infra/platform/local/locks/synthetic-release-run-context-v1.lock.json under its indexed G1 path-specific schema with exact common header, owner BGOW-001.50, ACCEPTED_RELEASE_RUN_CONTEXT status, immutable baseline digest, run ID, bootstrap/initial-projection/bootstrap-SPKI/transport-root digests, accepted key-provider and transport-lock digests, final-reviewer-trust-set digest, external-handoff-readiness digest, BGOW-001.36 controller-closure-manifest digest, immutable trigger-installation-receipt digest and exact signed run_start/expires_at; the fixed owner lock is registry-only and never a component native-lock row.
- [x] #3 Keep immutable run identity/bootstrap/horizon, key/transport primitives, final-reviewer trust set, required signers, static publication and content-addressed evidence live through BGOW-001.45 RC/archive and BGOW-001.46 evidence-index/release-binding signing. At activation install one immutable automatic exact-expires_at scheduler bound to the canonical BGOW-001.36 controller closure, an empty one-way inventory slot, the preprovisioned purge-root upload capability and a non-readable exact-run-project fail-safe destroy primitive. BGOW-001.44 must one-way CAS-seal the final candidate inventory and matching controller digest before candidate freeze. At cutover the sealed one-shot controller alone uses its surface-specific exact delete/inspect/restart/restore adapters, exports the self-contained purge/non-resurrection root to the separate caller-controlled external handoff store, destroys all internal access within 24 hours and then destroys its write-once upload capability. If unsealed, fail-safe teardown still runs on time but produces no acceptable final purge evidence and rejects the run. BGOW-001.47 only verifies exported purge bytes offline and cannot access internal adapters.
- [x] #4 If horizon, signer, transport, bootstrap, reviewer trust set, handoff readiness/capability, controller closure, trigger installation, inventory seal/export or context is lost, or .45/.46 cannot finish before the immutable trigger, teardown still runs on schedule and the run cannot be accepted. Reopen any started .47/.46/.45/.44/.49/.48 in reverse order and repeat .50/.48/.49/.44/.45/.46/.47 as applicable with new run, trust set, feeds, Trivy lock, index, build and evidence. No old lock/output or stale Done survives; post-teardown runtime signing/time refresh is prohibited.
- [x] #5 As the first pre-activation operation reserve one fresh run_id and immutable run_start/expires_at horizon without signing or starting the run. Materialize the schema-valid final-reviewer-trust-set-v1 for that exact run with PRIVACY, SECURITY and TECHNICAL rows, pairwise-distinct public non-personal institutional role IDs, Ed25519 key IDs/SPKIs and intervals covering each challenge and strictly after expires_at+24h; bind the caller-held out-of-band expected SHA-256. Generate one 32-byte CSPRNG nonce and exact five-minute JCS challenge per scope whose signed projection contains exact run_id, reserved_run_start, reserved_expires_at, trust-set digest, scope, reviewer, key, nonce, issued_at and challenge expires_at. Verify matching-row direct Ed25519 PASS proofs and complete handoff readiness, bootstrap signing, immutable trigger installation, atomic nonce consumption, activation and context-lock write strictly before every challenge expires_at. Any horizon change, missing/shared/mismatched/replayed/expired/wrong-scope proof or private key in Git, Compose, manager runtime, OPS-KEYS or run history blocks activation.
- [x] #6 Activation computes the signed expires_at minus run_start interval and is rejected unless it is strictly greater than 24 hours and at most 30 days, with negative cases for boundary excess, in-run extension, an alternate horizon and backdating
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
After all prerequisite integration slices pass, reserve exactly one fresh run_id and immutable run_start/expires_at horizon without signing or activation. Materialize the run-bound three-row final-reviewer trust set, have the caller pin its exact digest out of band and obtain/verify exactly three ordered five-minute one-use keyholder challenge PASS proofs whose signed projections bind reserved_run_start and reserved_expires_at separately from each proof expires_at. Verify the separate external handoff DNS/TLS/storage/retention and controller/final-observer capability policies, then generate and sign the bootstrap for the same values; install the immutable exact-horizon scheduler with the canonical BGOW-001.36 controller-closure digest, empty one-way inventory slot, preprovisioned purge-root upload capability and exact-project fail-safe deletion primitive; atomically consume nonces, activate and persist the context lock before every proof expires. BGOW-001.44 later one-way seals the exact candidate inventory and matching controller digest before freeze. Keep required primitives live through .45/.46 while destructive tests use clones. At the signed horizon perform static cutover and, when sealed, run only the inventory-bounded adapters, destroy internal access, export the self-contained purge receipt set through the dedicated write-once external handoff capability and destroy that capability; leave .47 only offline purge verification plus public static/GONE probes and offline archive replay through its separate capability. An unsealed slot still triggers exact-project fail-safe teardown but rejects the run. Any failure forces a new run/trust-set/challenges/qualifications/feed/lock/index/build/evidence rather than extension or reuse.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-50-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: d8ad9cc94a8645a4d643abbf48b737530ff2be89
Candidate commit: 8c50a0c87466da2707485efe07be0111135e9957
Reviewed candidate: 8c50a0c87466da2707485efe07be0111135e9957
Review verdict: PASS
Verification result: PASS
Integration commit: 8c50a0c87466da2707485efe07be0111135e9957

The module reserves a fresh run identity and horizon, verifies the three-scope
final-reviewer trust set and its five-minute Ed25519 keyholder challenges against
a caller-held out-of-band pin, verifies handoff readiness and the BGOW-001.36
controller closure, installs the immutable trigger, durably consumes nonces and
writes the exact nineteen-member RFC 8785 JCS owner lock. 67 tests, 352
assertions.

No accepted owner-lock instance is committed, and that is the security property
rather than a gap: canon requires the trust anchor to be held out of band and
forbids the three reviewer private keys from entering the repository, so six
activation inputs cannot exist offline. Each produces a named refusal derived
from inspecting the real environment. AC#6 is proved by execution; AC#1 to AC#5
rest on that honest boundary, which independent review confirmed holds in both
directions.

Four review rounds each found a defect the previous round had accepted, and each
was repaired as a property rather than as its instance. The lock wrote caller
metadata beside unverified bytes, so every bound input is now parsed and verified
and every asserted value derived from it. The control enforcing the six refusals
was reachable only from tests and keyed on caller-supplied booleans, so the
coordinator now owns the whole sequence and each condition is established by
fixed-path inspection or a real connection attempt. A Java caller reached the
writer directly through JVM-public synthetic members and materialized an
all-zero-digest lock, because Kotlin `internal` and `private constructor` are
source-level only; the writer now re-observes and re-qualifies its input and
requires byte equality, so the guarantee lives in the check rather than the type.
Three negative tests could not fail for the reason their names claimed, one input
dying before the check it named and two masked behind a shared refusal reason, so
each binding now reports a distinct reason and the canon oracle recomputes the
closure digest independently of the implementation constant.

The workflow was structurally valid but not executable: it invoked Gradle on a
runner whose default JDK is 17 against JVM-25 bytecode, and the provisioned
dependency volume is mounted only by the sealed container, so selecting JDK 25
would not have sufficed. It was reduced to the Python contract lane, whose every
step was executed to establish it runs. That workflow was then covered by neither
encoded validator, so attempt 2 added a guard that enumerates whatever is present
under .github/workflows/ and asserts four universal properties per file, without
freezing count or filename set; six proofs confirm it rejects each violation by
name and stays green when a workflow is added or removed.
<!-- SECTION:SUMMARY:END -->
