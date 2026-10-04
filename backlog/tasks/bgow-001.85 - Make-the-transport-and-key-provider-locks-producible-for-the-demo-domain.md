---
id: BGOW-001.85
title: Produce the synthetic transport and key-provider locks for the demo domain
status: In Progress
assignee:
  - '@bgow-85-implementation-opus55-a1'
created_date: '2026-09-08 15:04'
updated_date: '2026-10-04 06:35'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.81
  - BGOW-001.144
  - BGOW-001.05
  - BGOW-001.22
  - BGOW-001.62
  - BGOW-001.151
  - BGOW-001.168
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/ops-platform.md
  - docs/components/ops-keys.md
  - docs/requirements/cross-cutting.md
modified_files:
  - infra/key-management
  - infra/platform
  - scripts/platform
  - integration/release
  - scripts/release/test_finalization.py
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 85000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the synthetic transport lock and the key-provider lock are written from real digest-pinned edge, DNS and provider artefacts instead of being frozen absent, the admission-order cycle between them is resolved by a documented owner order, and the oracles that asserted their absence assert their validity.
Ownership: The current producer order is BGOW-001.151, BGOW-001.85, BGOW-001.86, then BGOW-001.83 revalidation and BGOW-001.152 full identity qualification. It keeps shared-root writers serial while producing the real transport inputs before the emulator live smoke.
requirement_ids: SRV-014; SRV-030; SEC-001; OPS-001; SUP-001
acceptance_ids: ACC-013; ACC-014; ACC-038; ACC-058
contract_ids: CTR-021; CTR-036
component_ids: OPS-PLATFORM; OPS-KEYS
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The synthetic transport and key-provider locks exist and validate against the inherited synthetic-run-transport-v1 schema carrying BGOW-001.144's CoreDNS member and the byte-identical synthetic-key-provider-v1 schema with their unchanged profile, overlay and owner constants, which BGOW-001.81 pairs with them for FULL. They bind the exact pulled CoreDNS, nginx edge, OpenBao and provider image digests and the PKCS#11 edge signer; a missing pull receipt or a lock whose CoreDNS, nginx, OpenBao or provider digest differs from the pinned image is refused. This evidence resolves OWNER_LOCK_1, OWNER_LOCK_3, NGINX_EDGE_IMAGE_PULL_RUN and OPENBAO_IMAGE_PULL_RUN in the FULL disposition contract. It consumes the BGOW-001.151 pull receipts, all nine executed runtime-test results and the exact 33-row provider/consumer result manifest; it requires all 26 producer-independent live provider PASS records and exactly seven #05/#06/#08/#18/#20/#28/#29 PENDING_PRODUCER records with complete non-live capability/contract-test receipts and the matrix's later provider owners, and rejects any missing, failed, partial or wrong-reason result among the 26, missing/failing capability, extra pending row, false temporal PASS or row/name/order/later-owner allocation drift. It records the manifest content digest, candidate SHA and exact matrix comparison in this task’s accepted evidence/Final Summary, rather than adding a lock field. It writes the byte-identical-schema key-provider lock with status ACCEPTED_KEY_PROVIDER_INPUT only when every runtime_test_registry entry has an accepted real-runtime result and the exact 26 live PASS plus seven honest pending-provider handoffs and complete broker capabilities above are proven. This lock accepts pinned provider input and the 33-name inventory, not seven future live provider outcomes; no ordinary traffic or temporal decision is authorized by an unsigned prospective horizon. The lock’s negative_oracle_registry is only the unchanged name inventory; pending provider and later consumer results remain explicit, and BGOW-001.45 must close every one before its engineering acceptance.
- [ ] #2 The admission-order cycle between the transport lock and the key-provider lock is resolved by an explicit documented owner order recorded in the runtime README, not by an unchecked file; reversing that order is refused
- [ ] #3 The tests and runtime README that froze both locks as absent now assert them present and valid and reject a tampered or foreign-input lock; a negative check demonstrates the rejection
- [ ] #4 This task delivers no surface of its own; its result becomes human-visible as TLS termination and name resolution at every demo host in the demo domain edge task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Decide and document the lock admission order, produce both locks from the real digest-pinned artefacts using the CoreDNS field the contract producer added, and invert the absence oracles into validity oracles with a tamper negative. This task owns the locks; the running edge belongs to the demo-domain task.

Consume BGOW-001.151's completed real provider runtime/pull receipts and post-bootstrap normal-SPIFFE typed broker operations to produce the actual transport root/edge material and accepted provider/transport locks in the declared owner order. Require the first broker SVID and destroyed bootstrap credential before transport operations; no fixture or not-yet-qualified provider result substitutes for these inputs. Hand exact root, image and lock bindings to BGOW-001.86, which owns the running DNS/edge and run-bootstrap orchestration. Shared scripts/platform work precedes BGOW-001.83 revalidation in this round.

Read the committed BGOW-001.151 Plan matrix and its candidate-bound 33-row result manifest. Compare exact canonical name/order, all 26 live provider results, seven distinct PENDING_PRODUCER records and complete non-live capability receipts, plus the exact later provider and consumer owner sets; bind that comparison, the CURRENT accepted upstream producer set (the .151 image/candidate and manifest digest as re-emitted by BGOW-001.168, naming the .151 digest it supersedes) durably in this task’s accepted evidence. No pending temporal row may be reported as PASS, and its contract-only test may not substitute for a live result. Any root/certificate material selected before .86 is prospective until .86 verifies and durably writes the same signed run horizon; mismatch rejects the run and its dependent inputs. Do not infer a consumer PASS from a name copied into the provider lock or invent a new lock-schema field. Keep the existing nine real-runtime-result admission and hand the accepted manifest digest to BGOW-001.45.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.

Scope and input note (found by the exact-P preparation; the only Plan change): committing the two accepted locks makes `scripts/release/test_finalization.py` test_real_repository_discovery_reaches_absent_owner_lock (first absent owner lock `infra/key-management/locks/synthetic-key-provider-v1.lock.json`) false, because the first absent selected owner lock becomes `infra/platform/local/locks/synthetic-release-run-context-v1.lock.json`; this task therefore also declares that exact test file and changes only that expected path while keeping its can-fail negative, and any other path outside the declared fence stops for scope review. The CoreDNS 1.14.6 image is not part of the BGOW-001.151/BGOW-001.168 registry set and has no pin or pull receipt: this task performs one admitted pull of the official image by digest, records the receipt and binds that digest in the transport lock; no existing image is rebuilt, repaired or relocked.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker identity: bgow-85-implementation-opus55-a1 (Claude Opus 5.5 xhigh; NEW first-attempt worker; native registered worktree; host-authenticated local profile)
Worker branch: codex/bgow-001-85-attempt-1
Expected worker worktree: REUSED carrier /workspaces/bg-open-wallet/.worktrees/bgow-001.151-attempt-12 (container Git cwd; host alias /home/user/work/bg-open-wallet/.worktrees/bgow-001.151-attempt-12); the directory name is historical (BGOW-001.151 attempt 12 and BGOW-001.168 attempt 4; the branches codex/bgow-001-151-attempt-12 at C14 bfadd839 and codex/bgow-001-168-attempt-4 at C4 b63c6999 stay untouched); the checked-out branch becomes codex/bgow-001-85-attempt-1, created from A1 by the manager after A1 with a plain git switch -c
Verification commands: automation/bin/swarm preflight --phase pre-work --task BGOW-001.85 --base A1 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.85/1/bgow-85-implementation-opus55-a1; cheap focused checks first: python3 -B -m unittest scripts.platform.test_lock_admission_runtime scripts.platform.test_tls_matrix; python3 -B -m unittest discover -s scripts/release -p 'test_finalization.py'; the sealed focused :ops-keys lane as derived for BGOW-001.168 only if OpsKeysTest.kt or ProviderLock.kt changes; the one automated smoke drive over this task's own outputs (AC 4, command named in the worker's Phase B plan); git diff --check A1..C1; automation/bin/swarm preflight --phase pre-candidate --task BGOW-001.85 --base A1 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.85/1/bgow-85-implementation-opus55-a1 (after the frozen CRCP Phase B); automation/bin/swarm verify-candidate BGOW-001.85 --base A1 --candidate C1; make verify only when ROOT admits it
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.85/pprime-validation-20261004-sonnet55-a1/CRCP-PHASE-A.md
CRCP Phase A SHA-256: d0f63c3755cdece881f2b0b6ab84b22624fbe64653d74ede058bd6e252da124c
Plan lineage (input evidence, not a dispatch field): the Plan and scope are the task-only commit a5c7ed2ef5a0de360c2c5b218315bef30b3d86c9 on 5bb87aff29017967f0aa6acaade575eba9011c65; the CoreDNS 1.14.6 digest lookup and image pull and the scripts/release/test_finalization.py expected-path flip are worker implementation inside that Plan; the sealed preparation packet is /home/user/bgow-scratch/evidence/BGOW-001.85/preparation-20261004-sonnet55-a1 (SHA256SUMS sha256 a44f1507efa3862dd045ba07b01e5162e81d37d038f2a2ab9fce7d7d1c76a4fd).
<!-- SECTION:NOTES:END -->
