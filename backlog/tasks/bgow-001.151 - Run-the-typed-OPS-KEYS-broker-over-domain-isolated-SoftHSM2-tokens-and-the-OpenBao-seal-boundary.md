---
id: BGOW-001.151
title: >-
  Run the typed OPS-KEYS broker over domain-isolated SoftHSM2 tokens and the
  OpenBao seal boundary
status: In Progress
assignee:
  - '@codex-manager'
created_date: '2026-09-11 06:35'
updated_date: '2026-09-29 18:45'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.130
  - BGOW-001.05
  - BGOW-001.22
  - BGOW-001.63
  - BGOW-001.70
references:
  - docs/components/ops-keys.md
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/work-packages.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/governance/decisions/DEC-030.md
  - baseline/versions.lock
  - docs/requirements/acceptance-criteria.md
  - docs/components/ops-iam.md
  - docs/components/ops-platform.md
modified_files:
  - infra/key-management
  - infra/iam/compose.yaml
  - infra/iam/spire
  - infra/iam/spire-keymanager
  - go.work.sum
parent_task_id: BGOW-001
type: task
ordinal: 83500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: the key-broker execution unit runs over digest-pinned, domain-isolated SoftHSM2 tokens as the sole general PKCS#11 caller, with the transport-edge token and the OpenBao seal boundary exactly as OPS-KEYS requires; applications reach keys only through the typed remote broker API, and the complete key-provider runtime-test and negative-oracle registries run against the real running services, so BGOW-001.85 binds executed results rather than absent ones.
requirement_ids: SRV-013; SRV-030; SEC-001; OPS-001; SUP-001
acceptance_ids: ACC-013; ACC-038; ACC-041; ACC-058
contract_ids: CTR-036; CTR-021
component_ids: OPS-KEYS; OPS-PLATFORM
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The key-broker execution unit (release artifact oci-key-broker) runs as an OCI image under the WP-10 OCI rules and is the sole general PKCS#11 caller. It loads the digest-pinned SoftHSM2 module and holds isolated token profiles for every canonical non-seal domain and for the distinct application/identity, projection, release, transparency-log, three witness and evidence broker domains. Every key is generated from the OS CSPRNG with CKA_EXTRACTABLE=false and has no backup, export or fallback. The transport-tls-edge single-key token and its PIN, delivered 0600 on tmpfs, serve only the BGOW-001.86 edge for TLS 1.3 CertificateVerify. The openbao-seal token is reachable only by the digest-pinned OpenBao 2.6.x through the pinned PKCS#11 plugin, for auto-unseal and wrapping only; a one-use run-scoped manager initializer is destroyed after use, and the placeholder OpenBao binding in infra/iam/compose.yaml is replaced or removed. The manager-side steps - the run-scoped 256-bit OS-CSPRNG seal PIN, the one-use initializer and the 0600 tmpfs secret delivery - are delivered as OPS-KEYS artefacts inside this task's declared paths and driven by this task's own smoke drive; BGOW-001.86 wires them into the WP-10 platform lifecycle, and this task writes no scripts/platform path.
- [ ] #2 Applications reach keys only through a typed remote API: opaque key-ID sign, MAC, decrypt and key-agreement operations over mTLS whose authorization is bound to the verified workload identity accepted in BGOW-001.63. A typed remote client exposes the existing opaque operation interface, and both it and the existing in-process key-material implementation (at c1cf4ea9, bg.openwallet.infra.keys.TypedKeyBroker) implement one extracted opaque operation interface. The interface, its value types and the remote client form a deployable client closure that contains no in-process key-material class; the key-broker unit's image and every class reachable from its entry point exclude the in-process implementation, the remote client never falls back to it, and a test proves both. A guard in this task's declared paths fails if any registered component other than OPS-KEYS gains a main-source or compiled main-class reference to the in-process implementation beyond the six consumers that hold one at c1cf4ea9: ADP-RP-ACCESS-CA, OPS-EVIDENCE, SVC-RPREG, SVC-STATUS, SVC-TRUST and SVC-VAL. This task migrates no consumer: BGOW-001.134 migrates SVC-STATUS, SVC-TRUST and SVC-VAL, BGOW-001.135 migrates SVC-RPREG and ADP-RP-ACCESS-CA, BGOW-001.153 migrates OPS-EVIDENCE, and BGOW-001.87 enforces that no deployable unit contains or reaches the in-process implementation; test source sets and non-deployable integration harnesses may keep using it. A change this task needs outside its declared paths blocks the task with the exact path named before any write.
- [ ] #3 The complete synthetic-key-provider-v1 runtime_test_registry (all 9 entries) and negative_oracle_registry run against the real running broker, SoftHSM2 tokens and OpenBao. Their results and the OpenBao and provider image pull receipts, each binding the registry manifest, config and layer digests, are content-addressed and bound to the exact candidate. These are the inputs BGOW-001.85 binds. For the SPIRE KeyManager plugin dependency closure only, this task may change `infra/iam/spire-keymanager/go.mod`, its OPS-IAM-registered native lock `infra/iam/spire-keymanager/go.sum`, and the OPS-IAM-registered root lock `go.work.sum`, as needed to resolve and verify that module in the root Go workspace. Every changed dependency and added checksum must be supported by the resolved closure and candidate-bound workspace verification. Preserve every checksum row present at the task base in both sum files; do not remove or change unrelated rows, module metadata, locks, or pins. This task must not write `infra/key-management/locks/synthetic-key-provider-v1.lock.json`, which BGOW-001.85 owns.
- [ ] #4 The task declares its token, OpenBao and broker-state teardown surfaces for the BGOW-001.148 inventory, and a token, unseal material or broker state surviving teardown fails the drive. All prior test names and oracles are retained, and the count of test names is not lower than at the base; a deleted or weakened test is a lost regression.
- [ ] #5 A human executes an opaque key-ID signing request through the running broker over mTLS, a refused wrong-workload request and an inspection of the SoftHSM2 tokens and the OpenBao seal showing no exportable key in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 The early live startup follows the canonical order: manager seal-token initialization, OpenBao, OPS-KEYS restricted bootstrap mode, pinned SPIRE through the project Go KeyManager plugin and the first broker SVID, then atomic destruction of the run/profile/audience-bound bootstrap credential and disablement of its endpoint before any realm, transport or run-bootstrap operation. The credential permits only spire-upstream-ca CA operations; normal typed operations use verified SPIFFE mTLS. Real positive and missing, expired, revoked or reused bootstrap-credential refusals prove this boundary, with no file, in-process, direct-SPIRE-PKCS11 or workload-socket fallback. All existing normal-operation runtime tests, negatives and teardown acceptance remain mandatory before engineering completion.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Package the existing typed broker as the key-broker OCI unit over digest-pinned SoftHSM2 with one isolated token profile per canonical domain, wire the transport-edge token and the OpenBao seal boundary exactly as OPS-KEYS requires, and add a typed mTLS client bound to the verified workload identity beside the unchanged in-process implementation; the packaging tasks migrate their consumers and BGOW-001.87 enforces the global no-in-process-key-material invariant. Execute the complete key-provider runtime-test and negative-oracle registries against the running services and hand their content-addressed results and pull receipts to BGOW-001.85; for the SPIRE KeyManager plugin only, resolve its dependency closure in the root Go workspace and change `infra/iam/spire-keymanager/go.mod`, its registered native lock `infra/iam/spire-keymanager/go.sum`, and root `go.work.sum` only as required by that closure. Preserve all checksum rows present at the task base; add only closure-required checksums and do not remove or alter unrelated rows, module metadata, locks, or pins. Retain the resolved module graph and checksum delta as candidate-bound task evidence alongside the existing `make verify` receipt. Do not write `infra/key-management/locks/synthetic-key-provider-v1.lock.json`; BGOW-001.85 owns that implementation lock. The manager-side seal steps stay in this task's own root for BGOW-001.86 to wire into the platform lifecycle; any required change outside scope stops the task with the exact path named.

Deliver the early live identity producer needed by this task's own ordinary typed-operation smoke: manager seal-token initialization, pinned OpenBao, the broker's restricted bootstrap mode, and pinned SPIRE server/agent through the project Go KeyManager plugin in infra/iam/spire and infra/iam/spire-keymanager. The run/profile/audience-bound one-use credential authorizes only spire-upstream-ca CA operations; after the first broker SVID, atomically destroy it and disable the bootstrap endpoint. Then execute normal broker operations only over verified SPIFFE mTLS. Resolve and retain exact SPIRE image/plugin source, pull and build provenance for BGOW-001.152 to consume. This is a real producer implementation, not a claim that the existing IAM scaffolds or in-process G2 material supply it.

Before this task is accepted, run all nine provider runtime-test entries and all 33 negative oracles against the real services, including the pinned edge TLS 1.3 signer and missing-edge-PIN refusal in this task's component smoke under infra/key-management. Bootstrap-only success cannot defer normal-SVID mTLS, wrong-workload refusal, provider or teardown failures. Hand the real runtime/pull receipts and ordinary typed-operation interface to BGOW-001.85 for real transport-root/lock production, and the early SPIRE/KeyManager producer to BGOW-001.152 for its unchanged full workload, edge/helper, rollover and restore qualification. No scripts/platform edit or demo-domain service acceptance is claimed here.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Superseded attempt 1 history — preserved verbatim:
`````text

Attempt: 1
Worker branch: codex/bgow-001-151-attempt-1
Verification commands: infra/key-management/smoke.sh; make verify; git diff --check; automation/bin/swarm verify-candidate BGOW-001.151 --base A --candidate C

Attempt 1. Manager implements locally in isolated branch codex/bgow-001-151-attempt-1; only independent reviewer is Codex 6 Sol Max. Before work, current infra/key-management has the in-process JCA TypedKeyBroker, catalogue, workload SVID policy and G1 lock admission, but no deployable PKCS#11 broker or Dockerfile. infra/iam/compose.yaml still contains a placeholder OpenBao service. These observations require verification against the exact base.

Verification: task-owned live SoftHSM2/OpenBao/mTLS smoke and all nine runtime tests plus exact negative-oracle registry; existing OPS-KEYS tests with no lost names; make verify on exact candidate; git diff --check; independent exact-C review. Resolve image/module/plugin digests and retain content-addressed receipts outside the source candidate. Check free disk before pulls/builds and keep at least 10 GiB beyond estimated peak.

Scope is only infra/key-management and infra/iam/compose.yaml. No consumer migration and no implementation lock in this task. If a required change falls outside scope, stop before writing that path and record the exact blocker.

Recovery 2026-09-26: no candidate commit or acceptance exists for the interrupted first attempt. Uncommitted source remains preserved in .worktrees/bgow-001-151-a1 and must be reassessed and adopted against a fresh active checkpoint only after the current recovery plan passes independent review. Claude Opus 5.5 xhigh is selected for resumed implementation; its Agent Workers access currently fails with revoked OAuth authentication. This note is not verification evidence.
`````

Superseded attempt: 2
Superseded worker branch: codex/bgow-001-151-attempt-2
Superseded verification commands: infra/key-management/smoke.sh; make verify; git diff --check; automation/bin/swarm verify-candidate BGOW-001.151 --base A --candidate C
Superseded CRCP Phase A: TRIGGERED
Superseded CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.151/2/crcp-phase-a/CRCP-PHASE-A.md
Superseded CRCP Phase A SHA-256: 3725359fba134d6aa1c34f8da62317aa129bc9162e658dbd9103562067efc99a

The attempt-2 implementation worktree and receipts remain preserved at `/home/user/work/bg-open-wallet/.worktrees/bgow-001.151-attempt-2` and `/home/user/bgow-scratch/evidence/BGOW-001.151/2/`. Initial pre-work found no known contract blocker, but the later bounded exact-contract diagnosis established that required workspace validation consumes root `go.work.sum`, omitted from the prior scope. No candidate C or full task gate was produced. The focused diagnosis could not run its isolated Go test because the container has no Go binary (exit 127), and it performed no toolchain pull. See `/home/user/bgow-scratch/evidence/BGOW-001.151/2/bgow151_continue/READONLY-CONTRACT-DIAGNOSIS.json` (SHA-256 `ff0f242c17a5d06973923433f819df2cdef9079ea12279b45733d05e99343d8d`). The next activation remains attempt 3 after the consolidated plan P passes its required validation and independent review; prepare a fresh CRCP Phase A against that committed contract.

Plan REWORK — B1 (registered module checksum lock omitted by plan), exact P `3a82e7c736967de386d0bed3578b8da241bcbd29`; the review found `infra/iam/spire-keymanager/go.sum` missing from the permitted SPIRE dependency-closure checksums and found the prior nine-row `go.work.sum` deletion unproven. Review: `/home/user/bgow-scratch/evidence/BGOW-001.151/plan-3/bgow151_plan_review/REVIEW.md`, SHA-256 `43be9acfccfa0a72cbbfb48e1e3213ae8f84cf352c04ae88d6fa3c079e9ee6a`. Attempt-2 worktree and receipts remain preserved under `.worktrees/bgow-001.151-attempt-2` and `/home/user/bgow-scratch/evidence/BGOW-001.151/2/`.

Attempt: 3
Worker branch: codex/bgow-001-151-attempt-3
Verification commands: infra/key-management/smoke.sh; make verify; git diff --check; automation/bin/swarm verify-candidate BGOW-001.151 --base A --candidate C
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/user/bgow-scratch/evidence/BGOW-001.151/3/crcp-phase-a/CRCP-PHASE-A.md
CRCP Phase A SHA-256: db1a663421de7aafe9095738b9f0899373e01bcc5fdf1ce8390070ecfa42cfa4
<!-- SECTION:NOTES:END -->
