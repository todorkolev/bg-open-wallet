---
id: BGOW-001.09
title: 'Integrate synthetic control plane, recovery and evidence boundaries'
status: Done
assignee: []
created_date: '2026-07-22 08:59'
updated_date: '2026-08-26 01:17'
labels:
  - feature
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.05
  - BGOW-001.06
  - BGOW-001.07
  - BGOW-001.08
  - BGOW-001.22
  - BGOW-001.23
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/data-and-events.md
  - docs/architecture/deployment.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-evidence.md
  - docs/components/ops-iam.md
  - docs/components/ops-keys.md
  - docs/components/ops-obs.md
  - docs/components/ops-platform.md
  - docs/components/svc-tlog.md
  - docs/components/svc-wit.md
  - docs/delivery/operations.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/evidence/README.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - integration/control-plane
  - settings.gradle.kts
  - >-
    infra/evidence/src/test/kotlin/bg/openwallet/infra/evidence/OpsEvidenceTest.kt
parent_task_id: BGOW-001
type: task
ordinal: 10000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: exercise IAM, keys, observability, evidence, transparency and platform boundaries as one isolated control plane with privileged-operation, failure, restore and no-production-admission matrices.
requirement_ids: GOV-001; GOV-003–GOV-004; DAT-001; DAT-003; SEC-001; SUP-001; OPS-001; SRV-012–SRV-015; SRV-018–SRV-019; SRV-028–SRV-030; SRV-032–SRV-033
acceptance_ids: ACC-011–ACC-015; ACC-019; ACC-026; ACC-033; ACC-035; ACC-038; ACC-040–ACC-043; ACC-057–ACC-058; ACC-062; ACC-065; ACC-068–ACC-070
contract_ids: CTR-013–CTR-014; CTR-034–CTR-038; CTR-042
component_ids: OPS-PLATFORM; OPS-IAM; OPS-KEYS; OPS-OBS; OPS-EVIDENCE; SVC-TLOG; SVC-WIT
journey_ids: J-10; J-20; J-22; J-27
risk_ids: R-08–R-13; R-16–R-18; R-21–R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Privileged operations require exact scoped approvals, separate roles and immutable audit/evidence across service, key and witness administration
- [x] #2 Injected key/token/IAM/database/telemetry/evidence/witness failures fail closed and clean synthetic rebuild/reseed/regenerate recovers without application/key backup
- [x] #3 Retention, deletion, restore and teardown tests prove no resurrection, shadow copy, cross-region/processor path, hidden external egress or production HA/RTO/RPO claim
- [x] #4 The complete active control plane proves the exact startup chain: manager seal-token initialization, OpenBao, OPS-KEYS bootstrap mode, one-use run/profile/audience-bound credential authorized only for spire-upstream-ca CA operations, SPIRE startup and first broker SVID, atomic credential destruction plus bootstrap-endpoint disablement, then realm/transport/run-bootstrap and every remaining typed operation over normal SPIFFE, followed by Keycloak, the exact Nginx/OpenSSL3 edge and all service READY checks; the direct-PKCS11 allowlist contains exactly the typed OPS-KEYS broker plus the seal boundary plus the single-key TLS 1.3 CertificateVerify edge exception, and no G2 fixture, other direct path, file/JWK/JKS fallback or workload Docker socket is admitted
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Attempt 1 completed the work and BLOCKED on one cross-task control — legitimate

All four ACs plus CTR-038 are implemented and uncommitted in the worktree:
- AC #1 exact scope/role approval allowlists with separate approvers; AC #2 independent fail-closed
  recovery for key/token/IAM/db/telemetry/evidence/witness with no application/key backup; AC #3
  exact restore/teardown allowlists (no resurrection/shadow/cross-region/egress/HA claim); AC #4 a
  digest-bound seven-component composition with the exact startup sequence and the exact three-entry
  PKCS#11 allowlist plus add/remove/reorder/bootstrap-disablement negative probes — proven as a
  property of the committed composition, no live orchestration attempted.
- CTR-038: real OPS-OBS identity and `audit-dsse-signer` flow through the OPS-KEYS broker into the
  OPS-EVIDENCE batch store; the operational-audit counterpart is now satisfied.

`make verify-build-foundation`, `provision-jvm-dependencies`, `git diff --check` all pass. Only
`./scripts/build/run-target.sh verify` fails, at `:ops-evidence:opsEvidenceTest`.

### The blocker, and why it is a control that must move with the state

`infra/evidence/.../OpsEvidenceTest.kt:1637` asserts `!declaration.satisfied` with the message *"the
counterpart artefact is declared satisfied while OPS-OBS has no runtime"*, and then proves the audit
store **rejects** submissions while the counterpart is unsatisfied.

That control was **correct for the prior state**: OPS-OBS had no runtime, so the counterpart had to
stay unsatisfied and the store had to stay closed. **BGOW-001.09 changes exactly that state** — it
gives OPS-OBS a real runtime (the CTR-038 audit flow) and satisfies the counterpart. The three
blocking deferrals it clears — `R-KEY-001`, `R-PRF-001`, `R-STK-006` in
`infra/observability/deferrals.tsv` — are **owned by BGOW-001.09** and name precisely this delivery.

So the assertion is not obsolete garbage; it is a state-guard that BGOW-001.09 legitimately
invalidates, exactly as BGOW-001.71/.72 updated controls when the state they guarded changed. The
worker correctly refused to touch it out of scope or to weaken it.

### Attempt 2 scope

`OpsEvidenceTest.kt` is now a declared path (exact file). Update **only** the now-obsolete
unsatisfied-state scenario to validate the **satisfied** state: the audit store now **admits** a
genuine OPS-OBS submission because the counterpart is satisfied by a real producer. **Preserve the
security control unchanged** — a *forged* `satisfied: true` with no real producer must **still** be
refused by the OPS-KEYS broker identity gate (the second control in that test). The update flips
"unsatisfied → rejects" to "satisfied → admits" while keeping "forged flag cannot bypass the broker".
Change nothing else in OPS-EVIDENCE. If the production store also needs a change to admit the
satisfied class, stop and report — do not touch other `infra/evidence` files.

## Attempt 2 FAILED review on one oracle finding — AC #1 scopes derive from production

**11 of 12 review items PASS.** Confirmed by the reviewer's own mutations: the AC #4 startup order
and the exact three-entry PKCS#11 allowlist redden on reorder / added path / removed edge exception;
the CTR-038 counterpart transition is correct and the forge-control survives (counterpart-not-
satisfied reddens, broker-identity-disabled loses `WRONG_IDENTITY` and reddens); all seven fail-
closed recovery classes redden independently; restore/teardown absence allowlists hold; registration,
scope and process clean. Keep all of it.

### The finding (BLOCKING) — AC #1 canonical scopes lack an independent oracle
`Canon.kt:34` defines independent **role** literals but **no scope literals**. The AC #1 test
(`ControlPlaneTest.kt:102`) constructs approvals from the **production** value `operation.scope`
(`Privilege.kt:20`), so a wrong production scope stays green. The reviewer changed production
`SERVICE_RESTART` scope to `service:DRIFTED-COMPONENT:restart` and the "exact-scope" test still
passed:
```
PROOF AC1 operations=6 exact-scopes=accepted wrong-scopes=refused merged-roles=refused
PASS privileged-operation-matrix assertions=26
```
This is the completeness-from-implementation defect: the exact-scope allowlist derives its expected
values from the implementation it checks.

**Fix:** add an **independent scope literal per operation** to `Canon.kt` — exactly as the roles are
already done there — and assert production's scope set **equals** that literal set (set equality), so
a drifted or added/removed production scope reddens. The roles are the model; make the scopes match.
Prove it: with the fix, changing any production `operation.scope` must redden the AC #1 test.

Only the AC #1 scope oracle is at issue; change nothing else.

## Attempt 3 PASSED the scope oracle but FAILED a new item — AC #1 expiry guard unexercised

Attempt 3 (candidate `9e49b406`) **closed the attempt-2 scope-oracle finding**: independent
review item 2 PASS — `Canon.operationScopes` literal map + `actualScopes == Canon.operationScopes`
equality, mutation-proven (drift a production scope -> `privileged operation/scope allowlist
derives from implementation` reddens, revert -> green). Items 1, 3, 5, 6 PASS; the full sealed
gate is green (`BUILD SUCCESSFUL`, `B10 ... passed`, `git diff --check` clean). Keep all of it.

### The finding (BLOCKING, review item 4) — the expiry guard is not attacked
Production `Privilege.kt:84-85` rejects any approval that is not still valid with
`PrivilegedRejectionReason.EXPIRED_APPROVAL`. The AC #1 `privileged-operation-matrix` exercises
`WRONG_SCOPE`, `MERGED_ROLE_OR_SUBJECT`, `WRONG_ROLE_SET` and `UNKNOWN_OPERATION`, but **never
`EXPIRED_APPROVAL`**: every approval is built with `expiresAt = now.plusSeconds(300)` and every
call uses `now`, so the expiry branch is never taken. Confirmed by inspection: no `EXPIRED`,
`expir`, `minusSeconds` or before-`now` approval anywhere in the test tree. Deleting the
production expiry check would leave the suite green — the guard is labelled, not attacked.

AC #1 requires *exact scoped approvals*, and expiry validity is part of an approval being exact;
the matrix must prove every privileged rejection reason.

**Fix (test-only, `ControlPlaneTest.kt`):**
1. Add an expired-approval probe in the per-operation loop: build the valid approvals but with
   `expiresAt = now` (or `now.minusSeconds(1)`), and assert
   `expectPrivilege(PrivilegedRejectionReason.EXPIRED_APPROVAL)`.
2. Make the oracle self-completing: collect the rejection reasons the matrix exercises and assert
   that set **equals** `PrivilegedRejectionReason.entries.toSet()`, so a future production reason
   that has no probe reddens (the same literal+equality shape now used for scopes and roles).
Prove the two-part bar: with the fix, removing the production expiry check
(`Privilege.kt:84-85`) must redden the AC #1 test; intact must stay green.

Change nothing else; do not weaken any existing assertion.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Compose the already implemented platform services without duplicating ownership. Prove the full active order from seal initialization through OpenBao and OPS-KEYS CA-only bootstrap mode, SPIRE startup/first broker SVID, atomic credential destruction and bootstrap-endpoint disablement, then all realm/transport/run-bootstrap and remaining broker operations over normal SPIFFE before Keycloak, the exact edge and complete control-plane readiness. Admit exactly three direct-PKCS11 boundary classes: the typed OPS-KEYS broker, the isolated edge read/TLS 1.3 CertificateVerify path and the separate seal boundary; reject every G2 fixture, any fourth direct path, direct active-SPIRE CA path and file/JWK/JKS/software fallback. Run role/key/failure-domain matrices and deterministic restore/teardown drills, validate immutable evidence and alert linkage, and prove every production, real-data, certified-custody and external-processor knob is absent or rejected.
<!-- SECTION:PLAN:END -->




## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 4
Worker branch: codex/bgow-001-09-attempt-4
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 4
Assigned base: e4610ad55253a91d8c284043e4632cc6be062ca1
Candidate commit: 505bdcc7384da587971792017d2e37ee13dac73d
Reviewed candidate: 505bdcc7384da587971792017d2e37ee13dac73d
Review verdict: PASS
Verification result: PASS
Integration commit: 505bdcc7384da587971792017d2e37ee13dac73d
<!-- SECTION:SUMMARY:END -->
