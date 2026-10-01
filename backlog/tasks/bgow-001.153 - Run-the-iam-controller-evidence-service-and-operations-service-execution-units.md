---
id: BGOW-001.153
title: >-
  Run the iam-controller, evidence-service and operations-service execution
  units
status: To Do
assignee: []
created_date: '2026-09-11 06:36'
updated_date: '2026-10-01 16:43'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.84
  - BGOW-001.152
  - BGOW-001.06
  - BGOW-001.07
  - BGOW-001.09
  - BGOW-001.23
  - BGOW-001.70
references:
  - docs/components/ops-iam.md
  - docs/components/ops-evidence.md
  - docs/components/ops-obs.md
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/work-packages.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/governance/decisions/DEC-030.md
modified_files:
  - infra/iam/src
  - infra/iam/build.gradle.kts
  - infra/iam/Dockerfile
  - infra/iam/compose.yaml
  - infra/evidence
  - infra/observability
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 86200
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: the iam-controller, evidence-service and operations-service execution units run in the demo composition through their bounded Compose profiles, which the BGOW-001.86 bring-up starts, behind Keycloak and SVID mTLS, so privileged approvals, protected evidence and allowlisted audit signals are decided and recorded by running units that sign only through the broker.
requirement_ids: GOV-002; GOV-003; SRV-012; SRV-013; SRV-030; DAT-001; DAT-003
acceptance_ids: ACC-013; ACC-033; ACC-042; ACC-058; ACC-065
contract_ids: CTR-035; CTR-036; CTR-037; CTR-038
component_ids: OPS-IAM; OPS-EVIDENCE; OPS-OBS
journey_ids: J-20; J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The iam-controller OCI unit (release artifact oci-iam-controller) runs the accepted separation-of-duties, four-eyes, certification and break-glass governance over PostgreSQL behind the BGOW-001.84 Keycloak and SVID mTLS. An approval authorizes but never bypasses broker purpose, quorum or provider policy (CTR-036).
- [ ] #2 The evidence-service unit (release artifact oci-evidence-service) runs the accepted synthetic-evidence-v1 runtime and the two protected object classes accepted in BGOW-001.23 and BGOW-001.70 with a PostgreSQL index. It accepts CTR-038 submissions only from SPIFFE-authenticated producers, and its DSSE batches are signed through the broker. Migration: the OPS-EVIDENCE main sources that construct or reference the in-process key-material implementation at c1cf4ea9 - infra/evidence Composition.kt, EvidenceBatchStore.kt and ProtectedObjectStore.kt, including the in-process workload-SVID issuer Composition.kt provisions - switch to the BGOW-001.151 typed remote client and BGOW-001.152 SPIFFE SVIDs, the evidence-service image carries only the BGOW-001.151 client closure, and a test proves that no OPS-EVIDENCE main source or compiled main class references the in-process implementation; its test source set may keep using it.
- [ ] #3 The operations-service unit (release artifact oci-operations-service) runs the audit-ingest, detection-router and obs-lifecycle profiles for the allowlisted CTR-037 signals. It keeps the 30-day operational and 180-day security-audit expiry, the protected audit journal and the DSSE closure into OPS-EVIDENCE, and pins by digest any third-party collector it needs. BGOW-001.136 adds the SVC-INCIDENT profile to this same unit rather than a second image.
- [ ] #4 A static credential, an unknown SVID, a payload field, a mutation by AUDITOR and a cross-domain join are each refused with a typed reason, each with its own test. Each unit declares its stores and teardown surfaces for the BGOW-001.148 inventory. All prior test names and oracles are retained, and the count of test names is not lower than at the base; a deleted or weakened test is a lost regression. Each unit joins the demo composition only through its bounded Compose profile in infra/iam, infra/evidence or infra/observability, which the BGOW-001.86 bring-up starts; this task writes no infra/platform or scripts/platform path.
- [ ] #5 A human executes one MAKER then CHECKER privileged approval decided by the running iam-controller, following its evidence record in the evidence-service and its audit event in the operations-service, in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 Before this task’s engineering acceptance, produce distinct content-addressed live consumer results for BGOW-001.151 Plan matrix rows #04 SHARED_WITNESS_IDENTITY_POLICY_CONTROL_OR_ADMIN_DOMAIN_REJECTED, #09 WRONG_ARTEFACT_ID_AND_DSSE_PAYLOAD_TYPE_PAIR_REJECTED and #19 ROTATION_WITHOUT_DISTINCT_APPROVAL_REJECTED. Run the actual Keycloak-backed iam-controller and evidence-service over SPIFFE mTLS with the broker and witness admin boundaries: a shared witness identity/policy/control/admin grant is refused; an evidence DSSE artefact ID/payload-type mismatch is refused without batch acceptance; and a single-role, same-principal or otherwise non-distinct MAKER/CHECKER rotation cannot authorize or bypass broker policy. Prove corresponding valid separated and typed operations first, then capture exact candidate/run/profile, attempted escape, reason and unchanged privilege/evidence/key state. A broker-only subresult or an IAM fixture cannot close these consumer rows.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Package the accepted IAM governance, evidence runtime and observability profiles as their three canonical execution units, each with its own PostgreSQL store, SVID identity and bounded Compose profile, and route every privileged decision, evidence submission and audit signal through them with the broker as the only signer. Prove every refusal and teardown surface against the running units.

Extend this task’s existing three-unit smoke with named live results #04/#09/#19 from AC6. Use the actual IAM controller, Keycloak, broker and evidence service for witness-admin separation, evidence DSSE type binding and two-distinct-role rotation. Retain the present AC1–AC5 governance and human-demo behavior; hand candidate-bound causal results to .156 and .45 before this task is accepted.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
