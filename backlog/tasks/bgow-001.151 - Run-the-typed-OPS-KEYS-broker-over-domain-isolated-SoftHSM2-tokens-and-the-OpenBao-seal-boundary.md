---
id: BGOW-001.151
title: >-
  Run the typed OPS-KEYS broker over domain-isolated SoftHSM2 tokens and the
  OpenBao seal boundary
status: To Do
assignee: []
created_date: '2026-09-11 06:35'
updated_date: '2026-09-11 06:36'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.83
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
modified_files:
  - infra/key-management
  - scripts/platform
  - infra/iam/compose.yaml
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
- [ ] #1 The key-broker execution unit (release artifact oci-key-broker) runs as an OCI image under the WP-10 OCI rules and is the sole general PKCS#11 caller. It loads the digest-pinned SoftHSM2 module and holds isolated token profiles for every canonical non-seal domain and for the distinct application/identity, projection, release, transparency-log, three witness and evidence broker domains. Every key is generated from the OS CSPRNG with CKA_EXTRACTABLE=false and has no backup, export or fallback. The transport-tls-edge single-key token and its PIN, delivered 0600 on tmpfs, serve only the BGOW-001.86 edge for TLS 1.3 CertificateVerify. The openbao-seal token is reachable only by the digest-pinned OpenBao 2.6.x through the pinned PKCS#11 plugin, for auto-unseal and wrapping only; a one-use run-scoped manager initializer is destroyed after use, and the placeholder OpenBao binding in infra/iam/compose.yaml is replaced or removed.
- [ ] #2 Applications reach keys only through a typed remote API: opaque key-ID sign, MAC, decrypt and key-agreement operations over mTLS whose authorization is bound to the verified workload identity accepted in BGOW-001.63. A typed remote client exposes the existing opaque operation interface, and the in-process key-material implementation becomes test-only; a guard fails if any deployable main source set of a registered component can reach it. A required consumer edit outside this task's declared paths blocks the task with the exact path named before any write.
- [ ] #3 The complete synthetic-key-provider-v1 runtime_test_registry (all 9 entries) and negative_oracle_registry run against the real running broker, SoftHSM2 tokens and OpenBao. Their results and the OpenBao and provider image pull receipts, each binding the registry manifest, config and layer digests, are content-addressed and bound to the exact candidate. They are the inputs BGOW-001.85 binds; this task writes no implementation lock.
- [ ] #4 The task declares its token, OpenBao and broker-state teardown surfaces for the BGOW-001.148 inventory, and a token, unseal material or broker state surviving teardown fails the drive. All prior test names and oracles are retained, and the count of test names is not lower than at the base; a deleted or weakened test is a lost regression.
- [ ] #5 A human executes an opaque key-ID signing request through the running broker over mTLS, a refused wrong-workload request and an inspection of the SoftHSM2 tokens and the OpenBao seal showing no exportable key in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Package the existing typed broker as the key-broker OCI unit over digest-pinned SoftHSM2 with one isolated token profile per canonical domain, wire the transport-edge token and the OpenBao seal boundary exactly as OPS-KEYS requires, and replace in-process key access with a typed mTLS client bound to the verified workload identity. Execute the complete key-provider runtime-test and negative-oracle registries against the running services and hand their content-addressed results and pull receipts to BGOW-001.85; write no lock. Any required consumer change outside scope stops the task with the exact path named.
<!-- SECTION:PLAN:END -->
