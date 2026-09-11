---
id: BGOW-001.152
title: >-
  Issue SPIFFE workload identity from SPIRE through the project KeyManager
  plugin and the broker
status: To Do
assignee: []
created_date: '2026-09-11 06:36'
updated_date: '2026-09-11 06:36'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.151
  - BGOW-001.86
  - BGOW-001.130
references:
  - docs/components/ops-iam.md
  - docs/components/ops-keys.md
  - docs/components/ops-platform.md
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/work-packages.md
  - baseline/versions.lock
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/governance/decisions/DEC-030.md
modified_files:
  - infra/iam/spire
  - infra/iam/spire-keymanager
  - infra/iam/compose.yaml
  - infra/key-management
  - infra/platform
parent_task_id: BGOW-001
type: task
ordinal: 86100
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: SPIRE is pinned, pulled and run, its CA signs only through the project KeyManager plugin and the broker, every active FULL workload receives SPIFFE X.509 SVIDs valid for at most 24 hours without a workload Docker socket, and the edge reaches every upstream over exact SPIFFE-ID mTLS.
requirement_ids: GOV-002; SRV-013; SRV-030; SEC-001
acceptance_ids: ACC-058; ACC-041
contract_ids: CTR-035; CTR-036; CTR-021
component_ids: OPS-IAM; OPS-KEYS; OPS-PLATFORM
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 SPIRE server and agent are pinned by exact image digest and pulled into the offline closure with a pull receipt that binds the registry manifest, config and layer digests. This accepted evidence resolves the FULL SPIRE_IMAGE_PULL_RUN release-disposition row; a refusal, missing-pin, floating, placeholder or zero-digest receipt is not admissible.
- [ ] #2 The SPIRE server CA signs only through the project Go KeyManager plugin, which calls the BGOW-001.151 broker workload-identity domain with the spire-upstream-ca key. The run-scoped bootstrap credential is destroyed after the first SVID, there is no disk- or memory-held CA key and no direct SPIRE CA PKCS#11 access, and the plugin is the reproducible extension-spire-keymanager artefact (release artifact extension-spire-keymanager-plugin) with its source, SBOM and provenance inputs.
- [ ] #3 Registration entries exist for exactly the active FULL workload set, with no static leaf template. X.509 SVIDs are valid for at most 24 hours and rotate before expiry, and workload attestation uses no Docker socket. The broker and every Kotlin and Go workload switch to SVID mTLS; Nginx and third-party daemons use SPIFFE Helper with a file SVID and atomic reload.
- [ ] #4 The edge routes every static authority/path mapping to its upstream over SPIFFE mTLS with exact upstream SPIFFE-ID authorization, trusts no forwarded identity and has no plaintext or file fallback. A missing, expired, cross-trust-domain or wrong upstream identity, a static credential and a reused bootstrap credential are each refused, each with its own test. All prior test names and oracles are retained, and the count of test names is not lower than at the base; a deleted or weakened test is a lost regression.
- [ ] #5 If SPIRE workload attestation cannot work without a workload Docker socket, the task stops BLOCKED with evidence instead of weakening the attestation or socket boundary.
- [ ] #6 A human executes inspecting the SVIDs issued to the running workloads with their at-most-24-hour validity and rotation, and observing the edge refuse a wrong-identity upstream hop, in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Pin and pull SPIRE, build the project Go KeyManager plugin on the BGOW-001.130 Go module registration and run the SPIRE server CA through it and the broker workload-identity domain. Register exactly the active FULL workloads, attest them without a workload socket, move the broker and every workload to SVID mTLS and switch every edge upstream to exact SPIFFE-ID mTLS. Stop BLOCKED with evidence if socket-free attestation is impossible.
<!-- SECTION:PLAN:END -->
