---
id: BGOW-001.152
title: >-
  Issue SPIFFE workload identity from SPIRE through the project KeyManager
  plugin and the broker
status: To Do
assignee: []
created_date: '2026-09-11 06:36'
updated_date: '2026-10-04 22:58'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.151
  - BGOW-001.86
  - BGOW-001.130
  - BGOW-001.83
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
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 86100
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: SPIRE is pinned, pulled and run, its CA signs only through the project KeyManager plugin and the broker, every active FULL workload has a registration entry for SPIFFE X.509 SVIDs valid for at most 24 hours, attested without a workload Docker socket, and the edge reaches every upstream over exact SPIFFE-ID mTLS.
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
- [ ] #3 Registration entries exist for exactly the active FULL workload set, with no static leaf template. X.509 SVIDs are valid for at most 24 hours and rotate before expiry, and workload attestation uses no Docker socket. This task verifies and preserves the broker SVID mTLS path established by BGOW-001.151 and owns the edge SVID mTLS and SPIFFE Helper integration; every other Kotlin and Go workload switches in the task that packages it through that task's key-custody and SPIFFE mTLS criteria, and BGOW-001.87 verifies all running workloads together. This task provides the SPIFFE Helper file-SVID and atomic-reload mechanism for Nginx and third-party daemons and applies it to the edge.
- [ ] #4 The edge routes every static authority/path mapping to its upstream over SPIFFE mTLS with exact upstream SPIFFE-ID authorization, trusts no forwarded identity and has no plaintext or file fallback. A missing, expired, cross-trust-domain or wrong upstream identity, a static credential and a reused bootstrap credential are each refused, each with its own test. All prior test names and oracles are retained, and the count of test names is not lower than at the base; a deleted or weakened test is a lost regression.
- [ ] #5 If SPIRE workload attestation cannot work without a workload Docker socket, the task stops BLOCKED with evidence instead of weakening the attestation or socket boundary.
- [ ] #6 A human executes inspecting the SVIDs issued to the running workloads with their at-most-24-hour validity and rotation, and observing the edge refuse a wrong-identity upstream hop, in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #7 The canon-mandatory SPIRE qualification tests run against the real SPIRE server and agent, the KeyManager plugin and the BGOW-001.151 broker, each with its own test: cold start; total trust-domain restore; a missing, an expired and a revoked bootstrap credential; intermediate CA rotation; federation-bundle overlap across that rotation; broker or SoftHSM2 outage, during which no SVID is issued from any disk, memory or local-key fallback; no-export of every CA key; and clean restore. Live SVID and bundle rollover is exercised for a java-spiffe client, a go-spiffe client, the Nginx edge through SPIFFE Helper, a PostgreSQL client and a long-running stream, and a stale bundle or failed reload removes that workload from readiness. HA leader failover is not exercised and no HA claim is made, because production HA remains gated under WP-90 in docs/delivery/work-packages.md.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Pin and pull SPIRE, build the project Go KeyManager plugin on the BGOW-001.130 Go module registration and run the SPIRE server CA through it and the broker workload-identity domain. Register exactly the active FULL workloads, attest them without a workload socket, verify and preserve the broker SVID mTLS path established by BGOW-001.151 and move the edge to SVID mTLS, leaving each other workload's switch to the task that packages it, and switch every edge upstream to exact SPIFFE-ID mTLS. Stop BLOCKED with evidence if socket-free attestation is impossible.

Consume the real early SPIRE/KeyManager/first-broker-SVID producer delivered by BGOW-001.151; its early startup is not postponed until this task and its accepted receipts are not a substitute for this task's exact-candidate integration checks. After BGOW-001.86 and BGOW-001.83, retain every existing AC: complete active-workload registration, broker/edge SVID mTLS, edge/upstream authorization and SPIFFE Helper, all client/bundle rollover, cold-start/restore/rotation/outage/no-export and bootstrap negatives, teardown and the final human demo. The explicit BGOW-001.83 prerequisite preserves its original ordering before this task and every later shared-root writer.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.

Producer-set rule (review finding B1): BGOW-001.171 precedes this task (through BGOW-001.86) and re-emits the producer registry for its rebuilt broker image, superseding the BGOW-001.169 registry, which superseded BGOW-001.168, which superseded the .151 one. If this task changes the bytes that build the key-broker image, it re-emits that registry under the BGOW-001.168 AC 7 rule carried by BGOW-001.169 AC 9 and BGOW-001.171 AC 8 before acceptance, naming the CURRENT BGOW-001.171 digest it supersedes, so consumers bind one CURRENT accepted upstream producer set and no past pin is mixed.
<!-- SECTION:PLAN:END -->
