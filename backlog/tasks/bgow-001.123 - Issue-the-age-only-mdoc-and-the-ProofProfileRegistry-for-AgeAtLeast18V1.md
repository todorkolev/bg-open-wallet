---
id: BGOW-001.123
title: Issue the age-only mdoc and publish the AgeAtLeast18V1 profile registry
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-11 06:37'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.107
  - BGOW-001.137
  - BGOW-001.104
  - BGOW-001.16
  - BGOW-001.18
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/svc-attest.md
  - docs/drafts/zkp-presentation-architecture.md
modified_files:
  - services/attestation-provider
  - services/catalogue
parent_task_id: BGOW-001
type: task
ordinal: 123000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: SVC-ATTEST serves the eu.europa.ec.av.1 age-only mdoc from the existing parent Proof-of-Age batch, grant, status and single-use pool by adding a remote proof consumer to that pool, and SVC-CATALOG publishes the immutable AgeAtLeast18V1 ProfileDefinition, ProfileState and ProfileDeploymentPolicy as exact JCS bytes digest-bound by the existing signed release manifest with no new signer.
requirement_ids: SRV-021; SRV-025; WAL-031; WAL-034; GOV-004; DAT-002
acceptance_ids: ACC-030; ACC-032; ACC-046; ACC-049; ACC-053
contract_ids: CTR-026; CTR-031; CTR-010
component_ids: SVC-ATTEST; SVC-CATALOG; PKG-CONTRACTS
journey_ids: J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The age-only eu.europa.ec.av.1 mdoc carries a signed age_over_18=true and is served from the existing parent Proof-of-Age batch, grant, status and single-use pool; the parent thirty-item batch, grant and epoch semantics are unchanged, no new issuer or pool refresh call is made for the remote consumer, and the parent tests pass unmodified
- [ ] #2 The single-use terminal lifecycle holds for the remote consumer: the credential moves to CONSUMING before the first response byte, an ambiguous send or a crash consumes it, and no retry of that credential is possible afterwards; each of those three cases has its own test
- [ ] #3 The registry publishes complete ProfileDefinition, ProfileState and ProfileDeploymentPolicy bindings with the immutable profile identifier and version, statement, type and namespace, exact CBOR input order, proof-system version, security parameters, circuit and verifier artefact SHA-256, setup provenance, wire encoding and domain-separated transcript, lifecycle state, effective interval, previous-state digest, review references, allowed Android and JVM build digests, exact SDK and ABI context, resource limits and enabled mode; a missing, expired or BLOCKED state refuses use and a state change requires a new verified release-bound snapshot
- [ ] #4 The published bytes are exact JCS digest-bound by the existing signed release manifest: there is no new catalogue or profile signer, no independent registry envelope, no mutable unsigned approval and no new OPS-KEYS key role, and a profile whose circuit digest, version or parameter set differs from the registry is refused
- [ ] #5 The issuer learns neither where nor when a proof is used, and issuer key and cohort metadata is declared as a public input and recorded as an explicit linkability limitation rather than an anonymity claim
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as the over-18 presentation that consumes this credential in the ZKP Android prover task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #7 Key custody: every signing, MAC, decryption and key-agreement operation of the deployed server-side components this task changes goes only through the typed OPS-KEYS broker of BGOW-001.151 over SPIFFE mTLS with the BGOW-001.152 workload identity, by opaque key ID; an image or process that holds key material, loads a PKCS#11 module or carries a static service credential fails startup, and a test proves that refusal.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Serve the age-only mdoc from the existing Proof-of-Age pool by adding the remote proof consumer, preserving the parent batch, grant, status and single-use semantics, and publish the three profile artefacts as release-manifest-bound exact JCS bytes. Prove the terminal consumption cases, the state refusals and the absence of any new signer.
<!-- SECTION:PLAN:END -->
