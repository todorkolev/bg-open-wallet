---
id: BGOW-001.137
title: >-
  Pin the exact FULL wire, transcript and circuit contracts with independent
  vectors
status: To Do
assignee: []
created_date: '2026-09-09 00:58'
updated_date: '2026-09-27 10:51'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.82
  - BGOW-001.129
  - BGOW-001.130
  - BGOW-001.145
  - BGOW-001.107
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-026.md
  - docs/governance/decisions/DEC-027.md
  - baseline/versions.lock
  - docs/upstream/README.md
  - docs/architecture/security-and-privacy.md
  - docs/requirements/cross-cutting.md
modified_files:
  - packages/contracts
  - packages/policy-model
  - packages/testkit
  - scripts/contracts
  - scripts/build/test_release_tooling.py
  - integration/release/release-candidate/test_release_candidate.py
parent_task_id: BGOW-001
type: task
ordinal: 137000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: every Tier B feature builds against exact pinned project contracts rather than a draft: the TS9 1.1 proximity and PresentationOffer subset rules, the TS10 1.2 migration object and compact-JWE parameters, the four TS12 1.0.1 transaction schemas, the browser Digital Credentials API request and response bytes, and the AgeAtLeast18V1 ProfileDefinition, ProfileState, ProfileDeploymentPolicy, native wire encoding, domain-separated transcript mapping and circuit digests, each with independently derived vectors and parser rejection of extra or duplicate fields.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates.
requirement_ids: GOV-004; SUP-001; SRV-015; SEC-001; DAT-002; WAL-018; WAL-023; WAL-029; WAL-030; WAL-031; WAL-032
acceptance_ids: ACC-017; ACC-022; ACC-036; ACC-041; ACC-048; ACC-049; ACC-050; ACC-062
contract_ids: CTR-008; CTR-011; CTR-018; CTR-020; CTR-027; CTR-028; CTR-031; CTR-033; CTR-039
component_ids: PKG-CONTRACTS; PKG-POLICY; PKG-TESTKIT
journey_ids: J-11; J-12; J-15; J-17; J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The generated contracts carry the exact TS9 1.1 PresentationOffer 1.0 and subset rules, the TS10 1.2 migration object with PBES2-HS256+A128KW, A128GCM, p2c=600000, a random 16-octet p2s, a 96-bit IV and a 128-bit tag and no proprietary member, the four pinned TS12 JSON schemas from one standards commit, and the browser Digital Credentials API request and response schema bytes; each is pinned by digest from baseline/versions.lock and a missing pin blocks the dependent build instead of resolving to a moving version
- [ ] #2 The AgeAtLeast18V1 contracts bind the immutable profile identifier and version, statement, type and namespace, exact CBOR input order, proof-system version, security parameters, circuit and verifier artefact SHA-256, setup provenance, wire encoding and domain-separated transcript, the ProfileState with definition digest, lifecycle state, effective interval, previous-state digest and review references, and the ProfileDeploymentPolicy with definition and state digests, allowed Android and JVM build digests, exact SDK and ABI context, resource limits and enabled mode; there is no global supports_zkp flag
- [ ] #3 Every vector is derived independently of the implementation - from the pinned standard or library artefact bytes, not from the project encoder - and a parser rejects extra, duplicate, reordered and wrong-typed fields; corrupting one expected constant makes the vector test fail
- [ ] #4 The exact JCS definition, state and deployment bytes are digest-bound by the existing signed release manifest with no new catalogue or profile signer, no mutable unsigned approval and no new OPS-KEYS key role; a state change requires a new verified release-bound snapshot rather than an in-session reinterpretation
- [ ] #5 The scoped DEC-030 third-party adoption exception is closed and independently accepted here, before the first dependent product build of the prover or the verifier: on top of the exact sources, native payload and circuit digests and the transitive licence and SBOM closure the toolchain task admitted, this candidate records the compatibility evidence, the security and maintenance review and the admitted crypto, privacy and resource negative suite as one accepted adoption package bound by digest to the circuit and native artefacts it describes. A dependent build whose deployed artefacts do not equal that accepted package is blocked, the package is never marked complete for an audit that was not performed, and the acceptance names the exact upstream commit it reviewed
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as the wallet-to-wallet, migration, browser, payment and predicate-proof flows these contracts govern in the Tier B demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #7 The accepted BGOW-001.144 selected-FULL control plan, schema, predicate specifications, evaluator anchors, vectors and execution/result contract remain byte-identical in this candidate. Any in-scope generator or package change that would alter those bytes fails and is returned for plan re-allocation before implementation; this task neither regenerates the plan nor invalidates already accepted owner evidence.
- [ ] #8 After every contract, schema, vector and adoption artefact owned by this task is final, regenerate the selected-FULL contract-readiness instance from those exact bytes while preserving the frozen BGOW-001.144 control plan. The readiness record binds the final CTR-020, CTR-033, CTR-008, CTR-011 and CTR-031 artefacts and all other current contract digests and fails on any stale or missing digest. After candidate review, this task's Demo Pending or Done Final Summary records the exact candidate/review lineage, its current state and the readiness URI and SHA-256 for downstream engineering. A Demo Pending handoff is provisional only: it is not effective READY and cannot satisfy BGOW-001.46 or BGOW-001.47 until the final human walkthrough closes the pending AC and the task reaches Done; the final Done summary records that exact Done lineage. The candidate does not self-record later review or status. No later task may rewrite this readiness path.
- [ ] #9 Before the final AC8 readiness regeneration, extend the privacy processing-activity and data-field manifests and their applicable record-family bindings under packages/policy-model/privacy/v1 to cover every activity and field enabled by SYNTHETIC_FULL_V1. Each activity/field carries the ACC-062 source, classification, mandatory/optional status, engineering purpose, prohibited-real-data flag, recipients/location, exact selected-profile retention/deletion/hold behavior and synthetic rights-route fixture; missing or conflicting entries fail closed and real-data processing remains disabled. Do not add these fields to unrelated closed record types. Regenerate the affected outputs from scripts/contracts/foundation.py, refresh their exact reproducibility and sealed-lane digest consumers and independently test FULL coverage/refusals. Preserve the E2E manifest semantics and refusals, keep schemas closed to their declared profile, and preserve existing pinned fixtures/results and all byte-frozen BGOW-001.144 controls; final readiness binds the resulting final artifacts.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Materialise each Tier B wire, transcript and circuit contract from its pinned standards or library artefact, with vectors derived from those artefacts rather than from the project encoder, and parser rejection for extra, duplicate and reordered fields. Bind the AgeAtLeast18V1 definition, state and deployment bytes by digest to the existing signed release manifest. Close and independently accept the scoped adoption package for the Longfellow and Multipaz slice here, before any dependent prover or verifier build, and bind it by digest to the circuit and native artefacts. Prove the oracle by corrupting one expected constant.

Before freezing the candidate, compare every BGOW-001.144 selected-FULL control-plan and execution-contract byte with the assigned base and fail on drift. Keep task-owned implementation results outside the frozen plan and preserve their exact plan binding. Once the TS12, DC-API and AgeAtLeast18V1 contract bytes are fixed, perform the final selected-FULL readiness regeneration and hand its exact digest and accepted lineage to the release index and final join.

When this task changes generated-schema counts, update both release-tooling and release-candidate count expectations in the same candidate, and update scripts/contracts/test_foundation.py's exact-byte-closure-fault membership expectations; keep each expectation independently derived and preserve every existing test name and refusal case.

Close the selected-FULL ACC-062 processing/field manifest before regenerating the final contract-readiness instance. Update only the necessary activity/field and companion bindings, foundation generator/oracle, reproducibility manifest and run-result.mjs sealed digest within the already declared paths. Keep actual canonical fields and profile boundaries rather than applying an activity schema to every companion object; do not modify the frozen control-plan family or defer a functional manifest change to BGOW-001.148.

When only the named human-demo AC remains, record the exact readiness URI/SHA with the reviewed candidate and Demo Pending state for provisional RC engineering. Do not represent the readiness as effective or usable by INDEX/FINAL until the final walkthrough and the exact Done checkpoint; retain the same candidate and record final Done lineage then.
<!-- SECTION:PLAN:END -->
