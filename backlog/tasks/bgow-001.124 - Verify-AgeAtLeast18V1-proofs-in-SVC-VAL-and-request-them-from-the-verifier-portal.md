---
id: BGOW-001.124
title: >-
  Verify AgeAtLeast18V1 proofs in SVC-VAL and request them from the verifier
  portal
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-11 01:53'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.123
  - BGOW-001.139
  - BGOW-001.37
  - BGOW-001.26
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/svc-val.md
  - docs/upstream/README.md
modified_files:
  - services/validation-service
  - services/verifier
  - apps/verifier
  - packages/rp-sdk
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 124000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-70
Blocking decisions: none

Outcome: SVC-VAL verifies Longfellow proofs through the pinned Multipaz multipaz-longfellow JVM adapter in an isolated verifier that hashes every installed circuit at startup, and the verifier portal offers an over-18 request whose result is the minimal predicate plus the four separate findings, with an outer INDETERMINATE while holder binding and status stay unresolved.
requirement_ids: SRV-011; SRV-022; WAL-031; DAT-002; SEC-001; SUP-001
acceptance_ids: ACC-030; ACC-032; ACC-035; ACC-047; ACC-049; ACC-063; ACC-064
contract_ids: CTR-011; CTR-027; CTR-028; CTR-031; CTR-008
component_ids: SVC-VAL; SVC-VERIFIER; APP-VERIFIER; PKG-RP-SDK
journey_ids: J-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The RP receives only age_at_least_18=true plus the minimal profile and request context and the four separate findings proof_cryptography=VALID, holder_binding=EXPERIMENTAL_NOT_APPROVED, status=NOT_EVALUATED_SYNTHETIC_ONLY and overall=NON_PRODUCTION; the outer validation result is INDETERMINATE while holder binding or status is unresolved, invalid cryptography is INVALID and an unknown profile is UNSUPPORTED. A test proves the portal and the SDK never turn these findings into a VALID result or RP business acceptance
- [ ] #2 ZKP-D-023 holds: the verifier hashes every installed allowlisted circuit against the deployment policy at startup and caches the successful check for the immutable loaded instance; a mismatched or unverified circuit blocks readiness and every verification, and a circuit reload or restart requires a new check. The library is not assumed to hash on each proof call, and a tampered circuit is demonstrated to fail startup
- [ ] #3 Resource ceilings are enforced before allocation and during execution: request at most 1 MiB, proof at most 512 KiB, verifier at most 5 seconds and 512 MiB, one in-flight proof per wallet and bounded worker concurrency with no unbounded queue; a timeout, a memory limit or a cancellation returns the coarse UNSUPPORTED_IN_CURRENT_CONTEXT outward and the local detailed reason is never sent to the RP
- [ ] #4 The result carries no credential identifier, stable issuer signature or MSO, holder public key, status-list index, reusable proof digest, device fingerprint or raw date of birth; the transient verifier buffer lives only until parse or terminal outcome and at most 15 minutes with no backup, and a cross-RP correlation probe and a public-output allowlist check prove the absence
- [ ] #5 Malformed CBOR, a wrong circuit, a wrong parameter or version, a stale state, a session, origin, audience or nonce mix-up, a replay, a revoked or stale input and a cancellation are each refused before disclosure with their own test
- [ ] #6 The pinned axe accessibility gate runs over the verifier portal over-18 request and result screens in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #7 A human executes requesting an over-18 predicate at the verifier portal and reading the INDETERMINATE result with its four findings in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #8 For the ZKP verifier lane, a bounded edge-observer probe records and compares visible endpoint/actor labels, request and response sizes and padding, timing buckets, certificate/issuer chains, transport encryption, holder-binding markers and terminal failure classes. It proves that no credential, holder, proof or cross-RP stable correlator is exposed beyond the documented public-output allowlist; a deliberately reintroduced stable marker is detected.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the isolated JVM verifier over the pinned Multipaz adapter with startup circuit hashing, the resource ceilings and the typed findings, and add the portal request type that displays the separate findings without converting them into business acceptance. Prove the tampered-circuit startup block, the ceilings, the output allowlist and the nine refusal cases.
<!-- SECTION:PLAN:END -->
