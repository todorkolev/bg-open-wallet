---
id: BGOW-001.115
title: Implement the catalogue-driven synthetic generic attestation issuer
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
  - BGOW-001.104
  - BGOW-001.131
  - BGOW-001.16
  - BGOW-001.15
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-022.md
  - docs/components/svc-attest.md
  - docs/components/svc-catalog.md
modified_files:
  - services/attestation-provider
  - services/status-service
  - adapters/authentic-sources
parent_task_id: BGOW-001
type: task
ordinal: 115000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: SVC-ATTEST issues the synthetic demo-membership credential on a separate standard Credential Endpoint, profile and issuer key and status namespace, driven by the release-bound catalogue snapshot, with immediate, deferred, two-fresh-key batch and both reissuance triggers as distinct branches and no reuse of the PoA grant, pool or PID source and keys.
requirement_ids: SRV-021; SRV-010; SRV-025; SRV-026; WAL-025; WAL-034; DAT-001
acceptance_ids: ACC-024; ACC-030; ACC-032; ACC-046; ACC-053
contract_ids: CTR-026; CTR-010; CTR-031; CTR-003
component_ids: SVC-ATTEST; SVC-CATALOG; SVC-STATUS; ADP-REG
journey_ids: J-14
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The credential is a holder-bound ES256 SD-JWT VC with vct urn:bg-open-wallet:synthetic:demo-membership:1 and one selectively disclosed boolean member=true, with standard iss, iat, exp, cnf, status and disclosure-policy metadata, validity of at most 24 hours clipped to teardown and issuer-key expiry, and no PID, date of birth, account or person attribute
- [ ] #2 A standard Credential Offer, immediate single issuance, deferred completion with a TTL of at most 15 minutes and encrypted no-backup state, a same-format batch of two separate fresh holder keys, explicit user-triggered reissuance and issuer-triggered schema, status or batch-policy reissuance are each a distinct branch with its own exact contract, nonce, WIA, KA, DPoP and proof binding, one-use and idempotency semantics and terminal failure behaviour; an expired or cancelled deferred request issues no credential and never downgrades to an unprotected immediate result
- [ ] #3 Issuance is driven only by an approved release-bound catalogue snapshot: an issuer, rulebook or standard pin absent from the snapshot is refused as trusted input, and the catalogue is a use-independent policy input that never receives the credential lifecycle payload
- [ ] #4 SVC-ATTEST holds the snapshot in a process-local immutable in-memory cache loaded at startup or by use-independent refresh before issuance, and owns no durable local catalogue cache or database - only SVC-CATALOG owns the durable catalogue metadata store. A missing or stale cached input blocks use, and there is no presentation-time source fetch, no expired-cache fallback and no independent catalogue signer; an inspection after a run proves no catalogue snapshot survives the process, and each refusal has its own test
- [ ] #5 ADP-REG admits the verified snapshot the same way for the authentic-source projections it applies: it verifies the release signature and the exact embedded digest before parsing, refreshes use-independently, blocks fail-closed with its typed reason on a missing, expired, unknown, conflicting or rolled-back snapshot, and derives no issuance or source authority from a catalogue entry; each outcome has its own test
- [ ] #6 Generic status is a separate type-separated two-bit VALID, INVALID and SUSPENDED lifecycle with random indices, its own signer and namespace and the inherited scheduled use-independent refresh; stale or unknown status blocks use, and local deletion in the wallet is not issuer revocation
- [ ] #7 The catalogue-driven policy and the embedded disclosure policy intersect fail-closed and a conflict never yields more data; the narrow Proof-of-Age path, its grant, pool and thirty-item batch semantics are untouched and their tests pass unchanged
- [ ] #8 This task delivers no surface of its own; its result becomes human-visible as obtaining a demo-membership credential through the issuer picker in the generic attestation UI task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #9 Key custody: every signing, MAC, decryption and key-agreement operation of the deployed server-side components this task changes goes only through the typed OPS-KEYS broker of BGOW-001.151 over SPIFFE mTLS with the BGOW-001.152 workload identity, by opaque key ID; an image or process that holds key material, loads a PKCS#11 module or carries a static service credential fails startup, and a test proves that refusal.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the generic membership issuance branch to SVC-ATTEST on its own endpoint, profile, key and status namespace over the running catalogue, implement the six admitted modes as distinct branches, and prove the fail-closed policy intersection, the status lifecycle and the untouched Proof-of-Age lane.
<!-- SECTION:PLAN:END -->
