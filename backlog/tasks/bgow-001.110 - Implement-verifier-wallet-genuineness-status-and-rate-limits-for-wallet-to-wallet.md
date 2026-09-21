---
id: BGOW-001.110
title: >-
  Preprovision the wallet-to-wallet verifier ReaderAuth identity and signed unit
  status
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-21 19:13'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.107
  - BGOW-001.137
  - BGOW-001.136
  - BGOW-001.134
  - BGOW-001.19
  - BGOW-001.20
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/governance/decisions/DEC-026.md
  - docs/components/svc-wp.md
  - docs/architecture/data-and-events.md
  - docs/components/svc-trust.md
  - docs/architecture/interfaces.md
  - docs/architecture/security-and-privacy.md
modified_files:
  - services/wallet-provider
  - services/trust-publication
  - services/status-service
parent_task_id: BGOW-001
type: task
ordinal: 110000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-30
Blocking decisions: none

Outcome: under DEC-026 the synthetic Wallet Provider preprovisions and allowlists a dedicated run-scoped verifier-wallet key and certificate for ISO ReaderAuth and publishes a use-independently refreshed signed unit-status snapshot that a holder wallet reads through CTR-009 and CTR-010, so peer genuineness is a lab trust input and never a new TS9 wire field or a WIA or KA presentation.
requirement_ids: WAL-018; SRV-004; SRV-009; SRV-010; SRV-020; DAT-002; SEC-001
acceptance_ids: ACC-017; ACC-030; ACC-032; ACC-039; ACC-064
contract_ids: CTR-009; CTR-010; CTR-008; CTR-031; CTR-040
component_ids: SVC-WP; SVC-TRUST; SVC-STATUS
journey_ids: J-11
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The provider preprovisions a dedicated run-scoped verifier-wallet key and certificate, allowlists it for the run and publishes a signed unit-status snapshot for it; the snapshot is refreshed use-independently through the wallet-side CTR-009 and CTR-010 reads and never through CTR-028, and no status phone-home occurs during a session
- [ ] #2 There is no provider-issued TS9 verifier attestation, no new TS9 wire field and no WIA or KA in the peer-authentication path; a test proves a WIA or KA offered as peer authentication is refused and that no proprietary field is added to the pinned TS9 profile
- [ ] #3 A revoked, stale, unknown, run-mismatched or profile-mismatched verifier unit and an invalid ReaderAuth are each refused before disclosure with their typed reason, and there is no fallback to an unauthenticated peer
- [ ] #4 Only a new isolated synthetic run with new keys and status can reset the fixture; a runtime bypass is refused and that refusal is demonstrated
- [ ] #5 SVC-TRUST admits the common catalogue as a verified, use-independent CTR-031 input on the FULL branch: it verifies the release signature and the exact embedded digest of a namespaced snapshot before parsing it, refreshes independently of any presentation, and blocks the affected projection fail-closed with its typed reason on a missing, expired, unknown, conflicting or rolled-back snapshot. It also consumes the authenticated, versioned least-data synthetic CTR-040 provider projection from SVC-PREG with the exact contract owner, role and freshness binding; withdrawn, conflicting, unknown, stale or incorrectly bound provider input is refused before it can affect the trust projection. Provider lifecycle remains type-separated from credential status and TS2 transport receipts and never confers certification or qualification. A catalogue entry can neither confer nor restore trust, no presentation-time source fetch or expired-cache fallback exists, both inputs remain disabled before call or state in SYNTHETIC_E2E_V1, and each acceptance and refusal outcome has its own test.
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as the holder wallet authenticating the verifier wallet before disclosure in the wallet-to-wallet Android task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #7 For invalid or conflicting admitted catalogue/provider source inputs, SVC-TRUST retains the permitted quarantined version and a minimised alert/finding with an evidence reference; it never silently replaces the previous valid view. The archive, finding and alert obey the selected profile's source-history/security-evidence retention and exact teardown limits, preserve the existing fail-closed freshness behavior and expose no presentation-time source fetch. Tests exercise quarantine, retained-view integrity, evidence linkage and expiry/teardown.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the DEC-026 substitute exactly: provider preprovisioning and allowlisting of a run-scoped verifier-wallet ReaderAuth identity plus a use-independently refreshed signed unit-status snapshot read wallet-side over CTR-009 and CTR-010. Prove the five refusal branches, the absence of any TS9 wire addition and the absence of WIA or KA in the authentication path. Quota enforcement is wallet-local and belongs to the wallet task. Implement SVC-TRUST's declared FULL CTR-031 catalogue and CTR-040 authenticated provider inputs as separate use-independent admissions, retaining the original producer, source-version, role, freshness and type boundaries and proving their positive and fail-closed branches; E2E and real-authority promotion boundaries remain unchanged.

Complete the canonical SVC-TRUST version archive and quarantine/alert/evidence behavior at the source-admission boundary already owned here. Reuse the component's existing storage and reporting surfaces and test the rejected input without weakening the selected-profile privacy, retention or teardown rules.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
P11 independent full-current-canon review found N4: the existing FULL SVC-TRUST CTR-040 authenticated provider input is declared in its component dossier and the architecture data/transition map but is not allocated by this task's catalogue-only AC5. This plan correction allocates that existing consumer alongside CTR-031, retaining distinct authentication, owner, role, version, freshness and type boundaries and the positive/refusal evidence. Both producers .103/.104 already precede this task transitively, and services/trust-publication is already in scope. No canonical source, dependency, allowed implementation path, trust authority or other acceptance criterion changes. Evidence: /home/vscode/bgow-scratch/run2/p11-review-result.md and p11-n4-manager-disposition.md. The existing campaign authorization covers this allocation. This task remains To Do; BGOW-001.143 remains the next task after current-plan review/preflight.
<!-- SECTION:NOTES:END -->
