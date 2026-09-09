---
id: BGOW-001.120
title: Deliver the two-factor payment SCA presentation in the Android app
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-09 01:00'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.140
  - BGOW-001.93
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-and.md
  - docs/components/adp-sca.md
modified_files:
  - apps/android-wallet
  - integration/presentation
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 120000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: a human authorizes a synthetic payment from the wallet app: the app renders the exact authorized TS12 payload, applies two independent factor categories - a dedicated opaque non-exportable-through-contract test key for possession and a separate local synthetic PIN verifier for knowledge - and returns a holder-, request- and transaction-bound response separate from the PSP outcome.
requirement_ids: WAL-005; WAL-012; WAL-014; WAL-032; DAT-002; SEC-001
acceptance_ids: ACC-029; ACC-050; ACC-067
contract_ids: CTR-033; CTR-039; CTR-043
component_ids: APP-AND; ADP-SCA
journey_ids: J-17
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The app renders the exact authorized payload for each of the four transaction types, requires a fresh user action per transaction, and produces a KB-JWT with two distinct amr categories, a unique jti and the exact response_mode, aud, nonce and transaction-data hash
- [ ] #2 Possession uses a dedicated opaque non-exportable-through-contract test key and knowledge uses a separate local synthetic PIN verifier limited to five failed attempts per ten-minute window; the secret or PIN never enters an API call, a log or the proof result, and the limit and the lockout are each tested. This is a synthetic factor-isolation test and no hardware or PSD2 assurance is claimed
- [ ] #3 A changed amount, payee or payload after rendering, a single factor, a duplicate category, a replayed response, an expired consent and a cancellation are each refused with their typed reason
- [ ] #4 An integration drive covers all four transaction types end to end and is part of the declared verification
- [ ] #5 A human executes authorising one synthetic payment with both factor categories and one refused altered-amount attempt in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Add the SCA screens over the pinned TS12 rendering and the two independent factor categories with the separate PIN verifier and its five-attempt ten-minute limit, and prove all four transaction types plus the six refusal branches with an integration drive and the runbook.
<!-- SECTION:PLAN:END -->
