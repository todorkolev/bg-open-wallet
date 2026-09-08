---
id: BGOW-001.119
title: Implement the synthetic payment SCA adapter and PSP demo page
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-08 15:09'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.86
  - BGOW-001.39
  - BGOW-001.37
  - BGOW-001.59
references:
  - docs/governance/decisions/DEC-030.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/components/adp-sca.md
  - baseline/versions.lock
  - docs/architecture/synthetic-full-v1.md
modified_files:
  - adapters/payment-sca
  - services/verifier
  - services/validation-service
  - packages/rp-sdk
  - apps/verifier
  - packages/contracts
  - scripts/contracts
  - packages/testkit
  - settings.gradle.kts
  - gradle
  - infra/platform
  - scripts/build
  - scripts/release
  - integration/qes
  - integration/mobile/android-qualification
parent_task_id: BGOW-001
type: task
ordinal: 119000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-70
Blocking decisions: none

Outcome: ADP-SCA issues a synthetic SCA attestation for a synthetic ASPSP/PSP, and a PSP demo page creates TS12 OpenID4VP transaction requests with dynamic-linking data, so payment strong customer authentication can be exercised without any real payment actor.
acceptance_ids: ACC-050
component_ids: ADP-SCA; SVC-VERIFIER; SVC-VAL
journey_ids: J-17
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The adapter builds in the sealed gate, runs in the composition, issues an SCA attestation bound to a synthetic PSP, and the PSP page produces a TS12 request with amount, payee and transaction identifier that the verifier stack validates
- [ ] #2 The negative gate that proved payment SCA disabled is replaced by contract tests of the enabled path; a request outside the TS12 profile or without dynamic-linking data is refused
- [ ] #3 No real PSP, ASPSP or payment rail exists and every page is labelled synthetic; a smoke drive creates one transaction request as part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the adapter and the synthetic PSP page over the TS12 pin, reusing the verifier request machinery, and move the PAYMENT_SCA entries of the disabled-capability sets (verifier app, service, SDK, validation matrix, cross-component oracle) together with the activation. Note that SCA in the QES upstreams means Signature Creation Application, not payment strong customer authentication; nothing is adopted from there.
<!-- SECTION:PLAN:END -->
