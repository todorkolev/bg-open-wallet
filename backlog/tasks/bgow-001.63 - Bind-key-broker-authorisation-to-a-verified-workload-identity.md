---
id: BGOW-001.63
title: Bind key-broker authorisation to a verified workload identity
status: To Do
assignee: []
created_date: '2026-08-12 19:41'
labels:
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.02
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/components/ops-keys.md
  - docs/architecture/security-and-privacy.md
modified_files:
  - infra/key-management
parent_task_id: BGOW-001
type: task
ordinal: 63000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: make the typed key broker refuse a caller whose workload identity it has not verified, so possession of a key is not granted on the strength of strings the caller supplies.
requirement_ids: OPS-001; SUP-001
acceptance_ids: ACC-020
component_ids: OPS-KEYS
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The broker authorises a signing request only against a workload identity it has independently verified, and refuses a caller that merely asserts an identity, an owner or a run
- [ ] #2 A caller presenting an unrecognised SPIFFE ID under any prefix is refused by name, and so is a recognised identity requesting a key or domain it does not own
- [ ] #3 The refusal is proved by the four-step method against a real request path: an authorised caller signs, an unauthorised caller is refused, the same request succeeds when only that authorisation check is disabled, and is refused again on restore
- [ ] #4 Every existing broker consumer continues to sign successfully, shown by running their suites rather than by inspection
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Establish how a workload identity can be verified rather than asserted on the paths the broker actually serves, then make authorisation depend on that verification and on the caller's own ownership of the requested key and domain. Refuse an unrecognised identity and a recognised identity requesting a key it does not own, each by name, and prove both by the four-step method against a real request path. Confirm every existing consumer still signs by running their suites.
<!-- SECTION:PLAN:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->
