---
id: BGOW-001.88
title: >-
  Implement the synthetic mailbox receiver and viewer at
  mailbox.bg-open-wallet.test
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-04 16:28'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.129
  - BGOW-001.130
  - BGOW-001.86
  - BGOW-001.41
  - BGOW-001.23
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/pkg-testkit.md
  - docs/architecture/data-and-events.md
  - docs/architecture/interfaces.md
modified_files:
  - packages/testkit
  - scripts/contracts/foundation.py
  - scripts/contracts/ownership_specs.py
  - scripts/contracts/test_foundation.py
parent_task_id: BGOW-001
type: task
ordinal: 88000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the PKG-TESTKIT mailbox receiver and viewer run at mailbox.bg-open-wallet.test under synthetic-notification-sink-v1 and logical CTR-015, guarded by a one-time OS-CSPRNG 256-bit challenge that expires within five minutes and binds run, destination and read action, so a human reads a lifecycle notice in a bilingual accessible viewer without the mailbox ever becoming a provider route.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates. DEC-030 assigns the mailbox receiver and viewer to PKG-TESTKIT, so they are produced here and consumed by the CTR-015 senders in their own tasks.
requirement_ids: SRV-017; SRV-029; WAL-014; WAL-036; DAT-001; DAT-002; DAT-003
acceptance_ids: ACC-029; ACC-042; ACC-044; ACC-055
contract_ids: CTR-015
component_ids: PKG-TESTKIT
journey_ids: J-07; J-21
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A mailbox receiver runs in the demo composition at mailbox.bg-open-wallet.test, accepts only payloads that satisfy the synthetic-notification-sink-v1 boundary, and stores the notice payload for at most 24 hours and receipt metadata for at most 30 days with no backup; the parent enqueue-within-60s, bounded retry, deadline and seven delivery states are preserved
- [ ] #2 Access is a one-time OS-CSPRNG 256-bit challenge that expires within five minutes and is bound to run, destination and read action; a consumed, expired, wrong-run, wrong-destination or guessed challenge reveals no content, and each of those five refusals has its own test
- [ ] #3 The challenge value never appears in a URL, a Referer header, a log line or browser storage, the viewer responses are no-store with strict origin and CSRF policy, and there is no mailbox index, subject search or analytics; each absence is asserted by an inspection test over HTML, headers, logs and browser storage
- [ ] #4 A short-lived view does not mint a reusable mailbox access token and does not complete recovery, and unit keys, credentials, PID, RP identities and history never appear in a payload
- [ ] #5 The pinned axe accessibility gate runs over the mailbox viewer in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #6 A human executes reading a lifecycle notice in the mailbox viewer through its one-time challenge link in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #7 The accepted BGOW-001.144 selected-FULL control plan, schema, predicate specifications, evaluator anchors, vectors and execution/result contract remain byte-identical in this candidate. Any in-scope generator or package change that would alter those bytes fails and is returned for plan re-allocation before implementation; this task neither regenerates the plan nor invalidates already accepted owner evidence.
- [ ] #8 Every nongenerated file this task adds under packages/testkit gets an exact-path ownership claim naming BGOW-001.88 in scripts/contracts/ownership_specs.py, and scripts/contracts/test_foundation.py extends its exact expected declared-path set by exactly those claims, keeping every existing test name, within this candidate; python3 -B -m unittest scripts.contracts.test_foundation passes and an unclaimed file fails the foundation drift check.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Promote the test-sink contract into a running receiver plus a bilingual accessible viewer page inside the PKG-TESTKIT shared root, using the 256-bit one-time challenge canon fixes and the payload/receipt TTLs of the FULL aggregate table. Keep every isolation property Run 1 asserted, and prove the five refusal cases, the leakage absences and the axe gate. CTR-015 senders are wired by their own component tasks.

Before freezing the candidate, compare every BGOW-001.144 selected-FULL control-plan and execution-contract byte with the assigned base and fail on drift. Keep task-owned implementation results outside the frozen plan and preserve their exact plan binding.

Foundation prerequisite found by the BGOW-001.170 review: the component Compose gate requires a top-level packages/testkit/Dockerfile (scripts/build/component_compose.py: build context ".", dockerfile "Dockerfile"), but only COMPONENT.yaml, compose.yaml and package.json are claimable at that level (scripts/contracts/foundation.py COMPONENT_ROOT_TOP_LEVEL_BASENAMES). The first candidate that adds the runtime Dockerfile, this one, widens that reviewed set by exactly `Dockerfile` with its test and claims the file, as BGOW-001.130 did for package.json.
<!-- SECTION:PLAN:END -->
