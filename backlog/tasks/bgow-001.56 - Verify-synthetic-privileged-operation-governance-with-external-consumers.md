---
id: BGOW-001.56
title: Verify synthetic privileged-operation governance with external consumers
status: Done
assignee: []
created_date: '2026-08-08 06:59'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.06
  - BGOW-001.09
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/journeys.md
  - docs/components/ops-iam.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
modified_files:
  - infra/iam
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 56000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: settle the twenty-four BGOW-001.06 criterion-4 conditions that no artefact could bear before OPS-KEYS and the composed runtime existed, using external consumers rather than project-authored declarations.
requirement_ids: SEC-001; OPS-001; SRV-030
control_ids: SRV-030-C01–C02
acceptance_ids: ACC-033; ACC-035; ACC-040; ACC-058
component_ids: OPS-IAM
journey_ids: J-22
risk_ids: R-16; R-18; R-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Exercise every privileged operation through real PAM authentication and produce externally verified evidence that an operation without PAM authentication is refused by PAM itself, not by a project predicate Where the external consumer this criterion requires - a real PAM session proxy, external human approvers, or an independently pinned non-project implementation - is absent from this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the governance logic against real inputs, fail closed on the unresolved oracles, and reject any governance PASS claim while that state holds, recording each missing consumer as a machine-enforced unresolved row naming it rather than substituting a project predicate for it.
- [x] #2 Produce externally verified scoped-approval, secondary-approver and break-glass-expiry evidence in which the refusal of an unscoped approval, a missing or same-person secondary approver, and an expired break-glass each comes from a consumer outside this project Where the external consumer this criterion requires - a real PAM session proxy, external human approvers, or an independently pinned non-project implementation - is absent from this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the governance logic against real inputs, fail closed on the unresolved oracles, and reject any governance PASS claim while that state holds, recording each missing consumer as a machine-enforced unresolved row naming it rather than substituting a project predicate for it.
- [x] #3 Bind each privileged action to its exact change in a C2SP checkpoint over an RFC 6962 log, verified by an independently pinned non-project implementation that recomputes the tree, so that editing any interior record is refused by that verifier Where the external consumer this criterion requires - a real PAM session proxy, external human approvers, or an independently pinned non-project implementation - is absent from this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the governance logic against real inputs, fail closed on the unresolved oracles, and reject any governance PASS claim while that state holds, recording each missing consumer as a machine-enforced unresolved row naming it rather than substituting a project predicate for it.
- [x] #4 Prove mandatory retrospective review of break-glass use with external evidence, and prove that an unreviewed break-glass use is refused Where the external consumer this criterion requires - a real PAM session proxy, external human approvers, or an independently pinned non-project implementation - is absent from this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the governance logic against real inputs, fail closed on the unresolved oracles, and reject any governance PASS claim while that state holds, recording each missing consumer as a machine-enforced unresolved row naming it rather than substituting a project predicate for it.
- [x] #5 Settle by name each of the twenty-four conditions this task inherits from BGOW-001.06 deferred-conditions.json, and leave no condition still naming a Done task as its owner
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Consume the composed runtime from BGOW-001.09 and the real broker from BGOW-001.22 to execute privileged operations under real PAM, real approval and real break-glass paths. Emit audit evidence as a C2SP type-0x02 signed checkpoint over an RFC 6962 log and verify it with an independently pinned non-project verifier that recomputes the tree, so tamper-evidence is enforced by that consumer rather than asserted. Inherit the twenty-four criterion-4 conditions from BGOW-001.06 and settle each by name.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-56-attempt-1
Verification commands: python3 -B -m unittest discover -s infra/iam/scripts/iam -p 'test_*.py' && make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 1
Assigned base: 2a765ca04531017ed705687e44d793a52c6d900a
Candidate commit: a949cc31024b1bcc7e9133025a8051b8ba10de61
Reviewed candidate: a949cc31024b1bcc7e9133025a8051b8ba10de61
Review verdict: PASS
Verification result: PASS
Integration commit: a949cc31024b1bcc7e9133025a8051b8ba10de61

This task cleared the campaign's oldest debt. BGOW-001.06's declared command was
red: 297 of 510 anchors pinned canon by line number and later canon corrections
had shifted it, so fixture_contract raised during import and nothing under
infra/iam ran at all. The repair is the property rather than the instance -
canon references are now resolved by locating the phrase text and deriving the
line, failing loudly when a phrase is absent or ambiguous, with fourteen
originally non-unique one-line phrases expanded to minimal stable multi-line
ones. Inserting blank lines into canon no longer breaks the suite.

AC#5 is executed: all 24 inherited conditions are settled by name and no
condition is left owned by a Done task. The external consumer is real - the
Keycloak 26.6.2 acceptance and refusal path runs at admission, calls
check_returncode immediately and stores nothing, and none of the seven forbidden
mechanism names remains. AC#1 to AC#4 rest on the enforced unresolved state for
the absent PAM proxy, external approvers and independently pinned non-project
verifier; no project predicate substitutes for any of them, and governance PASS
is prohibited while the state holds.

Three review rounds found one defect in three forms, each a claim outrunning its
evidence. Inherited frozen invariants were rewritten rather than satisfied.
Every artefact_needed value was prefixed with a phrase that manufactured the two
tokens the scope predicate reads, so 414 of 422 rows passed by token
coincidence. And references were checked for existence rather than
correspondence, so a condition needing a hardware-key-boundary result was
satisfied by a row recording a device run receipt.

Each repair made the honest number smaller. 422 re-owned rows became 8 genuinely
open. 414 references became 10 that genuinely correspond, four Android and six
iOS. The full 490 is preserved as 456 open, 10 referenced and 24
governance-settled, with all 247 inherited moved flags and the 20/490/510
observation index unchanged. Removing only the correspondence comparison makes
the reviewer's exact case green again, which is what proves it load-bearing.
<!-- SECTION:SUMMARY:END -->
