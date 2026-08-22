---
id: BGOW-001.08
title: Implement binary release transparency and independent witnesses
status: In Progress
assignee: []
created_date: '2026-07-22 08:59'
updated_date: '2026-08-22 04:06'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.04
  - BGOW-001.07
  - BGOW-001.22
  - BGOW-001.23
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/architecture/transparency.md
  - docs/components/svc-tlog.md
  - docs/components/svc-wit.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-008.md
  - docs/governance/decisions/DEC-017.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - services/transparency-service
  - services/witness-service
  - go.work
  - go.work.sum
  - scripts/build
parent_task_id: BGOW-001
type: task
ordinal: 9000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver SVC-TLOG and SVC-WIT for release-only Rekor-v2 transparency, exact C2SP checkpoint/cosignature binding, durable two-of-three witness quorum, archive and equivocation detection. Identity-adjacent event types remain executable-disabled.
requirement_ids: DAT-001; SRV-018; SRV-019; SUP-001
control_ids: DAT-001-C08
acceptance_ids: ACC-011–ACC-014; ACC-026; ACC-042–ACC-043; ACC-070
contract_ids: CTR-013–CTR-014
capability_ids: CAP-050; CAP-052
component_ids: SVC-TLOG; SVC-WIT
journey_ids: J-10; J-20
risk_ids: R-11–R-13; R-17; R-21
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Each manifest is bound to exact Rekor v2 inclusion/checkpoint bytes and ordered distinct-domain external plus project witness signatures with all key/time/profile/run checks; a bundle retrieved from or stored under any manifest digest path other than its own is rejected
- [ ] #2 Current release head advances only after durable 2-of-3 quorum within 15 minutes; missing quorum, duplicate domain, key reuse, split view, bad time/order or mismatched note blocks release with no bypass; a crash injected at every publication boundary never leaves a current head whose manifest or transparency bundle is missing, recovering either the complete prior head or the complete new one
- [ ] #3 Gossip/archive and recovery detect forks and preserve immutable non-identity release history while operational/security journals follow 30/180-day retention
- [ ] #4 All CAP-050 identity-adjacent WUA, PID, QES and qseal event attempts reject before call, queue, retry, precomputation or stable identifier
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Attempt 1 returned BLOCKED, correctly — the declared paths were too narrow

Attempt 1 produced no candidate and reported that neither service can execute under the
mandatory no-argument gate. **The report is correct, and it was established by execution
rather than argument.** I verified it independently:

`scripts/build/container-entrypoint.sh:158`

```sh
run_go() { (cd "$work_root/build-logic/go-foundation" && GOTMPDIR=/work "$@"); }
```

Every Go invocation in the sealed entrypoint goes through `run_go` — `go list ./...` at
`:185` and `:228`, `go vet ./...` at `:198` and `:245`, `go test -count=1 ./...` at `:204`
and `:246`. All of them run **inside `build-logic/go-foundation`**, so `./...` can never
reach a module under `services/`, whatever `go.work` declares. The worker's bootstrap run
showed exactly one module: `bg.openwallet/build-foundation`.

### The manager's decision: widen the declared paths to include `scripts/build`

This is the same problem BGOW-001.69 solved — verification that exists but which no declared
command reaches — and BGOW-001.69 could solve it **because `scripts/build` was among its
declared paths**. Its omission here is the defect, not the worker's conclusion.

`scripts/build` appears in **no** work-package ownership column, and that column is
demonstrably not an exhaustive path registry: 42 tasks, including 20 already `Done`, declare
paths outside their work package. Widening is therefore consistent with established practice
rather than a boundary crossing.

**Scope of the widening, to be kept minimal:** make the Go stages reach the workspace's
modules. Do not restructure the entrypoint, and do not alter the JVM, npm or semantic-lab
stages.

**AC #1 is met only when `go vet` and `go test` actually execute both new services under
`make verify` with no arguments** — not merely when they pass if invoked directly. That is the
same standard BGOW-001.69 was held to, and the same defect it existed to remove.

### What attempt 1 established that still stands

- The implementation is feasible **stdlib-only**; the blocker was gate reachability, not a
  missing dependency.
- Both target directories remain pure stubs.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Go transparency and witness services around pinned Rekor v2/OmniWitness formats, project JWS bindings and typed key-broker operations. Add canonical C2SP parsing, durable quorum/CAS/recovery, equivocation/outage/rotation tests, archive replay and strict identity-event no-call probes.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-08-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
