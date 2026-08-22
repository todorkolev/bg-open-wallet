---
id: BGOW-001.08
title: Implement binary release transparency and independent witnesses
status: In Progress
assignee: []
created_date: '2026-07-22 08:59'
updated_date: '2026-08-22 05:42'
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

## Attempt 2 FAILED independent review — six blocking findings, all established by execution

Attempt 2 **fixed the attempt-1 blocker completely** and that part is accepted: the sealed gate
now enumerates, formats, vets and tests all three Go modules, derived from one
`go_module_dirs()` source rather than a hardcoded list. The reviewer reproduced it:

```text
go_format_modules=./build-logic/go-foundation ./services/transparency-service ./services/witness-service
go_workspace_modules=./build-logic/go-foundation/... ./services/transparency-service/... ./services/witness-service/...
ok bg.openwallet/build-foundation
ok bg.openwallet/services/transparency-service
ok bg.openwallet/services/witness-service
```

A staged fourth module was caught by the format gate; an unstaged workspace module failed
closed. **Do not redo this work and do not regress it.** Both services are correctly
stdlib-only, all base64 decoding is strict with an exact re-encode round trip, and the AC #4
event allowlist is genuinely closed. Those are accepted too.

The candidate was rejected on what the verifier *does not* check. I verified findings 1, 2 and 6
myself against the candidate before accepting the verdict.

### Finding 1 (BLOCKING) — "key reuse" compares identifiers, not key material

`validateKeySet` (`verifier.go:515`) dedupes only `LogicalID` and `ObjectID` strings. **Nothing
compares public-key bytes.** The reviewer reused **one Ed25519 key across all three witness
domains** with distinct object IDs and the complete AC #1 suite still passed.

Cosignature key IDs are `SHA-256(name ‖ 0x0a ‖ 0x04 ‖ publicKey)` truncated to 4 bytes
(`verifier.go:566`) — the **domain name is part of the input**, so one key under three names
yields three different key IDs and every cosignature line verifies. **A single private-key
holder can therefore satisfy the 2-of-3 distinct-domain quorum alone**, which is exactly the
threat the quorum exists to prevent.

Canon is explicit: `docs/components/ops-keys.md:345` — the release gate rejects **"a shared
value"**, meaning key material. AC #2 lists "key reuse" as a condition *separate from*
"duplicate domain"; if it only means identifier reuse it collapses into the other and names a
condition nothing enforces.

The regression titled *"project and external key objects are never reused"*
(`verifier_test.go:76`) mutates one `ObjectID` string. Breaking **all three** key instances
simultaneously still passed — the single-instance mutation could not distinguish a real check
from a label check.

### Finding 2 (BLOCKING) — split-view/consistency verification is caller-optional

`verifier.go:246` runs consistency only `if in.Previous != nil`. A caller passing `nil` disables
the append-only comparison entirely, so a forked view can be verified and cosigned. `Verify`,
`Archive` and `Publisher` are never wired together, so nothing forces the previous head to be
supplied. AC #3's fork detection cannot hold while the check is opt-in.

### Finding 3 (BLOCKING) — no trusted-key resolution; the KeySet is simply believed

`verifier.go:199` only hashes the trust capsule. It never parses it, never verifies the
bootstrap pin or projection chain, and never derives the `KeySet` from its nine key IDs — the
keys arrive as a caller-supplied struct. The test fixture accordingly passes a **two-field
capsule and a six-field manifest** (`verifier_test.go:233`) and they are accepted, so the exact
manifest schema is unverified.

### Finding 4 (BLOCKING) — the log origin is never checked against its run-scoped template

`verifier.go:429` compares the note's origin only with the binding's origin — **mutual equality
between two values that arrive together**. A consistent pair naming `wrong.example/...` passes.
It must be checked against the exact run-scoped template
`bg-open-wallet.test/release-transparency/{run_id}`.

### Finding 5 (BLOCKING) — crash injection omits the real persistence boundaries

Only four operation-level crash points exist (`publisher.go:31`), but each publication performs
write, fsync, close, rename **and directory sync** (`publisher.go:363`). **A crash after
`os.Rename` but before the directory sync cannot be injected**, which is precisely the boundary
where a rename is not yet durable. Recovery tests also call `Recover` on the *same* `Publisher`
instance instead of reopening, so they never model a process crash. AC #2 requires every
publication boundary.

### Finding 6 (BLOCKING) — neither service has any production wiring

There is **no `package main`**, no runtime adapter, no Dockerfile and no composition connecting
`Publisher`, `witness.Verify` and `Archive`. Both `compose.yaml` files still declare themselves
non-deployable future scaffolds. This is the BGOW-001.25 defect class, which was reopened for
exactly this reason: **anything required at runtime must exist in production source, not only
as a library exercised by tests.**

### Finding 7 (BLOCKING) — the C2SP regression cannot fail

`service_test.go:106`'s six failure names are literals returned by a stub verifier; they do not
exercise the six verifier guards AC #2 names. Worse, the fixture computes witness key IDs using
the **production helper**, so mutating the production type byte from `0x04` to `0x03` left the
full AC #1 suite passing. A test that derives its expected value from the implementation cannot
detect a change in the implementation — the oracle must come from canon or an independent
construction.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Go transparency and witness services around pinned Rekor v2/OmniWitness formats, project JWS bindings and typed key-broker operations. Add canonical C2SP parsing, durable quorum/CAS/recovery, equivocation/outage/rotation tests, archive replay and strict identity-event no-call probes.
<!-- SECTION:PLAN:END -->



## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-08-attempt-3
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
