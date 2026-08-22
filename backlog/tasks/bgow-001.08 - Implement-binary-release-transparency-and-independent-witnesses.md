---
id: BGOW-001.08
title: Implement binary release transparency and independent witnesses
status: Done
assignee: []
created_date: '2026-07-22 08:59'
updated_date: '2026-08-22 11:48'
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
- [x] #1 Each manifest is bound to exact Rekor v2 inclusion/checkpoint bytes and ordered distinct-domain external plus project witness signatures with all key/time/profile/run checks; a bundle retrieved from or stored under any manifest digest path other than its own is rejected
- [x] #2 Current release head advances only after durable 2-of-3 quorum within 15 minutes; missing quorum, duplicate domain, key reuse, split view, bad time/order or mismatched note blocks release with no bypass; a crash injected at every publication boundary never leaves a current head whose manifest or transparency bundle is missing, recovering either the complete prior head or the complete new one
- [x] #3 Gossip/archive and recovery detect forks and preserve immutable non-identity release history while operational/security journals follow 30/180-day retention
- [x] #4 All CAP-050 identity-adjacent WUA, PID, QES and qseal event attempts reject before call, queue, retry, precomputation or stable identifier
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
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

## Attempt 3 FAILED review — six of seven findings closed, three new blocking defects

Attempt 3 closed **findings 1, 2, 4, 5 and 7 outright**, and finding 3 partially. The reviewer
confirmed each by running the escape that previously worked:

- One Ed25519 key across all three domains now rejects with `signing key public material reuse`;
  removing the comparison makes the regression fail, proving it is live.
- Non-genesis `Verify` without a predecessor rejects, and the runtime independently obtains the
  predecessor from its archive.
- A self-consistent `wrong.example/...` origin rejects against the derived run-scoped template.
- All **20** persistence boundaries are injectable, and recovery reopens `Publisher`.
- Corrupting the production type byte `0x04 → 0x03` now fails the C2SP test
  (`got 240d7ad5 want 06d93734`).
- The trust capsule is parsed, bootstrap-pinned, projection-verified, and the nine keys derived.

Also accepted: the derived gate enumeration, stdlib-only services, strict base64 round trips,
the closed event allowlist, retention, and the new Dockerfiles — pinned by SHA-256 to the **same
golang digest already in `scripts/build/Dockerfile` and `toolchains.lock.json`**, `FROM scratch`,
non-root `65532`, and building under `--network none`. **Keep all of this.**

Three blocking defects remain.

### Finding A (BLOCKING) — manifest semantics are checked for shape, not meaning

`verifier.go:363` accepts **any non-empty string** for `device_signing_lane`,
`release_profile_id`, `source_commit` and the version fields. Canon fixes the lane as a closed
enumeration — `baseline/test-profiles/onboarding-synthetic-v1.yaml:7323`:

```yaml
device_signing_lane_allowed_values:
  - PHYSICAL_DEVICE
  - SYNTHETIC_ADAPTER
device_signing_lane_cardinality: EXACTLY_ONE
unknown_multiple_or_runtime_changed_lane: REJECT
```

A fully signed manifest with `device_signing_lane=NOT_A_CANONICAL_LANE` was **accepted**.

`previous_digest` is validated only as lowercase hex and then **discarded** at `verifier.go:377`.
`docs/governance/decisions/DEC-017.md:52` requires it to be the lowercase-hex SHA-256 over the
**ASCII bytes of the preceding compact manifest**, with 64 zeros only for genesis. A valid
sequence-one bundle whose signed manifest kept the genesis zero digest was **accepted against a
non-genesis predecessor**.

The transparency service compounds this: it trusts a **separate caller-supplied**
`previous_digest` rather than the one inside the signed manifest, so the two can disagree.

This is the allowlist rule again, one level in: a non-empty check where canon specifies a closed
set, and a format check where canon specifies a binding. **The candidate's own "valid" fixture
uses `SYNTHETIC_TEST`** (`verifier_test.go:351`), which canon does not permit — so the oracle
itself is non-conforming and could never have caught this.

### Finding B (BLOCKING) — the "production graph" is parallel wiring, not the graph under test

The static ordering is right: transparency constructs `WitnessClient → Publisher`, witness
constructs `RuntimeVerifier → Archive`, and archive precedes the witness response and current-head
publication. But `TestProductionRuntimeWiresHTTPToPublisher` substitutes `verifierStub`
(`service_test.go:189`).

The reviewer changed the production witness endpoint at `witness_client.go:47` from
`/verify-and-archive` to a **nonexistent path** and **every transparency and witness test still
passed**. A production path no test traverses is not wired; it is merely present. This is the
attempt-2 finding 6 defect displaced one level rather than removed.

### Finding C (BLOCKING) — both containers fail to start on fresh data mounts

Both images correctly run as `65532:65532`, but the compose files mount fresh volumes directly
at the service roots without creating them or assigning ownership. On fresh mode-0755 mounts:

```text
mkdir /var/lib/bgow/witness/history: permission denied
mkdir /var/lib/bgow/transparency/manifests: permission denied
```

Creation sites are `archive.go:58` and `publisher.go:84`; the mounts are declared at
`witness-service/compose.yaml:11` and `transparency-service/compose.yaml:32`. A deployable unit
that cannot start on a clean volume is not deployable.

### On the two inert assertions the reviewer reported

They are not a fourth defect — they are findings A and B seen from the test side, and fixing the
findings fixes them:

- the "valid exact release bundle" fixture carries a canon-invalid signing lane (finding A);
- the "production runtime" transparency test uses a verifier stub, so breaking the real HTTP edge
  stays green (finding B).

**The exact green gate detected none of the three blocking findings.** That is the eleventh time
on this campaign that a green gate accompanied live defects.

## Attempt 4 FAILED review — one blocking finding, and the manager triage that bounds it

Attempt 4 closed **all three** attempt-3 defects, confirmed by re-running each escape:

- A re-signed `NOT_A_CANONICAL_LANE` manifest rejects; a sequence-one manifest retaining the
  genesis zero `previous_digest` rejects; a separate caller-supplied `previous_digest` is refused
  by the transparency endpoint with HTTP 400. Fixtures now use canonical `SYNTHETIC_ADAPTER` and
  non-canonical lanes appear only in negative cases.
- Repointing the sole production witness endpoint to a nonexistent path now fails
  `TestProductionRuntimeWiresVerifyAndDurableArchive` with `422` — the real transparency
  publisher/client/handler drives the real witness handler/verifier/archive over HTTP.
- Both services cold-start on genuinely new named volumes, running and writable as `65532:65532`.

Everything else re-verified clean: key-material reuse, archive-derived predecessor, run-scoped
origin, all 20 persistence boundaries, the C2SP type-byte mutation, capsule-derived keys with no
caller-supplied key set, derived gate enumeration, stdlib-only, strict base64, closed event
allowlist, 30/180 retention, and the pinned `FROM scratch` images.

### The one blocking finding

A fully signed sequence-one manifest with `blocked_versions=["0.9.0"]` was **accepted** although
no accepted `0.9.0` release exists. `verifier.go:404` validates only syntax, ordering, range and
overlap, and the reduced manifest/predecessor types (`verifier.go:116`, `:129`) **omit the
accepted release history and complete artifact identity tuple** the rule needs.

Canon, `baseline/test-profiles/onboarding-synthetic-v1.yaml:6683` under
`signed_manifest_policy_invariants`:

```
blocked_versions: UNIQUE_RESOLVED_ACCEPTED_VERSIONS_NOT_GREATER_THAN_HEAD_ARTIFACT_VERSION_WITH_SAME_APPLICATION_ID_AND_SIGNER...
unresolved_blocked_or_compatible_ambiguous_duplicate_overlapping_or_head_in_compatible_list: REJECT_MANIFEST
```

### Manager triage — canon draws the line itself, and it is narrow

The same canon block says:

```
policy_head_acceptance: VALID_SIGNATURE_CHAIN_TIME_PROFILE_RUN_TRANSPARENCY_AND_SCHEMA_
                        IS_INDEPENDENT_OF_WHETHER_ITS_REFERENCED_ARTIFACT_VERSION_IS_
                        CURRENTLY_ADMISSIBLE
```

So there are **two distinct questions** and they belong to different components:

1. **Is the manifest valid?** — includes the relational invariants that resolve against accepted
   release history. Canon marks their violation `REJECT_MANIFEST`. **This is SVC-TLOG/SVC-WIT's
   obligation and it is in scope here.** The witness archive already holds accepted history, so
   it is feasible; only the reduced types stand in the way.
2. **Is the artifact admissible right now?** — canon states this is *independent* of policy-head
   acceptance. It is the wallet-side policy consumer's job, and **BGOW-001.28 AC #4 already owns
   it**: "stale/blocked/below-minimum and store/self-update paths reject".

**Attempt 5 scope is question 1 only.** Plumb accepted release history and the complete artifact
identity tuple into verification and enforce the `REJECT_MANIFEST` family. Do **not** implement
client-side admissibility, the `KILLED` state, or install/update blocking — canon assigns those
elsewhere and implementing them here would duplicate BGOW-001.28.

## Attempt 5 FAILED review — the implementation is accepted; three evidence defects remain

**The production implementation now passes.** The reviewer swept every manifest field —
schema/profile/run/sequence, issued/expires, version/build/source, artifact/lock/cut digests,
minimum/blocked/compatible policy, previous digest, release profile, lane/overlay,
local-profile/trust-bootstrap/projection/capsule digests — and confirmed the relational rules are
**centralized rather than applied only to `blocked_versions`** (`verifier.go:541`, `:671`).
Whole-check mutations killed the expected tests for blocked/compatible resolution, origin
propagation, rollback output and tuple transitions.

The escape rejects:

```text
manifest policy: blocked version 0.9.0 does not resolve to accepted history
```

**The scope triage held in both directions.** A signed policy-only successor with future minimum
`1.1.0` and its current `1.0.0` blocked **verified successfully**, and a mutation that made it
reject its own blocked artifact killed that positive test. No client admissibility evaluator,
`KILLED` state or install/update blocking was added — BGOW-001.28's territory stayed clean.

All fourteen previously accepted properties re-verified: endpoint mutation, fresh-volume cold
start, key-material reuse, archive-derived predecessor, origin binding, all 20 crash boundaries,
the C2SP type byte, capsule-derived keys, derived gate enumeration, stdlib-only, strict base64,
closed allowlist, retention, pinned `FROM scratch` images.

What failed is **the quality of the evidence**, not the behaviour it claims.

### Finding 1 (BLOCKING) — the accepted history is fabricated, not accepted

The test does not create history by **accepting a signed sequence-zero release**. It fabricates
predecessor "compact JWS" bytes (`verifier_test.go:669`), constructs placeholder bundle and
history digests, and inserts a reconstructed `AcceptedRelease` directly through `Archive.Observe`
(`verifier_test.go:212`).

Production is correct — it persists `AcceptedRelease`, validates on recovery, derives the
predecessor from the archive and overrides caller input (`archive.go:36`, `runtime.go:19`). But an
oracle that builds its own history cannot detect a defect in how history is actually produced.
This is the same class as attempt 3's C2SP fixture computing its expected value with the
production helper.

### Finding 2 (BLOCKING) — a genuine coverage hole at genesis

Removing **every** genesis policy constraint left `TestSignedManifestPolicyInvariantConformance`
**green**. `testArtifactHeadAdmission` exercises only sequence-one artifact-changing heads
(`verifier_test.go:260`), so canon's
`sequence_zero: MINIMUM_EQUALS_CURRENT_AND_BOTH_LISTS_EMPTY` is unproven.

The reviewer classes this as a real coverage hole rather than a mutation artifact. **Establish
whether production actually enforces the genesis rules at all** — if the constraints can be
deleted with no test noticing, their presence has never been demonstrated.

### Finding 3 (BLOCKING) — `testSignedPolicyUnblock` does not test unblocking

Its predecessor is **not blocked**; it exercises a normal unchanged policy successor plus a
tampered JWS payload (`verifier_test.go:333`). Canon's invariant is
`POLICY_ONLY_SUCCESSOR_MAY_UNBLOCK_ONLY_BY_NEW_VALID_SIGNED_HEAD` — so the test must start from a
genuinely blocked version and prove it is unblocked only by a new valid signed head.

### Naming note — `testValidKillPolicyHead`

It proves server-side policy-head acceptance and origin preservation, which is **correct for this
task**. But its name promises canon's client-side `KILLED` clause, which belongs to BGOW-001.28
and must not be implemented here. Rename it to what it proves, and record where the client half
lives. Do not close this by implementing client behaviour.

## Attempt 6 PASSED review but failed integration — a class the declared gate cannot see

Attempt 6 passed independent review on **all 16 items** with no blocking or non-blocking
findings. The reviewer independently confirmed the two claims worth doubting: `verifier.go` is
**byte-identical** to attempt 5, so the evidence-only repair hid no behaviour change; and
production already enforced the genesis rules at `verifier.go:477`, so "no production change
needed" was true. All three evidence defects were closed with mutation proofs, and the renamed
kill-policy case leaves the only `KILLED` occurrence in the tree as a comment assigning that
behaviour to BGOW-001.28.

I fast-forwarded the campaign branch to `610ea830` and then ran `make verify` in the main tree.
It failed:

```text
component compose error: services/transparency-service/compose.yaml:
unsupported or missing top-level field(s) by name; unknown=['networks', 'volumes'], missing=[]
```

The branch was rolled back to `fb9993a4`, matching `origin` exactly. Nothing was lost, because
`make verify` runs **before** the Done commit and push.

### The defect

`scripts/build/component_compose.py:45` fixes the permitted top-level keys of a component Compose
profile:

```python
TOP_LEVEL_FIELDS = {"name", "secrets", "services"}
REQUIRED_TOP_LEVEL_FIELDS = {"name", "services"}
```

`services/transparency-service/compose.yaml` adds **`networks`** and **`volumes`**;
`services/witness-service/compose.yaml` adds **`volumes`**. Twenty-nine other active component
profiles satisfy the constraint, so it is a deliberate structural control rather than an
over-strict checker. It must be satisfied, not relaxed.

### Root cause is mine, and it is a general lesson

`./scripts/build/run-target.sh verify` does **not** run `component_compose.py`; that check lives
in `make verify-build-foundation`, outside the sealed workload. This task's declared verification
was only the sealed gate, so the class was invisible to all six attempts and to three reviewers.

**I widened this task to `scripts/build` at attempt 2 and never widened its verification to
match**, although `AGENTS.md` requires `make verify` for cross-package changes.

**When a task's declared paths are widened, its declared verification must be widened with
them.** BGOW-001.69 carries the identical gap — it owns `scripts/build` with only the sealed gate
declared — and passed only because its changes happened not to touch a `make verify`-only check.
BGOW-001.31 will inherit the same gap when it is checkpointed and must be given the wider
verification up front.

I confirmed `make verify-build-foundation` runs correctly **inside a worker worktree**: it needs
no submodules and reports `Component Compose profiles OK: 29 profiles at active component roots`.
It is therefore added to this task's declared verification from attempt 7 onward.

## Attempt 7 returned BLOCKED, correctly — and the block resolves a design mistake

Attempt 7 changed nothing and stopped, exactly as instructed, rather than weakening a structural
control. Its report is correct; I verified every claim in `scripts/build/component_compose.py`:

- `network_mode: "none"` is **required** of every service (`:454`).
- Service-level `volumes` is **prohibited** — the `HOST_BIND_MOUNT` refusal (`:466`).
- Service-level `networks` and `depends_on` are not in `SERVICE_FIELDS` (`:47`).
- `tmpfs` is permitted but cannot carry durable archive or publication storage.

So two containers **cannot** be made to talk to each other, or to retain durable history, inside a
component Compose profile. That is not an oversight to work around.

### The mistake was mine, upstream of the worker

A component Compose profile is a **bounded build-binding scaffold, not a deployment descriptor.**
Every existing profile says so in its own header:

> it declares the future inner image build binding only. It is **not DOD-011 deployable runtime
> evidence**, it does not require the component Dockerfile or inner image to exist yet, and it
> **implements no transport, network or admission plane**.

`docs/delivery/quality-gates.md:57` places DOD-011 runtime evidence in the **manager-owned
embedded DinD**, and **BGOW-001.44** owns assembling "every active component into the isolated
Docker topology". Cross-service composition — transparency talking to witness, with durable
volumes — is BGOW-001.44's, not this task's.

When attempt 3 closed the "no production wiring" finding, it correctly added `package main`,
runtime adapters and Dockerfiles; it then went one step too far and expressed a **two-service
deployment** in the component profiles. Attempt 4's finding C was demonstrated through those same
prohibited volumes, and three reviewers validated against them, because the declared verification
never ran `component_compose.py`. Nobody was in a position to notice.

### What attempt 8 must do

Return both `compose.yaml` files to the bounded scaffold shape — `name` plus `services`, with
`build`, `profiles`, `network_mode: "none"`, `read_only`, `user`, `cap_drop`, `security_opt`, and
`tmpfs` if needed. `services/attestation-provider/compose.yaml` is a passing template.

**The two review findings that were demonstrated through compose must be preserved by other
means, and both can be:**

- **Finding B — the production graph must stay under test.** It already is, and not through
  compose: a Go test drives the real transparency runtime against the real witness runtime over
  the real HTTP endpoint, and repointing that endpoint reddens
  `TestProductionRuntimeWiresVerifyAndDurableArchive`. Keep exactly that.
- **Finding C — a container must not fail on a fresh data root.** The underlying defect was that
  the image could not create its data directory as uid 65532. Fix that **in the Dockerfile**, by
  creating and owning the data root at build time, so a container starts cleanly without any
  compose-declared volume.

Nothing else changes. Attempt 6 passed all 16 review items and that work stands.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Go transparency and witness services around pinned Rekor v2/OmniWitness formats, project JWS bindings and typed key-broker operations. Add canonical C2SP parsing, durable quorum/CAS/recovery, equivocation/outage/rotation tests, archive replay and strict identity-event no-call probes.
<!-- SECTION:PLAN:END -->








## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 8
Worker branch: codex/bgow-001-08-attempt-8
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 8
Assigned base: 6fe663bb18f3d354a343022fbc7061a9121c78b4
Candidate commit: 19a3418eea23854db211a1f9a8fcb62b991c895e
Reviewed candidate: 19a3418eea23854db211a1f9a8fcb62b991c895e
Review verdict: PASS
Verification result: PASS
Integration commit: 19a3418eea23854db211a1f9a8fcb62b991c895e
<!-- SECTION:SUMMARY:END -->
