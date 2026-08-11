---
id: BGOW-001.59
title: Restore the component Compose gate over real component profiles
status: Done
assignee: []
created_date: '2026-08-10 11:39'
labels:
  - implementation
  - build
milestone: m-0
dependencies:
  - BGOW-001.02
  - BGOW-001.06
  - BGOW-001.12
  - BGOW-001.13
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/quality-gates.md
modified_files:
  - scripts/build
  - infra/iam
  - adapters/authentic-sources
  - adapters/identity-proofing
parent_task_id: BGOW-001
type: task
ordinal: 59000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: make the repository-owned component Compose check express what a real component profile needs, so make verify reaches its end instead of stopping on the first component that outgrew the scaffold schema.
requirement_ids: OPS-001; SUP-001
acceptance_ids: ACC-043
component_ids: PKG-BUILD
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 A component profile may declare either a build binding or an image reference, and may carry the environment, tmpfs and secrets a real component needs; a field the checker does not know still refuses by name
- [x] #2 Every property that keeps a component profile non-egressing and unprivileged still refuses by name: ports, any network_mode other than none, privileged, a host bind mount, cap_add, a pull_policy other than never, a missing read_only, a missing cap_drop ALL, a missing no-new-privileges, or a root user
- [x] #3 An image reference is pinned by digest, or is declared unresolved with its reason inside a scaffold profile; an untagged or floating reference outside a scaffold profile refuses by name
- [x] #4 ./scripts/build/verify-foundation.sh passes over all 29 registered components and make verify reaches its end, with the three profiles that currently fail accepted on their merits rather than by weakening the check
- [x] #5 For each refusal class, disabling only that one check admits the profile it should have refused, and restoring the check refuses it again
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Widen the component Compose schema from the bounded scaffold shape to one that expresses a real component: either a build binding or an image reference, plus the environment, tmpfs and secrets a component needs, while keeping every non-egress and non-privilege property refused by name. Decide the unresolved-pin question once, so a scaffold profile can declare a pin it does not yet know with its reason instead of an untagged name passing silently. Then bring the three failing profiles to the widened schema on their merits and prove each refusal class is load-bearing by disabling only that check.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 4
Worker branch: codex/bgow-001-59-attempt-4
Verification commands: ./scripts/build/verify-foundation.sh && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Faults from review 1

The widening introduced four unsafe relaxations. Each was reproduced by review
against the exact candidate.

**1. Unresolved scaffold images remain executable.** `docker compose -f
infra/iam/compose.yaml run --rm --no-deps keycloak --version` printed
`Keycloak 26.6.2`. Naming a service directly bypasses profile activation, and
`pull_policy: never` stops a download but not the execution of an image already
cached. Confinement to the `scaffold` profile is therefore not a control.

**2. The unresolved status and reason are self-attested.** A profile declaring
`image: "evil.example/unapproved:latest"` with `x-bgow-image-pin.status:
unresolved` and `reason: "x"` was accepted. The checker verifies only that the
reason is a non-empty string; nothing binds the declaration to a genuinely
pending canonical selection. The expected side of the exception is chosen by the
profile being admitted — the defect this campaign rejects above all others.

**3. Contradictory tmpfs options disable every isolation flag.** The checker
tests set inclusion of `noexec`, `nosuid` and `nodev` and permits their
opposites, so `"/run/work:rw,noexec,exec,nosuid,suid,nodev,dev"` was accepted
and mounted as `rw,relatime,inode64` with none of the three in effect.

**4. Digest-shaped text is accepted as a pinned reference.**
`UPPER/Repo@@sha256:` followed by 64 hex characters was classified as
digest-pinned by both the checker and `docker compose config`, yet execution
fails with `invalid reference format`. The gate can report a pinned image where
no valid deployable reference exists.

**5. Non-blocking.** `read_only: yes # inline comment` passes the ambiguous-YAML
scan; an inline comment defeats it. Compose normalised the value, so the
isolation property survived.

What review confirmed is correct: all eleven refusal classes refuse by their own
names; six independent four-step ownership samples hold; untagged non-scaffold
references and dual scaffold/runtime profiles refuse by name; the three
rewritten profiles retain their services, secrets, tmpfs, environment and
isolation properties; and `make verify` reaches its end on a fully provisioned
scratch checkout.

## Faults from review 2

**BLOCKING — the deferrals name no owning task.** The Keycloak replacement and
the OpenBao, Nginx edge and SPIRE deferrals at `infra/iam/compose.yaml` lines
19, 43 and 66 name no task ID, so the two permitted deferral checks cannot be
performed at all. Name **BGOW-001.44** for each; its acceptance criterion 14 now
carries the obligation, the task file exists, and it is not this task. Those two
checks are the whole rule — do not add an owner-status or owner-capability
check, both of which were withdrawn as unsound on earlier tasks.

**REJECTED — "scaffold confinement remains bypassable".** Review ran
`docker compose -f services/wallet-provider/compose.yaml up --no-build svc-wp`
and Compose started `bgow-svc-wp-svc-wp:latest` from the local cache. Three
facts defeat the finding. That file is the untouched foundation scaffold from
`e48dcb84`, outside this task's declared paths, and shares its shape with the 26
profiles that always passed — refusing it would reject the foundation's own
design. The cached image existed only because BGOW-001.10 attempt 3 built it 21
hours earlier on this machine; it has been deleted, and on any other machine
`--no-build` finds nothing. And no schema check over YAML can prove that no
image is cached anywhere. Non-deployability is a property of the environment,
not of the profile text.

That said, the candidate must not claim what it cannot enforce: no comment or
message may assert that a profile is non-executable. State only what the gate
actually establishes.

What review 2 confirmed: all seven services in the three rewritten profiles
failed before execution by direct `run`, explicit `up` and profile-enabled
routes; all eleven refusal classes and independent disable/restore ownership
probes passed; self-attestation aliases refused; malformed OCI references
refused while valid tag-plus-digest and registry-port forms were admitted; ten
contradictory or duplicate tmpfs variants refused, with a running container
reporting `rw,nosuid,nodev,noexec` and execution from it denied; the
inline-comment YAML ambiguity now refuses; all 29 profiles pass
`docker compose config`; the parent profiles' services, secrets, tmpfs,
environment and isolation properties remain represented; and a fully provisioned
scratch checkout completed `make verify` with exit 0.

## Faults from review 3

**1. BLOCKING — unbraced Compose interpolation bypasses secret-path validation.**
`component_compose.py:233` rejects only `${...}`. A profile carrying
`secrets: {probe-secret: {file: "$BGOW_SECRET"}}` was admitted, and
`BGOW_SECRET=/etc/passwd docker compose ... config` resolved it to
`file: /etc/passwd`. The gate approves a nominally relative secret path that
Compose turns into an arbitrary host file. Every interpolation form Compose
accepts must be refused wherever a path is validated, not just the braced one.

**2. BLOCKING — the multi-service regression does not test what its name claims.**
`test_component_compose.py:224` adds only a second *valid* service. Mutating the
validator to iterate `list(services.items())[:1]` left the test passing, so it
cannot detect a checker that stops after the first service. A regression whose
mutation does not fail it is not a regression.

**3. Non-blocking — flow-style YAML bypasses the ambiguity scanner.**
`component_compose.py:113` admits flow-style `read_only: yes`. Compose warned
and normalised it to `true`, so the isolation property survived. Same area as the
inline-comment finding from review 1.

What review 3 confirmed: all four deferrals name BGOW-001.44, its file exists and
differs from this task, and no owner-status or owner-capability check was added;
the image-reference, self-attestation, tmpfs, malformed-OCI and deferral-owner
faults have not regressed; live tmpfs reported `rw,nosuid,nodev,noexec` with
execution refused at exit 126; all 29 profiles pass native `docker compose
config`; the parent profiles' content is retained; and the declared command and a
fully provisioned `make verify` both completed, including the reproducibility
marker.

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 4
Assigned base: dc35b2824f0180e39096ac0af9c0550229280fd2
Candidate commit: 9fb893f0686a92238b0fa30b5cffc4300157e1b0
Reviewed candidate: 9fb893f0686a92238b0fa30b5cffc4300157e1b0
Review verdict: PASS
Verification result: PASS
Integration commit: 9fb893f0686a92238b0fa30b5cffc4300157e1b0
<!-- SECTION:SUMMARY:END -->
