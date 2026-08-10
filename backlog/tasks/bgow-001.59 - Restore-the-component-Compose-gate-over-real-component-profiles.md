---
id: BGOW-001.59
title: Restore the component Compose gate over real component profiles
status: In Progress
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
- [ ] #1 A component profile may declare either a build binding or an image reference, and may carry the environment, tmpfs and secrets a real component needs; a field the checker does not know still refuses by name
- [ ] #2 Every property that keeps a component profile non-egressing and unprivileged still refuses by name: ports, any network_mode other than none, privileged, a host bind mount, cap_add, a pull_policy other than never, a missing read_only, a missing cap_drop ALL, a missing no-new-privileges, or a root user
- [ ] #3 An image reference is pinned by digest, or is declared unresolved with its reason inside a scaffold profile; an untagged or floating reference outside a scaffold profile refuses by name
- [ ] #4 ./scripts/build/verify-foundation.sh passes over all 29 registered components and make verify reaches its end, with the three profiles that currently fail accepted on their merits rather than by weakening the check
- [ ] #5 For each refusal class, disabling only that one check admits the profile it should have refused, and restoring the check refuses it again
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Widen the component Compose schema from the bounded scaffold shape to one that expresses a real component: either a build binding or an image reference, plus the environment, tmpfs and secrets a component needs, while keeping every non-egress and non-privilege property refused by name. Decide the unresolved-pin question once, so a scaffold profile can declare a pin it does not yet know with its reason instead of an untagged name passing silently. Then bring the three failing profiles to the widened schema on their merits and prove each refusal class is load-bearing by disabling only that check.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-59-attempt-1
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

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->
