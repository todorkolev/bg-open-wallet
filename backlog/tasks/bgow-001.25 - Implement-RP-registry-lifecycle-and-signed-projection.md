---
id: BGOW-001.25
title: Implement RP registry lifecycle and signed projection
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-07-27 17:33'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
  - BGOW-001.06
  - BGOW-001.22
  - BGOW-001.24
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/svc-rpreg.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/rp-registry
  - settings.gradle.kts
  - gradle/libs.versions.toml
  - gradle/verification-metadata.xml
parent_task_id: BGOW-001
type: task
ordinal: 25000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: implement SVC-RPREG for the exact two synthetic relying parties, lifecycle transitions, purpose/attribute policy and chained signed projections without a usage graph.
requirement_ids: WAL-005; WAL-006; WAL-008; WAL-020; WAL-026; WAL-028; SRV-007; SRV-008; SRV-022; SRV-025; DAT-001; DAT-002
contract_ids: CTR-005–CTR-007; CTR-017; CTR-023; CTR-042
acceptance_ids: ACC-003; ACC-004; ACC-005; ACC-020; ACC-023; ACC-025; ACC-040; ACC-045; ACC-047; ACC-052; ACC-053; ACC-062; ACC-064
component_ids: SVC-RPREG
journey_ids: J-06; J-08; J-27
risk_ids: R-04; R-14; R-17; R-19; R-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Materialize exactly RP-SYN-EGOV-LOGIN and RP-SYN-AGE-CHECK with channel-discriminated schemas, purpose, allowed attributes and REGISTERED/SUSPENDED/CANCELLED lifecycle
- [ ] #2 Publish immediate content successors and unchanged heartbeats within 15 minutes, each valid at most 24 hours and strictly chained by digest with fail-closed recovery
- [ ] #3 Bind access-leaf SPKI, RP, purpose and attribute policy; provide explicitly authorized TS7/TS8 lookups without a per-use lookup, activity graph or stable cross-RP join key
- [ ] #4 Registration-certificate CA, provider registry, catalogue runtime/source worker and provider notifications have no process, image, endpoint, credential, cache, queue or state and are proven no-route
- [ ] #5 Each RP projection carries identity_required, its registered attributes and predicates, and a separately sourced synthetic lawful-basis marker, and admission enforces requested-intersect-registered with raw-versus-derived rules; an identity, pseudonym or excess-attribute request outside the exact approved or alternative path is rejected, and a lawful-basis marker sourced from the request itself fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Authorities and scope, settled before dispatch

**A new first-party component.** `services/rp-registry` does not exist. A new
Gradle component must register in `settings.gradle.kts`, and any new dependency
must be pinned in `gradle/libs.versions.toml` and
`gradle/verification-metadata.xml` so the sealed offline build resolves it.
`modified_files` is widened accordingly; as written it declared only the service
directory, which would have made the component unbuildable. Model the build on
`services/pid-provider/build.gradle.kts`, a working example in this tree.

**Canon calls this a project module, not a fork.**
`docs/architecture/implementation-technology-stack.md` for SVC-RPREG: "project
Kotlin/Spring module; owns signed/versioned/cacheable two-RP projection with exact
purpose/attribute-or-predicate policy and `NOT_APPLICABLE_SYNTHETIC`; separate
access CA, registration certificate disabled; **Python EU service is reference
only**." So consult
`upstream/eu-digital-identity-wallet/eudi-srv-web-relyingparty-registration-py/`
in the MAIN tree for shape and semantics, and do not fork it. Canon wins.
Read `docs/components/svc-rpreg.md` and CTR-005 in
`docs/architecture/interfaces.md` in full before writing anything, and report the
canon line for each obligation implemented.

**Boundaries.** AC #4 requires the registration-certificate CA, provider
registry, catalogue runtime and source worker, and provider notifications to have
**no** process, image, endpoint, credential, cache, queue or state, proven
no-route. Retain only schema, models and negative no-route fixtures. The access
CA is a separate component (ADP-RP-ACCESS-CA, BGOW-001.24, Done) — bind to its
access-leaf SPKI, do not reimplement it.

**AC #5 states the answer-channel defect as a criterion.** "A lawful-basis marker
sourced from the request itself fails." The marker must be separately sourced and
the test must prove that a request-supplied marker is rejected. This is the class
that has cost this campaign more than any other; here it is an explicit
acceptance requirement rather than a review finding.

**Rulings inherited from BGOW-001.14, BGOW-001.15 and BGOW-001.16.**

- A test acting as a protocol client may use production JOSE, base64, key and
  wire-id helpers to build its own requests. The defect is the producer supplying
  an *expected value*.
- Protocol behaviour is proved over HTTP against the **deployed application
  composition**, never a hand-built fixture. That distinction was the last defect
  closed on BGOW-001.15 and was found again on BGOW-001.16.
- A decision canon says you must determine must be **computed, not configured**.
  BGOW-001.15 needed three attempts to stop reading a predicate from
  configuration, and BGOW-001.16 repeated it with a document-signer activation
  timestamp taken from the environment.
- A framework layer that refuses an authenticated request before the component's
  own response path runs is a defect; BGOW-001.14 fixed that class three times and
  it reappeared on both later tasks. Take requests raw and enumerate every
  framework-level rejection reachable for an authenticated request.
- Any value canon fixes must be **parsed from canon**, not hardcoded. A
  hand-chosen constant is the invented-value class.

**The defect classes to audit against**, including ones already fixed elsewhere,
because new code reintroduces them: a decision committed before its premises
hold, positive or negative; the oracle taking its expected answer from the thing
being judged, including agreeing on field order; a canonical value parsed but not
binding on output; two implementations of one contract that can diverge; a guard
another route walks around; byte arrays crossing a boundary without a copy at both
ends; an unattributed failure reported as a definite refusal.

**Evidence standard.** Every guard needs a negative control: break it, show the
named test exits 1, restore, show 0. Expected values come from canon or an
independent computation, never from the producer. Where a counterpart component
is unfinished, define the verifiable artefact required from it and fail closed
without it; never self-acknowledge and never stand up a hand-built peer and call
it evidence.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the RP registry as a new first-party component registered in the root build. Materialize exactly the two synthetic relying parties with channel-discriminated schemas, purpose, allowed attributes and the REGISTERED/SUSPENDED/CANCELLED lifecycle. Publish immediate content successors and unchanged heartbeats within fifteen minutes, each valid at most twenty-four hours and strictly chained by digest, with fail-closed recovery. Bind access-leaf SPKI, relying party, purpose and attribute policy, and serve explicitly authorized TS7/TS8 lookups without a per-use lookup, an activity graph or a stable cross-RP join key. Prove the registration-certificate CA, provider registry, catalogue runtime and source worker, and provider notifications have no process, image, endpoint, credential, cache, queue or state, keeping only schema, models and negative no-route fixtures. Carry identity_required, registered attributes and predicates, and a separately sourced synthetic lawful-basis marker in each projection, and enforce requested-intersect-registered admission with raw-versus-derived rules so that an identity, pseudonym or excess-attribute request outside the exact approved or alternative path is rejected and a lawful-basis marker sourced from the request itself fails. Prove every guard with a negative control over HTTP against the deployed composition.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-25-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
