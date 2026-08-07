---
id: BGOW-001.06
title: 'Implement synthetic IAM, workload identity and privileged governance'
status: To Do
assignee: []
created_date: '2026-07-22 08:59'
updated_date: '2026-07-27 17:33'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-iam.md
  - docs/delivery/operations.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-009.md
  - docs/governance/decisions/DEC-029.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - infra/iam
parent_task_id: BGOW-001
type: task
ordinal: 7000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver OPS-IAM for synthetic human and workload identity, mutually exclusive roles, two-distinct-role privileged approval and run-scoped SPIFFE mTLS admission.
requirement_ids: SEC-001; OPS-001; SRV-029; SRV-030
control_ids: SEC-001-C02; OPS-001-C02; SRV-030-C01–C02
acceptance_ids: ACC-015; ACC-033; ACC-035; ACC-038; ACC-040; ACC-043; ACC-055; ACC-058; ACC-063; ACC-068
contract_ids: CTR-024; CTR-035
component_ids: OPS-IAM
journey_ids: J-21; J-22
risk_ids: R-08; R-09; R-16; R-18; R-22; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Four distinct human roles, three mutually exclusive witness roles, no superadmin and two distinct-role approval are enforced with immutable audit and expiry
- [ ] #2 SPIRE workload-identity policy and typed upstream-signing contract enforce scoped mTLS SVIDs of at most 24 hours and reject wrong workload, role, audience, profile or run; before OPS-KEYS exists they are exercised only in a non-deployable G2 fixture contract lane and fail closed for active admission
- [ ] #3 Pinned Keycloak, SPIRE and Guacamole definitions pass bounded policy and component-contract tests only inside a non-deployable G2 harness with generated broker/material fixtures; fixture keys, file/JWK/JKS fallback, composed-runtime READY claims, production admission and external identity fallback are prohibited, and every key-dependent service fails closed without the real OPS-KEYS broker
- [ ] #4 Every privileged operation begins with PAM authentication and a narrowly scoped approval confirmed by a secondary approver, break-glass use is bounded by an expiry and receives a mandatory retrospective review, and immutable audit evidence binds each action to its exact change; a privileged operation without PAM authentication, an approval that is not narrowly scoped or lacks its secondary approver, break-glass without an expiry or left unreviewed, or an action whose evidence is absent or mutable fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement pinned Keycloak, SPIRE and Guacamole component definitions, human/workload identity schemas, typed key-operation interfaces and policy enforcement. Exercise them only through an isolated non-deployable G2 broker/material fixture harness before OPS-KEYS exists; label every fixture non-admissible, expose no runtime fallback and assert fail-closed behavior without the real broker. Add mutual-exclusion, maker/checker, expiry, workload-audience and cross-profile/run negative suites; leave actual realm signing, SPIRE upstream CA/bootstrap credential, composed-runtime readiness and active mTLS startup to BGOW-001.22 and BGOW-001.09.

## Two canon gaps in the privileged-operation criterion

Criterion 4 was widened from journey J-22 during the journey-coverage sweep, and
extraction found two of its clauses unsupported by canon. Both are narrowed out
rather than implemented on assumption, and recorded here so a later reader can
see the choice was made rather than overlooked.

**An ordinary scoped approval is not said to expire.** J-22 requires the approval
to be narrowly scoped and confirmed by a secondary approver, and says only that
break-glass has an expiry; the privileged-operation flow states "four-eyes or
expiring break-glass" as alternatives. Minimal canonical addition that would
close it: "A scoped approval carries an explicit expiry and an operation
performed after that expiry rejects."

**The retrospective reviewer is not required to be a distinct role.** J-22
mandates retrospective review of break-glass use but does not say who performs
it; its secondary approver belongs to the ordinary approval sequence, which the
flow treats as the alternative to break-glass. Minimal canonical addition:
"Retrospective break-glass review is performed by a role distinct from the
break-glass actor, and a review recorded by that actor does not discharge it."

Nothing in criterion 4 is gated out of the active profile. ACC-058 and
SRV-030-C05 exclude production zones and endpoints, HA/DR, SLO/RTO/RPO and
sovereignty claims and managed-provider failover, and forbid a production
readiness verdict from synthetic fixtures. PAM authentication, scoped and
four-eyes approval, break-glass expiry and retrospective review, immutable audit
evidence and their negative tests all survive that exclusion and are owed here.
<!-- SECTION:PLAN:END -->
