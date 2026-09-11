---
id: BGOW-001.84
title: >-
  Deploy the synthetic Keycloak realm with the five-role catalogue including
  REGISTRAR
status: To Do
assignee: []
created_date: '2026-09-08 15:03'
updated_date: '2026-09-11 04:34'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.81
  - BGOW-001.86
  - BGOW-001.06
  - BGOW-001.56
  - BGOW-001.09
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/ops-iam.md
  - baseline/versions.lock
  - docs/delivery/work-packages.md
modified_files:
  - infra/iam
  - infra/platform
parent_task_id: BGOW-001
type: task
ordinal: 84000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: a pinned Keycloak 26.6.2 runs in the demo composition behind the demo edge, loads the materialised realm fixture and issues workforce identities for the closed five-role catalogue MAKER, CHECKER, KEY_CUSTODIAN, AUDITOR and REGISTRAR, where REGISTRAR supplies registrar scope only and maps to exactly one approval side.
requirement_ids: GOV-002; SRV-013; SRV-030; WAL-014
acceptance_ids: ACC-029; ACC-033; ACC-040; ACC-058
contract_ids: CTR-035
component_ids: OPS-IAM; OPS-PLATFORM
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Keycloak 26.6.2 is pinned by image digest, starts from the composition with the realm fixture loaded and is reachable at its demo host through the edge; a smoke drive obtains a token for each of the five roles through the deployed realm and is part of the declared verification The SPIRE and Apache Guacamole references in infra/iam/compose.yaml are also pinned by exact image digests resolved into the offline closure before FULL starts them, or the selected composition refuses the service with a typed missing-pin reason; no floating, placeholder or zero digest reaches FULL. This accepted evidence resolves the FULL KEYCLOAK_IMAGE_PULL_RUN, SPIRE_IMAGE_PULL_RUN and GUACAMOLE_IMAGE_PULL_RUN release-disposition rows, but no Guacamole pin or bare marker resolves any infra/iam unresolved row; that ledger and infra/iam/qualification stay unchanged.
- [ ] #2 The realm, condition catalogue, Kotlin role model and IAM tests admit exactly the five roles; REGISTRAR grants registrar scope only, maps to exactly one approval side, and cannot approve or execute a lifecycle mutation on its own. Dual-side mapping, same-person approval, cross-module audience, role or key reuse and any superadmin role fail closed, each with its own test
- [ ] #3 Every module session issued for the operator portal has its own audience and scope and a TTL of at most 15 minutes; a token replayed across module audiences is refused
- [ ] #4 The pinned axe accessibility gate runs over the Keycloak login and consent pages a demo operator sees in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #5 A human executes logging in as each of the five synthetic roles at the identity host in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #6 Under the FULL profile, the materialized Keycloak realm requires fresh phishing-resistant MFA before issuing a privileged module session; password-only, missing, failed, expired or stale MFA state is denied with a typed result and each branch is tested. The E2E-selected realm still admits exactly its original four roles, rejects REGISTRAR and preserves its existing authentication behavior.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Turn the Keycloak Compose refusal scaffold into a pinned deployment that loads the existing realm fixture behind the demo edge, extend the closed role catalogue to five with REGISTRAR under the OPS-IAM mapping rules, and prove it with a per-role token smoke drive. Keep every negative IAM property the Run 1 tests assert and add the new REGISTRAR negatives.

Materialize and test the FULL phishing-resistant MFA flow in the realm rather than relying on password-only login, including fresh-state enforcement and the missing, failed, expired and stale refusals. Keep the original four-role E2E realm profile-scoped and byte-compatible in behavior.
<!-- SECTION:PLAN:END -->
