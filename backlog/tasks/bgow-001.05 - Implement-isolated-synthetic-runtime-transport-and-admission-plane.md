---
id: BGOW-001.05
title: 'Implement isolated synthetic runtime, transport and admission plane'
status: To Do
assignee: []
created_date: '2026-07-22 08:57'
updated_date: '2026-08-03 09:54'
labels:
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.04
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/deployment.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-platform.md
  - docs/delivery/operations.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-distribution.md
  - docs/integrations/ext-hsm-kms.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - infra/platform/local
  - scripts/platform
  - .github/workflows/synthetic-runtime.yml
parent_task_id: BGOW-001
type: task
ordinal: 6000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: implement manager-owned Docker Compose runtime, immutable run bootstrap/horizon, exact .test DNS/TLS edge, startup/teardown policy and fail-closed synthetic admission.
requirement_ids: OPS-001; SEC-001; SUP-001; SRV-030; SRV-033; DAT-001
control_ids: OPS-001-C01–C02; SEC-001-C01–C02; SRV-030-C01–C05; SRV-033-C01–C05; DAT-001-C01–C08
acceptance_ids: ACC-013; ACC-015; ACC-038; ACC-042; ACC-043; ACC-058; ACC-068; ACC-069
contract_ids: CTR-021; CTR-035–CTR-038; CTR-042
capability_ids: CAP-001; CAP-047; CAP-048; CAP-053
journey_ids: J-10; J-22; J-27
risk_ids: R-17; R-21; R-22; R-25; R-26
delivery_gate_ids: DOD-009; DOD-011
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Docker Engine 29.6.2 Compose projects implement isolated networks/volumes and no workload receives a Docker socket, host secret or undeclared egress; the validator for infra/platform/local/locks/synthetic-run-transport-v1.lock.json enforces its indexed G1 path-specific schema and common envelope, requires owner BGOW-001.05 and status ACCEPTED_TRANSPORT_INPUT, binds the immutable baseline digest and fails closed on a missing/placeholder/mismatched instance without baseline mutation; no accepted instance is written at this gate, and the two canonical obstacles are recorded verbatim rather than worked around: the closed G1 schema carries no CoreDNS artifact field although canon requires that digest in this lock, and no task in the current graph can honestly write an accepted instance because the roots are created by OPS-KEYS whose custody is BGOW-001.22, which itself depends on this task and consumes this lock read-only
- [ ] #2 The one-use bootstrap validator and transition state machine decide a finite table: the generation order at profile lines 4214 to 4223, the maximum 15 minute preparation gap at line 4241, rejection of publication before run start at line 4251, reseeding on a missed exact run start at line 4259, generated_at strictly before run_start strictly before expires_at, duration strictly over 24 hours and at most 30 days, every listed pre-start transition accepted and every unlisted one refused, no override, backdating or extension, and planned teardown, early shutdown and the static publication horizon distinguished as conformance-profile line 176 separates them; each accepted and each refused transition is exercised individually
- [ ] #3 CoreDNS and TLS-edge code implements the authority inventory taken solely from synthetic_transport.exact_https_dns_authorities at profile lines 83 to 107, validated as exactly 24 entries that are distinct, lowercase, ASCII-sorted and suffixed .bg-open-wallet.test, with no other field admitted as a source; TLS behaviour is proved against a finite matrix over cross-cutting lines 88 to 129 covering exact cipher suites, ALPN, disabled 0-RTT and resumption, a fresh CertificateVerify per connection, both certificate profiles, bootstrap-first sidecar verification, scoped trust installation, DNS behaviour, upstream identity, teardown route removal and the plus 31 day stop and destruction sequence, each with its negative outcome; before OPS-KEYS exists the brokered issuance and Nginx handshake paths use task-local non-deployable fixtures generated under infra/platform/local with declared paths, a validation contract and non-deployable markers, owned by this task rather than by the G2 tree, and neither can enter active admission, release output or runtime fallback
- [ ] #4 Real-data, production, external-provider, production-root, backup and fallback configuration is rejected; fixture loss/rebuild and edge partition-escape tests pass, active admission fails closed without the real OPS-KEYS broker plus real edge token/PIN/ACL custody, and this task makes no operational key-custody or active-runtime READY claim
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the isolated Compose transport and admission plane over Docker Engine 29.6.2, the G1 owner-lock validator, the bounded bootstrap transition table, and the CoreDNS plus TLS-edge substrate, with task-local non-deployable broker and SoftHSM fixtures kept strictly out of active admission.

An independent plan review corrected three of my own claims before dispatch, and they are recorded here so they are not reintroduced.

First, canon does enumerate the authority inventory. synthetic_transport.exact_https_dns_authorities at profile lines 83 to 107 lists exactly 24 entries, distinct, lowercase, ASCII-sorted and all suffixed .bg-open-wallet.test. My earlier claim that canon enumerates it nowhere was wrong: I searched for a pattern instead of reading the declared sequence, and two greedy scans returned 17 and 25. That list is now the sole admitted source and no other field may be used.

Second, make verify-workload does not fail to reach this code because the container is sealed; the repository is mounted read-only at /workspace and the semantic lab can read selected paths. The accurate statement is that the gate does not execute or validate scripts/platform or this runtime unless explicitly wired. Third, verify-security.sh reads only implementation.yml among workflows but also reads Dockerfiles, the Makefile, the runner and the entrypoint.

Two obstacles are canonical rather than local, and this task records them rather than working around them.

The accepted-lock lifecycle is cyclic with no eventual writer. The schema is closed, requires all twelve fields and fixes pin_state to RESOLVED, so an instance is fully resolved or absent. Canon assigns both producer_task and release_acceptance_task for this lock to BGOW-001.05 at profile line 5260, yet the root and edge certificates are created pre-run by OPS-KEYS, whose custody is BGOW-001.22, and BGOW-001.22 depends on this task and consumes this lock read-only. No task in the current graph can therefore write a canonically accepted instance. Writing syntactically valid 64-hex placeholders under a RESOLVED status would be exactly the fixture-as-fallback AC#4 forbids. This task delivers the validator, the negative fixtures and the honest record; assigning an eventual writer requires a canonical change and is an owner decision.

The closed G1 schema carries no CoreDNS artifact field although canon requires that digest pinned in this lock at profile line 112 and cross-cutting lines 109 to 110. Recording the omission does not discharge canon: a future accepted lock cannot be canonical without the field, the generator lives in packages/contracts outside this task's scope, and BGOW-001.01 which owns it is Done. Adding the field is a controlled-change prerequisite and is likewise an owner decision.

Gates outside the declared scope: component_compose.py discovers standard Compose basenames repository-wide and requires exactly the 29 existing profiles, so a new runtime file must use a nonstandard basename invoked with docker compose -f; component_registry.py rejects an unregistered recognized lock under infra/ except at exact owner paths and never validates owner-lock contents.

Proof standard: every negative fixture is refused for its own named reason, each control is proved by deleting exactly its own enforcement and requiring its own case to fail, and every expectation is read from the profile rather than from the implementation under test.
<!-- SECTION:PLAN:END -->
