---
id: BGOW-001.07
title: Implement payload-free observability and deterministic detection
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
  - BGOW-001.05
  - BGOW-001.06
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/architecture/data-and-events.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-keys.md
  - docs/components/ops-obs.md
  - docs/delivery/operations.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - infra/observability
parent_task_id: BGOW-001
type: task
ordinal: 8000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver OPS-OBS with allowlisted payload-free telemetry, immutable audit/detection streams, deterministic alerts and exact retention/deletion reconciliation.
requirement_ids: DAT-001; DAT-003; GOV-004; SRV-012; SRV-028; SRV-030; SRV-032; SRV-033
control_ids: DAT-001-C07; DAT-003-C01–C05; SRV-012-C01–C04; SRV-028-C01–C03; SRV-030-C03–C05; SRV-032-C01–C04; SRV-033-C01–C05
acceptance_ids: ACC-013; ACC-017; ACC-019; ACC-026; ACC-032; ACC-033; ACC-035; ACC-038; ACC-040–ACC-043; ACC-050; ACC-057–ACC-058; ACC-061–ACC-065; ACC-068–ACC-070
contract_ids: CTR-034; CTR-036–CTR-038
component_ids: OPS-OBS
journey_ids: J-20; J-22; J-26–J-27
risk_ids: R-11; R-18; R-21–R-28
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Every telemetry field is allowlisted, classified and retention-bound; tests prove absence of tokens, attributes, documents, disclosure payloads, stable identity/device/install IDs and cross-RP join keys
- [ ] #2 OTel, Prometheus, Alertmanager, Jaeger, Fluent Bit, OpenSearch and Grafana use pinned OSS configurations with deterministic alerts and no external telemetry egress
- [ ] #3 Audit, alert, retention, legal-hold and deletion/rebuild paths are deterministic and immutable where required; operational audit DSSE batches close only by invoking the real OPS-KEYS audit-dsse-signer through CTR-036, enter OPS-OBS through CTR-037 and hand digest-only evidence through CTR-038, while unsigned/fixture/wrong-key/wrong-direction closure and malformed, leakage, expiry or fail-open behavior reject
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the pinned observability pipeline, strict schemas and field allowlists, immutable security/audit streams, retention and deletion reconciliation, deterministic alerts and no-egress enforcement. Use CTR-036 for the typed audit-dsse-signer operation, CTR-037 for telemetry/audit ingestion and CTR-038 for digest-only evidence handoff; reject unsigned, fixture, wrong-profile/run/key, wrong-direction or direct-key fallback. Run canary, leakage, mutation, stale-lineage and expiry tests in Docker.
<!-- SECTION:PLAN:END -->
