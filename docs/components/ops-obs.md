# OPS-OBS — Observability, Security Audit and Detection

[← Component catalog](README.md) · [Platform](ops-platform.md)

| Field | Value |
|---|---|
| Kind / ownership | platform / project-owned |
| Target path / work package | `infra/observability/` / `WP-90` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-037` |

## Purpose and boundary

`OPS-OBS` collects allowlisted health, metrics, traces, security audit and
detection signals. It is not the wallet's legally required local transaction
history, the public transparency log or the compliance evidence repository.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-OPS-OBS-001` | allowlisted component signal | schema-valid metric, log or trace is accepted only after prohibited-payload and real-data privacy gates, then redacted and routed | `DAT-001`, `SRV-012`, `SRV-030` | `ACC-013`, `ACC-042`, `ACC-058` |
| `CAP-OPS-OBS-002` | security audit event | append-only record and integrity/sequence outcome are retained with controlled administrative-action semantics | `SRV-013`, `SRV-030` | `ACC-033`, `ACC-058` |
| `CAP-OPS-OBS-003` | health/SLO signal or threshold breach | dashboard, error-budget state and routed alert are updated | `SRV-012`, `SRV-028`, `SRV-030` | `ACC-057`, `ACC-058` |
| `CAP-OPS-OBS-004` | security detection signal | correlated detection and investigation reference are produced | `SRV-013`, `SRV-028`, `SRV-030` | `ACC-057`, `ACC-058` |
| `CAP-OPS-OBS-005` | retention, hold or deletion policy event | sampling and lifecycle action is enforced by data class with prohibited-payload, real-data and retention evidence | `DAT-001`, `SRV-012`, `SRV-013`, `SRV-030` | `ACC-013`, `ACC-042`, `ACC-058` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-OPS-OBS-001` | Allowlisting collectors | validate, redact and route metrics, logs and traces | per-environment collection tier |
| `ELM-OPS-OBS-002` | Audit integrity pipeline | preserves ordering, append-only storage and integrity checks | protected audit store |
| `ELM-OPS-OBS-003` | Monitoring and alert manager | computes health/SLO/error budget and routes alerts | metrics/alerting tier |
| `ELM-OPS-OBS-004` | Detection and investigation service | correlates security signals and creates investigation references | isolated SIEM workspace |
| `ELM-OPS-OBS-005` | Data lifecycle controller | enforces sampling, retention, hold and deletion | policy-driven lifecycle jobs |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-037` | ingest/publish | all components, including `SVC-INCIDENT` consumers | `001`–`005` | schema/allowlist breach is rejected; outage uses bounded buffers and explicit loss counters |

Body/payload sampling is forbidden for credential, consent, presentation,
identity-proofing and signing payloads. Incident cases receive alert/reference
signals, while immutable assurance artefacts are copied only through
`OPS-EVIDENCE` controls.

## State, data and trust

Permitted data is D1/D2 operational metadata and narrowly approved security
identifiers. Request IDs are treated as potentially personal. Identity hashes,
credential data, RP-user pair graphs, secrets and document content are banned.

## Security, privacy and failure handling

Collector/SIEM outage must not turn sensitive business checks fail-open. Local
bounded buffers, loss counters and recovery preserve audit ordering; overflow
follows component-specific safe behaviour and raises an incident.

## Deployment and operations

Telemetry tenants, access roles, encryption and retention are separated from
application administration. Detection content and redaction rules are versioned,
tested and four-eyes reviewed.

## Verification and traceability

Tests cover PII/secret canaries, field allowlists, audit gaps/tampering, clock
drift, alert routing, outage/buffer recovery, retention/deletion and role
separation.

Primary coverage: `DAT-001`, `SRV-012`, `SRV-013`, `SRV-028`, `SRV-030`,
`ACC-013`, `ACC-033`, `ACC-042`, `ACC-057`, `ACC-058`, `J-20`, `J-22` and
`CTR-037`.

## Decisions, risks and deviations

- `OPEN`: signal allowlists, SLO/error budgets, retention/hold rules, SIEM
  content ownership and bounded buffer limits require baseline approval.
- Risk: high-cardinality identifiers can recreate person/RP graphs even without
  payloads; field inventory and privacy tests remain deployment gates.

## Upstream references

No complete upstream observability/SIEM implementation is provided. Upstream
service logs and deployment examples are inputs to field-inventory review only.
