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
Edge/CDN/WAF, network and service metadata are inside this privacy boundary;
their absence from an application JSON body does not make them anonymous.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-OPS-OBS-001` | allowlisted component/edge signal | schema-valid metric, log or trace is accepted only after per-field purpose, observer/join, prohibited-payload and real-data gates; identifiers are hop-local and metadata is dropped/coarsened before routing | `DAT-001`, `DAT-003`, `SRV-012`, `SRV-030` | `ACC-013`, `ACC-042`, `ACC-058`, `ACC-065`, `ACC-069` |
| `CAP-OPS-OBS-002` | security audit event | append-only record and integrity/sequence outcome are retained with controlled administrative-action semantics | `SRV-013`, `SRV-030` | `ACC-033`, `ACC-058` |
| `CAP-OPS-OBS-003` | health/SLO signal or threshold breach | dashboard, error-budget state and routed alert are updated | `SRV-012`, `SRV-028`, `SRV-030` | `ACC-057`, `ACC-058` |
| `CAP-OPS-OBS-004` | security detection signal | purpose-bounded detection produces an investigation reference without joining person/RP/wallet activity across telemetry tenants | `SRV-013`, `SRV-028`, `SRV-030`, `DAT-001` | `ACC-013`, `ACC-042`, `ACC-057`, `ACC-058` |
| `CAP-OPS-OBS-005` | retention, hold or deletion policy event | field-level lifecycle action covers buffers, indexes, SIEM copies and backups with deletion/retention evidence and no identity search residue | `DAT-001`, `DAT-003`, `SRV-012`, `SRV-013`, `SRV-030` | `ACC-013`, `ACC-042`, `ACC-058`, `ACC-065`, `ACC-069` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-OPS-OBS-001` | Allowlisting collectors | validate, redact/coarsen and route metrics, logs, traces and edge metadata; replace inbound IDs with hop-local diagnostics | per-environment/zone collection tier with no global request-ID namespace |
| `ELM-OPS-OBS-002` | Audit integrity pipeline | preserves ordering, append-only storage and integrity checks | protected audit store |
| `ELM-OPS-OBS-003` | Monitoring and alert manager | computes health/SLO/error budget and routes alerts | metrics/alerting tier |
| `ELM-OPS-OBS-004` | Detection and investigation service | correlates security signals and creates investigation references | isolated SIEM workspace |
| `ELM-OPS-OBS-005` | Data lifecycle controller | enforces sampling, retention, hold and deletion | policy-driven lifecycle jobs |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-037` | ingest/publish | all components, including `SVC-INCIDENT` consumers | `001`–`005` | schema/allowlist breach is rejected; outage uses bounded buffers and explicit loss counters |

Body/payload sampling is forbidden for credential, disclosure authorization, presentation,
identity-proofing and signing payloads. Incident cases receive alert/reference
signals, while immutable assurance artefacts are copied only through
`OPS-EVIDENCE` controls.

The default denylist is insufficient: every source has a positive field
allowlist. IP address, user agent, TLS/client fingerprint, host/path/query,
referrer, exact timestamp, response size, cache key and request/trace ID are
dropped unless an approved security purpose requires a bounded form. Approved
forms are coarsened/tokenised per hop, retained briefly in an isolated security
tenant and never joined to wallet account, unit, credential, RP result,
notification/support or evidence identifiers. A caller/edge ID is never
propagated through service boundaries.

## State, data and trust

Permitted data is D1/D2 operational metadata and narrowly approved security
identifiers. Request IDs are treated as potentially personal. Identity hashes,
credential data, RP-user pair graphs, secrets and document content are banned.
There is no universal trace across edge, application, data, adapter and evidence
planes. Security investigations use separately approved, time-bounded joins with
case authority and audit; a convenient dashboard is not authority for a join.

In the active synthetic profile allowlisted backend operational logs/traces/
metrics expire after 30 days and minimised security audit after 180 days.
Application-domain account/unit/PID/projection state remains outside this
component, has no backup and is purged within 24 hours of the environment
teardown (which occurs no later than day 30). No payload, raw validation report
or notification destination may be copied into observability to extend those
periods.

## Security, privacy and failure handling

Collector/SIEM outage must not turn sensitive business checks fail-open. Local
bounded buffers, loss counters and recovery preserve audit ordering; overflow
follows component-specific safe behaviour and raises an incident.
Status, registry and mobile refresh health is aggregate only: telemetry must not
show which wallet/credential/RP fetched an artefact or when a presentation
occurred. `CAP-050` disabled identity events cannot appear as log labels,
metrics, traces, audit substitutes or inferred business outcomes.
`synthetic-local-diagnostics-v1` creates no mobile ingest at all: diagnostic and
OS crash state is local-only, payload-free and deleted within 24 hours or at
test completion; network endpoint count, automatic/manual upload, user export,
remote support, analytics/crash SDK, third-party SDK and stable installation
correlation are all zero/prohibited. This does not disable allowlisted
synthetic backend service signals emitted directly to isolated `OPS-OBS`.

## Deployment and operations

Telemetry tenants, access roles and encryption are separated from application
administration. The active lifecycle jobs enforce 30-day operational and
180-day security-audit expiry across buffers, indexes and SIEM copies and do not
back up application-domain records. Detection content and redaction rules are
versioned, tested and four-eyes reviewed.

## Verification and traceability

Tests cover PII/secret canaries, field allowlists, audit gaps/tampering, clock
drift, alert routing, outage/buffer recovery, retention/deletion and role
separation. Observer tests replay the same synthetic wallet across RP/edge/
service paths and fail if graph reconstruction can use stable IDs or high-
cardinality metadata; paired packet/log inspection proves presentation and
offline verification create no status/control-plane telemetry event. Restore
tests verify expired/deleted metadata is reconciled before query access.

Primary coverage: `DAT-001`, `SRV-012`, `SRV-013`, `SRV-028`, `SRV-030`,
`ACC-013`, `ACC-033`, `ACC-042`, `ACC-057`, `ACC-058`, `J-20`, `J-22` and
`J-27`, `CTR-037` and `CTR-042` lifecycle semantics.

## Decisions, risks and deviations

- `DECIDED` for `SYNTHETIC_E2E_V1`: mobile diagnostics are local-only with zero
  endpoints/uploads/export and ≤24-hour/end-of-test deletion; backend
  operational logs are retained 30 days and minimised security audit 180 days.
- `OPEN` only for promotion: production signal allowlists/SLOs, real-data
  retention/hold, SIEM ownership, metadata coarsening, security-join authority
  and bounded buffer limits.
- Risk: high-cardinality identifiers can recreate person/RP graphs even without
  payloads; field inventory and privacy tests remain deployment gates.

## Upstream references

No complete upstream observability/SIEM implementation is provided. Upstream
service logs and deployment examples are inputs to field-inventory review only.
