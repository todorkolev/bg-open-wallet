# OPS-PLATFORM — Runtime Platform

[← Component catalog](README.md) · [Operations](../delivery/operations.md)

| Field | Value |
|---|---|
| Kind / ownership | platform / project-owned |
| Target path / work package | `infra/platform/` / `WP-10` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-021`; supporting `CTR-035`–`CTR-038` |

## Purpose and boundary

`OPS-PLATFORM` supplies compute, networking, ingress/egress, deployment and
runtime foundations. It is not a single trust shortcut: IAM, keys, observability
and evidence remain separate controlled components with explicit contracts.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-OPS-PLATFORM-001` | approved environment definition | isolated local, staging, pilot or production environment is reproducibly provisioned | `OPS-001`, `SRV-030` | `ACC-043`, `ACC-058` |
| `CAP-OPS-PLATFORM-002` | approved workload manifest | workload, service and network policies reach a declared healthy state | `OPS-001`, `SRV-030` | `ACC-043`, `ACC-058` |
| `CAP-OPS-PLATFORM-003` | approved exposure/egress policy | gateway, WAF, rate, DDoS/CDN and egress controls enforce the policy | `OPS-001`, `SRV-030` | `ACC-043`, `ACC-058` |
| `CAP-OPS-PLATFORM-004` | component data-service declaration | relational, object, cache or queue service is bound to a classification-aware profile | `OPS-001`, `SRV-030` | `ACC-043`, `ACC-058` |
| `CAP-OPS-PLATFORM-005` | signed release or continuity action | configuration, feature gate, deploy, rollback, backup or DR action has an explicit outcome | `OPS-001`, `SRV-030` | `ACC-043`, `ACC-058` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-OPS-PLATFORM-001` | Environment provisioner | creates isolated accounts/projects, regions and baseline policies | infrastructure-as-code state |
| `ELM-OPS-PLATFORM-002` | Runtime fabric | schedules workloads and applies service/network policy | Kubernetes-compatible control plane |
| `ELM-OPS-PLATFORM-003` | Edge and egress controls | enforces ingress, WAF, rate, DDoS/CDN and outbound policy | gateway/network tier |
| `ELM-OPS-PLATFORM-004` | Managed data plane | provides classification-aware databases, object, cache and queue profiles | isolated platform services |
| `ELM-OPS-PLATFORM-005` | Delivery and continuity controller | executes deployment, rollback, backup and recovery workflows | CI/CD and recovery control plane |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-021` | bidirectional | all deployed components | `001`–`005` | unhealthy, incompatible or policy-rejected workload does not become ready |
| `CTR-035` | read | `OPS-IAM` | `001`–`005` | missing or unauthorised workload/operator identity blocks the action |
| `CTR-036` | read | `OPS-KEYS` | `002`–`005` | unavailable/unapproved secret or key operation blocks the dependent action |
| `CTR-037` | publish | `OPS-OBS` | `001`–`005` | telemetry loss is visible and follows bounded buffering/safe-degradation policy |
| `CTR-038` | publish | `OPS-EVIDENCE` | `001`, `003`, `005` | rejected provenance/integrity leaves the action without accepted evidence |

Platform APIs never expose application payloads to unrelated workloads or
infrastructure administrators by default.

## State, data and trust

Stores only data declared by each component inventory. Environment, namespace,
service identity and network policy are hard isolation boundaries. Control-plane
administrators are not automatically business-data or key custodians.

## Security, privacy and failure handling

Misconfiguration, capacity exhaustion, dependency outage, failed deployment,
regional loss and backup/restore failure have explicit degraded/fail-closed
behaviour. A rollback is allowed only to an approved compatible non-blocked
release.

## Deployment and operations

Infrastructure is code-reviewed, digest-pinned, policy-checked and reproducible.
Multi-zone/region topology, SLO/RTO/RPO, patching and restore exercises are
component/data-class specific rather than blanket claims.

## Verification and traceability

Clean bootstrap, policy-as-code, network isolation, load/soak, chaos/failover,
backup/restore, incompatible rollback, secret scanning and regional recovery
tests produce evidence.

Primary coverage: `OPS-001`, `SRV-030`, `ACC-043`, `ACC-058`, `J-22`,
`CTR-021` and the supporting `CTR-035`–`CTR-038` boundaries.

## Decisions, risks and deviations

- `OPEN`: production provider, regional topology, component SLO/RTO/RPO values,
  data-service profiles and break-glass continuity design require approval.
- Risk: shared control-plane failure or privilege can cross component boundaries;
  isolation, recovery and administrative separation require independent evidence.

## Upstream references

- [EUDI CI workflows](../../upstream/eu-digital-identity-wallet/eudi-infra-ci)
- upstream component Docker/Compose examples are development references only;
  no complete EUDI production runtime platform is provided upstream.
