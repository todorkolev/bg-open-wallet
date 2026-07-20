# OPS-PLATFORM — Runtime Platform

[← Component catalog](README.md) · [Operations](../delivery/operations.md) · [Distribution](../integrations/ext-distribution.md)

| Field | Value |
|---|---|
| Kind / ownership | platform / project-owned |
| Target path / work package | `infra/platform/` / `WP-10` |
| Specification status | `DRAFT` |
| Primary contracts | `CTR-021`, release commitment `CTR-013`, release verification `CTR-014`; supporting `CTR-035`–`CTR-038`, deletion lifecycle `CTR-042` |

Каноничният [implementation technology
baseline](../architecture/implementation-technology-stack.md) избира
runtime, gateway и data-plane product families за този component.
Този dossier остава `DRAFT`, докато applicable exact versions,
digests, licences, environment profile и acceptance evidence не са пиновани;
агентът следва каноничния baseline и не избира паралелна
technology или непинован artefact.

## Purpose and boundary

`OPS-PLATFORM` supplies compute, networking, ingress/egress, deployment and
runtime foundations and owns the project release controller. It assembles and
promotes an exact release candidate only from approved source/build inputs, but
does not own signing keys, transparency/witness assurance or evidence-review
verdicts. IAM, keys, observability and evidence remain separate controlled
components with explicit contracts.

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-OPS-PLATFORM-001` | approved environment definition | isolated local, staging, pilot or production environment is reproducibly provisioned | `OPS-001`, `SRV-030` | `ACC-043`, `ACC-058` |
| `CAP-OPS-PLATFORM-002` | approved workload manifest | workload, service and network controls reach a declared healthy state | `OPS-001`, `SRV-030` | `ACC-043`, `ACC-058` |
| `CAP-OPS-PLATFORM-003` | approved exposure/egress/privacy policy | gateway, WAF, rate, DDoS/CDN and egress enforce positive route/field allowlists, hop-local identifiers and prohibited metadata joins | `OPS-001`, `SRV-030`, `DAT-001` | `ACC-013`, `ACC-042`, `ACC-043`, `ACC-058` |
| `CAP-OPS-PLATFORM-004` | component data-service declaration | relational, object or durable-job service is bound to classification, identifier namespace, retention, processor, backup and deletion-propagation profile | `OPS-001`, `SRV-030`, `SRV-033`, `DAT-001` | `ACC-015`, `ACC-042`, `ACC-043`, `ACC-058`, `ACC-068`, `ACC-069` |
| `CAP-OPS-PLATFORM-005` | approved source/build inputs, release request or continuity/deletion action | exact candidate and backup/restore outcome remain linked; restore reconciles deletion markers, revoked state and destroyed keys before traffic, and only binary release transparency is enabled | `GOV-001`, `OPS-001`, `SUP-001`, `SRV-030`, `SRV-033`, `DAT-001` | `ACC-014`, `ACC-015`, `ACC-026`, `ACC-042`, `ACC-043`, `ACC-058`, `ACC-068`, `ACC-069` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-OPS-PLATFORM-001` | Environment provisioner | creates isolated accounts/projects, regions and baseline policies | infrastructure-as-code state |
| `ELM-OPS-PLATFORM-002` | Runtime fabric | runs and supervises workloads and applies service/network controls | Rocky Linux 10 minimal, SELinux enforcing, Podman 5.8 OCI runtime and Quadlet/systemd host supervision; exact hosting provider remains open |
| `ELM-OPS-PLATFORM-003` | Edge and egress controls | enforces ingress/WAF/rate/DDoS/CDN/egress plus IP/UA/TLS/path/query/time/size minimisation and hop-local ID policy | project gateway/network tier plus external volumetric-DDoS/scrubbing contract under Q-25 |
| `ELM-OPS-PLATFORM-004` | Managed data plane | provides separated classification/retention/backup/deletion-aware relational, object and durable-job profiles | isolated per-component services; no shared schema/search/data lake |
| `ELM-OPS-PLATFORM-005` | Build, release and continuity controller | orchestrates builds/releases and only release-manifest `CTR-013`; controls backup/recovery with deletion-marker/key reconciliation before serve | CI/release and isolated recovery control planes; no identity `CAP-050` producer path |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-021` | bidirectional | all deployed components | `001`–`005` | unhealthy, incompatible or policy-rejected workload does not become ready |
| `CTR-013` | publish/finalize | `SVC-TLOG` | `005` | release is not distributable when exact manifest-hash finalization, inclusion/checkpoint or required witness evidence is missing/conflicting |
| `CTR-014` | read/verify | `SVC-TLOG`, `SVC-WIT` | `005` | invalid, inconsistent, unavailable or untrusted proof/checkpoint/witness material blocks distribution and remains an explicit release outcome |
| `CTR-035` | read | `OPS-IAM` | `001`–`005` | missing or unauthorised workload/operator identity blocks the action |
| `CTR-036` | read | `OPS-KEYS` | `002`–`005` | unavailable/unapproved secret or key operation blocks the dependent action |
| `CTR-037` | publish | `OPS-OBS` | `001`–`005` | telemetry loss is visible and follows bounded buffering/safe-degradation policy |
| `CTR-038` | publish | `OPS-EVIDENCE` | `001`, `003`, `005` | rejected provenance/integrity leaves the action without accepted evidence |
| `CTR-042` | enforce/reconcile | accountable component stores/processors and recovery workflow | `004`, `005` | incomplete active-store/processor/backup disposition stays pending/partial; restore remains isolated until deletion markers and crypto-erasure state are applied |
| distribution boundary `OPEN` | publish/promote | `EXT-DISTRIBUTION` | `005` | unavailable/rejected/mismatched channel or receipt remains an explicit non-release outcome; no direct CI bypass |

Platform APIs never expose application payloads to unrelated workloads or
infrastructure administrators by default.
Public edge/CDN/WAF logs use positive field allowlists. Caller IDs are replaced
per hop; raw source IP, UA, TLS fingerprint, path/query, referrer, exact time and
size are not forwarded to services or observability except an explicitly
approved short-lived isolated security form. There is no global trace key.

## State, data and trust

Stores only data declared by each component inventory. Environment, workload
identity, process/host and network policy are hard isolation boundaries. Platform
administrators are not automatically business-data or key custodians. Release
source/digests, dependency lock, SBOM/licence inventory, provenance, approval,
manifest and distribution outcome are D0–D2 supply-chain records; private
signing keys remain D4 inside `OPS-KEYS` and never enter CI or release storage.

## Security, privacy and failure handling

Misconfiguration, capacity exhaustion, dependency outage, failed deployment,
regional loss and backup/restore failure have explicit degraded/fail-closed
behaviour. A rollback is allowed only to an approved compatible non-blocked
release.
Backups are data-class/key scoped and never become an undeclared archive.
Deletion markers, processor receipts, tombstones and destroyed-key versions are
outside ordinary application rollback; clean-room restore replays/reconciles
them before endpoints become ready. A restored row without current retention
authority is quarantined, not served.

Mobile/verifier network design is supported with signed cacheable/bulk
registry/trust/status distribution and default-deny egress. Platform routing
does not require a presentation-triggered status/control-plane call and must not
create one for monitoring, rate limiting or cache fill.

## Deployment and operations

Infrastructure is code-reviewed, digest-pinned, policy-checked and reproducible.
Multi-zone/region topology, SLO/RTO/RPO, patching and restore exercises are
component/data-class specific rather than blanket claims.

## Verification and traceability

Clean bootstrap, reproducible-build comparison, dependency/SBOM/licence and
provenance verification, manifest-signing authorization, exact-hash
transparency finalization, distribution gate, policy-as-code, network isolation,
load/soak, chaos/failover, backup/restore, incompatible rollback, secret
scanning and regional recovery tests produce evidence. Privacy evidence adds
edge/service metadata allowlist inspection, cross-layer graph-reconstruction,
no-phone-home packet capture and restore-from-pre-deletion-backup drills proving
no record is readable before deletion/key reconciliation.

Primary coverage: `GOV-001`, `OPS-001`, `SUP-001`, `SRV-030`, `SRV-033`,
`ACC-014`, `ACC-015`, `ACC-026`, `ACC-042`, `ACC-043`, `ACC-058`,
`ACC-068`, `ACC-069`, `J-22`, `J-27`,
`CTR-013`, `CTR-014`, `CTR-021`, `CTR-035`–`CTR-038` and `CTR-042`.

## Decisions, risks and deviations

- `OPEN`: production provider, regional topology, component SLO/RTO/RPO values,
  exact managed-versus-self-hosted PostgreSQL/Ceph profiles, external
  volumetric-DDoS/scrubbing and distribution contracts/profiles, and
  break-glass continuity design require approval. These choices do not reopen
  the adopted Rocky/Podman/Quadlet/Ansible product family without an ADR.
- Risk: shared control-plane failure or privilege can cross component boundaries;
  isolation, recovery and administrative separation require independent evidence.

## Upstream references

- [EUDI CI workflows](../../upstream/eu-digital-identity-wallet/eudi-infra-ci)
- upstream component Docker/Compose examples are development references only;
  no complete EUDI production runtime platform is provided upstream.
