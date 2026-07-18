# SVC-VAL — Validation Service

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | policy-driven validation service / project-owned boundary |
| Target path / work package | `services/validation-service/` / `WP-70` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-02`, `Q-11`, `Q-12`, `Q-14`, `Q-20`, `Q-21` |
| Primary contract | `CTR-011`; planned verifier dependency `CTR-028` |

## Purpose and boundary

`SVC-VAL` validates QES, credential and wallet evidence through separate exact,
versioned policies and returns a structured report with findings, inputs and
policy/version references.

- **Owns:** validation orchestration/report schema and approved validation policy execution.
- **Does not own:** business acceptance, issuer/status truth, trust publication,
  signing authorization, certification or long-term report retention by default.
- **Invariant:** a boolean alone is insufficient and one validation policy is
  never silently reused for another evidence type.

```mermaid
flowchart LR
    Consumers[Wallet / Verifier / RP] -->|CTR-011/028| VAL[SVC-VAL]
    VAL --> TRUST[SVC-TRUST]
    VAL --> STATUS[SVC-STATUS]
    VAL --> CAT[SVC-CATALOG]
    VAL -->|CTR-041| QTSP[ADP-QTSP]
    VAL --> OBS[OPS-OBS]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-VAL-001` | qualified signature, seal or preservation artefact/evidence and policy | structured typed signature/seal, certificate, mandate/capacity, qualified-service, revocation/time, timestamp, preservation and format findings | `SRV-011`, `SRV-032`, `WAL-011`, `WAL-027`, `WAL-035` | `ACC-009`, `ACC-010`, `ACC-037`, `ACC-038`, `ACC-060`, `ACC-061` |
| `CAP-SVC-VAL-002` | PID/attestation/presentation/ZKP/mandate evidence | format, issuer, qualification, trust, status, schema, request/proof/mandate bindings and profile findings remain distinct | `SRV-011`, `SRV-021`, `SRV-022`, `SRV-025`, `WAL-031`, `WAL-033`, `WAL-034` | `ACC-002`, `ACC-005`, `ACC-030`, `ACC-032`, `ACC-036`, `ACC-046`, `ACC-047`, `ACC-049`, `ACC-051`, `ACC-053` |
| `CAP-SVC-VAL-003` | wallet/WIA/KA evidence | exact wallet evidence policy and typed findings | `SRV-011`, `SRV-020` | `ACC-001`, `ACC-032`, `ACC-039` |
| `CAP-SVC-VAL-004` | validation request/retry | deterministic, machine-readable report; unsupported/unknown profile is explicit | `SRV-011`, `SRV-013`, `SRV-015` | `ACC-032`, `ACC-033` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-VAL-001` | Validation API | authenticated request, limits and report envelope | stateless API |
| `ELM-SVC-VAL-002` | Policy resolver | exact policy/profile/version selection | signed configuration/catalogue cache |
| `ELM-SVC-VAL-003` | Validation engines | isolated QES, credential and wallet-evidence engines | sandboxed libraries/processes |
| `ELM-SVC-VAL-004` | Report builder | typed findings, provenance and policy versions | transient; retention only by approved policy |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-011` | inbound/outbound | wallet/RP consumers | all | unsupported/timeout/unknown is a report finding, never valid |
| `CTR-028` | inbound/outbound | `SVC-VERIFIER`; `APP-VERIFIER` only for approved exact-version signed validation-policy/report cache | `002`, `003` | dependency policy/version/freshness is preserved; a cached result is never silently reused for another artefact or claimed online-fresh |
| `CTR-009`, `CTR-010`, `CTR-031` | read | trust, status and catalogue services | all | stale/invalid dependency blocks or reports per exact policy |
| `CTR-041` | bidirectional | `ADP-QTSP` only; the adapter owns the external QTSP boundary | `001`, `004` | failed qualification, proof, renewal or export validation cannot produce preserved success; no direct provider fallback |
| `CTR-037` | outbound | `OPS-OBS` | `004` | no document/credential/evidence body in telemetry |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| validation request/evidence | D2–D3, minimised | process memory/transient buffer | no retention by default | caller/service secure channel; D4 private keys, recovery secrets and provider credentials are prohibited |
| validation policy | D1–D2 | signed configuration | baseline/profile lifecycle | policy signer |
| machine-readable report | D2–D3 | returned to caller; optional approved store | policy-specific `OPEN` | service signature optional/profile-bound |

## Security, privacy and failure handling

- Sandbox untrusted documents/credentials; enforce size/time/format limits and
  prevent parser, SSRF, signature-wrapping and algorithm-downgrade attacks.
- Telemetry and errors never contain document, credential, PID or evidence payload.
- D4 secrets never cross the validation API or worker boundary; a payload that
  contains private-key material or provider credentials is rejected before parsing.
- Validation success is not a legal/business decision or certification verdict.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| API plus isolated validation workers | protected ecosystem API | horizontal workers by engine/profile | per-engine latency/queue targets `OPEN` | policies/libs exact-pinned; no request backup by default |

## Verification and traceability

Primary coverage: `SRV-011`, `SRV-015`, `SRV-020`–`SRV-022`, `SRV-025`, `SRV-032`,
and `ACC-001`,
`ACC-002`, `ACC-005`, `ACC-009`, `ACC-010`, `ACC-030`, `ACC-032`,
`ACC-033`, `ACC-035`–`ACC-039`, `ACC-041`, `ACC-042`, `ACC-046`,
`ACC-047`, `ACC-049`, `ACC-051`, `ACC-053`, `ACC-060`, `ACC-061`. Relevant
views are `J-14`, `J-16`, `J-17`, `J-23`–`J-26`.

## Decisions, risks and deviations

- `OPEN`: exact ETSI/EUDI policies, supported report signature/retention,
  qualified-service sources and production validation role under Q-21.
- Generic library output is not evidence of profile conformance without the tests.
