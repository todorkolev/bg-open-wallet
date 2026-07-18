# APP-VERIFIER — Reference Verifier / RP Application

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | target reference relying-party application / project-owned candidate |
| Target path / work package | `apps/verifier/` / `WP-50` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-03`, `Q-10`, `Q-15`, `Q-21`, `Q-26` |
| Primary contracts | planned `CTR-027`, `CTR-028`; existing `CTR-008` |

## Purpose and boundary

`APP-VERIFIER` is the target reference RP-facing application used to implement,
demonstrate and test remote/proximity presentations, intended-use policy and
accessible alternative paths. It is not a universal RP product or an authority
registry. Production deployment remains conditional on a reviewed controller,
retention, RP-registration, security and operations profile.

- **Owns:** RP operator/user UX, request composition within approved policy,
  session correlation and display of verifier results.
- **Does not own:** RP registration/certificates, cryptographic validation,
  wallet consent, trust/status truth or user identity master data.
- **Invariant:** it cannot request attributes outside the approved registration
  and cannot turn a warning/unknown validation result into success.

```mermaid
flowchart LR
    Operator[RP operator] --> VAPP[APP-VERIFIER]
    VAPP -->|CTR-027| VER[SVC-VERIFIER]
    VAPP -->|CTR-008| Wallet[APP-AND / APP-IOS]
    VER -->|CTR-028| Assurance[SVC-TRUST / SVC-STATUS / SVC-VAL]
    VER --> RPREG[SVC-RPREG]
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-APP-VERIFIER-001` | approved native/browser/combined/intermediary use case | request contains only separated registered actors, purposes and attributes under the correct protocol/profile | `SRV-007`, `SRV-022`, `WAL-005`, `WAL-006`, `WAL-008`, `WAL-029`, `WAL-030` | `ACC-003`, `ACC-004`, `ACC-020`, `ACC-036`, `ACC-047`, `ACC-048` |
| `CAP-APP-VERIFIER-002` | wallet response | machine-readable validation/policy result is rendered without exposing unnecessary claims | `SRV-010`, `SRV-011`, `SRV-022`, `DAT-001` | `ACC-005`–`ACC-007`, `ACC-030`, `ACC-032`, `ACC-047` |
| `CAP-APP-VERIFIER-003` | offline/proximity session | declared freshness/risk result and no false-online claim are shown | `WAL-004`, `WAL-016` | `ACC-006`, `ACC-007`, `ACC-036` |
| `CAP-APP-VERIFIER-004` | user declines/fails wallet route | approved accessible alternative path remains available | `WAL-014`, `WAL-026` | `ACC-025`, `ACC-029` |
| `CAP-APP-VERIFIER-005` | conformance run | deterministic positive/negative fixture result is exported without production personal data | `SEC-001`, `DAT-001` | `ACC-017`, `ACC-024`, `ACC-027`, `ACC-035`, `ACC-042` |
| `CAP-APP-VERIFIER-006` | ZKP or representation response | approved proof/mandate bindings and represented context are validated and displayed separately | `SRV-022`, `WAL-031`, `WAL-033` | `ACC-049`, `ACC-051` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-APP-VERIFIER-001` | RP operator UI | use-case selection and request preview | browser/mobile reference UI |
| `ELM-APP-VERIFIER-002` | Presentation client | QR/deep-link/proximity session orchestration | short-lived session state |
| `ELM-APP-VERIFIER-003` | Result renderer | validation/policy/freshness explanation | minimised result; no reusable credential copy by default |
| `ELM-APP-VERIFIER-004` | Test fixture mode | synthetic interoperability and negative scenarios | isolated synthetic data only |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-027` | bidirectional | `SVC-VERIFIER`, `PKG-RP-SDK` | all | schema/policy mismatch fails closed |
| `CTR-008` | bidirectional | `APP-AND`, `APP-IOS` | `001`, `003` | invalid/downgraded session is rejected |
| `CTR-005`–`CTR-007` | indirect/read | `SVC-RPREG`, certificate adapters | `001` | suspended/cancelled/invalid RP state prevents request |
| `CTR-028`, `CTR-031` | indirect/read | trust/status/validation and catalogue services | `002`, `003`, `006` | unknown/stale/error/schema conflict is never coerced to valid |

## State, data and trust

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| presentation session | D2–D3 | app/backend session store | use-case profile `OPEN` | opaque correlation; short TTL |
| disclosed result | D3 | RP business boundary | RP-declared policy | RP controller; field minimisation |
| synthetic fixture | synthetic | isolated test store | testkit policy | no production connector |

## Security, privacy and failure handling

- Prevent over-requesting, replay, response substitution, QR/deep-link abuse,
  downgrade and result/log payload leakage.
- Reference UI must clearly distinguish demo/test results from production trust.
- `SRV-022` controls the verifier-system boundary; controller/retention and
  profile-specific feature decomposition remain `OPEN`.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| reference client plus optional BFF | target RP surface; production exposure `OPEN` | horizontal for remote flows; device-local proximity mode | production targets `OPEN` | no credential archive by default |

## Verification and traceability

Controlled coverage includes `SRV-022`, `CTR-027`, `CTR-028`,
`ACC-003`–`ACC-007`, `ACC-017`, `ACC-020`,
`ACC-024`, `ACC-025`, `ACC-027`, `ACC-029`, `ACC-030`, `ACC-032`,
`ACC-035`, `ACC-036`, `ACC-041`, `ACC-042`, `ACC-047`–`ACC-049`,
`ACC-051` and `ACC-053`. End-to-end views are `J-15`, `J-16`, `J-23`
and `J-24`.

## Decisions, risks and deviations

- `OPEN`: reference-only versus reusable product scope, RP controller/retention
  profile, offline device support and exact SDK boundary.
- W2W verifier-wallet behavior remains disabled until Q-26 is decided.
