# SVC-RPREG — Relying Party Registry

[← Components](README.md) · [Architecture](../architecture/README.md) · [Interfaces](../architecture/interfaces.md)

| Field | Value |
|---|---|
| Kind / ownership | candidate registry service / registrar operator role pending Q-01/Q-10 authorization |
| Target path / work package | `services/rp-registry/` / `WP-50` |
| Specification status | `DRAFT` |
| Governing decisions | `Q-01`, `Q-10`, `Q-14`, `Q-16`, `Q-25` |
| Primary contracts | `CTR-005`–`CTR-007`, `CTR-017`, `CTR-023`, `CTR-042` |

## Purpose and boundary

`SVC-RPREG` registers relying-party legal identity, intended uses, allowed
attributes, contacts/endpoints, the approved non-discriminatory alternative-access
route and certificate references, and publishes versioned human/machine-readable
registry views. Approved project extensions also identify the accountable
controller, purpose/lawful-basis category, retention/rights route and any
intermediary actor/purpose; these are not represented as Annex I minimum fields.

- **Owns:** RP registration workflow/record, external lifecycle, registered
  alternative-access route and approved project policy extensions.
- **Does not own:** RP certificate-provider signing keys, certificate validity
  truth, RP business data, credential presentations, presentation history or
  another controller's rights decisions.
- **Invariant:** access-certificate authentication and registration/policy data
  remain separate; registry status cannot replace certificate validation, and a
  wallet/verifier use must not trigger a subject- or presentation-specific
  registry call, cookie or event.

```mermaid
flowchart LR
    RP[Relying Party] -->|CTR-005| RPREG[SVC-RPREG]
    RPREG -->|CTR-006| ACA[ADP-RP-ACCESS-CA]
    RPREG -. future CTR-007 disabled .-> RCA[ADP-RP-REGCERT-CA]
    Wallet[Wallet apps] -->|CTR-017/023| RPREG
    Verifier[SVC-VERIFIER] -->|CTR-005| RPREG
```

## Capabilities and internal elements

| Capability ID | Trigger/input | Observable result | Requirements | Acceptance |
|---|---|---|---|---|
| `CAP-SVC-RPREG-001` | synthetic registrar fixture | versioned RP/service/instance/purpose/attribute policy and exact `synthetic-assisted-web-v1` route for both use cases; real legal identity/controller/alternative route remains promotion-only | `WAL-026`, `SRV-007` | `ACC-003`, `ACC-004`, `ACC-020`, `ACC-025`, `ACC-040` |
| `CAP-SVC-RPREG-002` | active access-certificate issuance/change; future registration-certificate branch | active separate access-certificate reference/lifecycle evidence; optional registration certificate has only schema/no-route fixture and no adapter runtime/state | `SRV-007`, `SRV-008` | `ACC-005`, `ACC-020` |
| `CAP-SVC-RPREG-003` | lifecycle command | `REGISTERED`, `SUSPENDED` or `CANCELLED` public state with durable change record | `SRV-008` | `ACC-005`, `ACC-020`, `ACC-033` |
| `CAP-SVC-RPREG-004` | scheduled 15-minute use-independent refresh | ES256 least-data envelope binds profile, monotonic sequence, issue/expiry (≤24h), previous/payload digests and exact RP/service/instance/purpose/attribute/alternative route without per-use tracking | `SRV-008`, `SRV-022`, `SRV-025`, `DAT-001`, `DAT-002` | `ACC-003`–`ACC-005`, `ACC-032`, `ACC-042`, `ACC-047`, `ACC-048`, `ACC-053`, `ACC-064` |
| `CAP-SVC-RPREG-005` | explicit user-authorized TS7/TS8 lookup | pinned support/contact channel or explicit no-result without false delivery claim or presentation correlation; the authorization permits this lookup and is not represented as the controller's GDPR basis or consent | `WAL-020`, `WAL-028` | `ACC-023`, `ACC-045` |

| Element ID | Element | Responsibility | Runtime / store |
|---|---|---|---|
| `ELM-SVC-RPREG-001` | Registrar API/workflow | application, review, four-eyes and lifecycle commands | protected admin API and workflow state |
| `ELM-SVC-RPREG-002` | Registration store | versioned legal/policy/contact/certificate references | relational store; ten-year controlled records |
| `ELM-SVC-RPREG-003` | Public publication API | signed/versioned, cacheable bulk RP views and constrained explicit lookups without per-client markers | read-optimized projection |
| `ELM-SVC-RPREG-004` | Certificate coordinator | adapter requests and reference reconciliation | no certificate-provider private keys |

## Interfaces and dependencies

| Contract | Direction | Peer | Capabilities | Failure behavior |
|---|---|---|---|---|
| `CTR-005` | bidirectional/publish-read | RP/registrar clients, wallet and verifier consumers | `001`, `003`, `004` | invalid/unauthorized change is rejected; unavailable/unknown/stale registry view blocks or risk-gates per exact policy without per-use lookup |
| `CTR-006` | bidirectional/active | `ADP-RP-ACCESS-CA` | `002` | unknown/revoked/mismatched access certificate remains explicit |
| `CTR-007` | future/disabled | `ADP-RP-REGCERT-CA` | `002` negative gate only | invocation rejects before process/endpoint/call/state; absence does not block active access-certificate/registry flow |
| `CTR-017`, `CTR-023` | read with fresh user authorization for the lookup | wallet apps | `005` | denied/stale/no contact returns no false action state |
| `CTR-031` | SYNTHETIC_FULL_V1 synthetic read; SYNTHETIC_E2E_V1 disabled | `SVC-CATALOG` | `001`, `004` | E2E invocation rejects before resolver/cache/call/state; its embedded PID/RP/PoA manifest still validates locally. FULL DEC-022/DEC-030 consumes only exact namespaced SVC-CATALOG snapshots bound to the existing signed release manifest and authenticated provider projection where applicable; missing, stale, unknown, conflicting or rollback input blocks use, with no new signer, presentation-time fetch or real-authority route. |
| `CTR-042` | bidirectional | data subject through published intake or verified client, plus registry processors | `001`, `003`, `004`, `005` | intake does not require an account; disclosure/mutation uses proportionate verification, and controller, scope, legal exception, processor or backup disposition remains explicit; a retained statutory record is never reported as deleted |

Normal wallet/verifier consumption uses signed cacheable publication with
scheduled, bucketed and use-independent refresh. `CTR-005` is not a presentation
callback: a verifier session cannot cause a per-subject registry read, and edge
metadata is neither embedded in the public record nor retained as RP activity.

## State, data and trust

```mermaid
stateDiagram-v2
    [*] --> REGISTERED: approved registration
    REGISTERED --> SUSPENDED: authorized suspension
    SUSPENDED --> REGISTERED: authorized re-establishment
    REGISTERED --> CANCELLED: authorized cancellation
    SUSPENDED --> CANCELLED: authorized cancellation
```

Internal `DRAFT`/`REVIEW` are workflow states, not public lifecycle states.

| Asset/state | Data class | Location | Retention reference | Protection/key owner |
|---|---|---|---|---|
| registration/change record | D2–D3 | registry DB | 10 years for applicable records | registrar/workload identity |
| public RP view | D1–D2 | read projection/cache | lifecycle/history policy | signed publication key |
| support/contact endpoints | D2 | registry/public view as approved | registration lifecycle | registrar-approved source |
| rights request/disposition and deletion marker | D2–D3 | controller-scoped workflow store | approved rights/evidence schedule | registrar/workload identity; no global subject key |

## Security, privacy and failure handling

Signed least-data publication е exact `bgow-project-wire-v1` compact JWS с
`kid=<current immutable key_version_id за logical rp-projection-signer>` и
RP-projection `typ`. JCS payload-ът съдържа точно
profile/sequence/issue/expiry/previous/payload digests и embedded `payload`;
`payload_digest` е SHA-256 само върху JCS bytes на `payload`, а chain digest-ът
е върху ASCII bytes на предходния compact JWS (64 нули за genesis). Extra
envelope member, non-canonical JSON/header, wrong `kid`/`typ` или chain input
се отказва.

Двата active records и всички техни actor/instance/endpoint/audience/purpose,
controller/test-basis/recipient/retention/contact/access-certificate/policy
стойности са exact в machine profile-а; implementation не генерира defaults.
`NOT_APPLICABLE_SYNTHETIC` е видим test marker, не legal approval. Unknown,
missing или extra record field и всяка неподписана/mixed-version стойност се
отхвърлят преди display или disclosure.

Dynamic access-certificate reference включва exact leaf DER/SPKI digests,
leaf/issuer key IDs, validity/CRL/status и policy binding. Allowed-attributes
digest-ът е SHA-256 lowercase hex върху RFC 8785 JCS object с точно members
`domain=BGOW_RP_ALLOWED_ATTRIBUTES_V1` и UTF-8 lexicographically sorted unique
`allowed_attributes`. Online record-ът свързва leaf key с
`verifier-request-signer`; proximity record-ът използва distinct run-scoped
device-local ReaderAuth key и cross-channel reuse се отказва.

- Prevent unauthorized registry change, role conflation, certificate-reference
  substitution, enumeration and stale-cache false acceptance.
- Four-eyes and immutable audit apply to privileged lifecycle/policy actions.
- Registry never stores CA signing keys, presentation payload/history, verifier
  session identifiers or credential/status-query identifiers.
- Public responses are uniform, signed and cacheable; query strings, cookies,
  IP/user-agent/TLS fingerprints and exact timestamps are allowlist-minimised at
  the edge and cannot be joined to registration/workflow identifiers.
- `CTR-042` is controller-scoped. Erasure/rectification/export is completed only
  after local and processor disposition is known and deletion markers/key state
  are applied before any backup restore is exposed. A ten-year legal-retention
  exception returns its exact scope and review date rather than false success.

## Deployment and operations

| Deployment unit | Exposure | Scale/HA | Health/SLO | Backup/upgrade |
|---|---|---|---|---|
| admin API/workflow, public query API and projection worker | protected synthetic registrar/read boundaries; real public exposure `OPEN — PROMOTION ONLY` | active fixture scale and signed projection; production multi-zone/read replicas `OPEN — PROMOTION ONLY` | active signed projection refreshes every 15 minutes and expires within 24 hours; production lookup/change propagation SLO `OPEN — PROMOTION ONLY` | synthetic rebuild/reseed plus signed-history/audit test; production PITR `OPEN — PROMOTION ONLY` |

## Verification and traceability

Tests cover signed bulk/cache equivalence, absence of cookies and per-use calls,
edge-log graph reconstruction, enumeration resistance, explicit authorization for
TS7/TS8 contact, controller-scoped rights disposition, statutory exceptions,
processor confirmation and old-backup non-resurrection.

Primary coverage: `SRV-007`, `SRV-008`, verifier dependencies
`SRV-022`, the active catalogue negative gate `SRV-025`, `WAL-020`, `WAL-026`,
`WAL-028`, `DAT-002`, and
`ACC-003`–`ACC-005`, `ACC-015`, `ACC-020`, `ACC-023`, `ACC-025`, `ACC-032`,
`ACC-033`, `ACC-040`–`ACC-043`, `ACC-045`, `ACC-047`, `ACC-048`,
`ACC-053`, `ACC-064`. Relevant end-to-end views are `J-15`, `J-16`, `J-18` and `J-27`;
privacy-rights handling follows `CTR-042`.

## Decisions, risks and deviations

- `OPEN — PROMOTION ONLY`: national registrar authority, real certificate
  providers, production signed-view authorization/contact publication and
  legal retention exceptions. Active synthetic projection/wire profile and
  `.test` actors are fixed separately.
- Project legal-basis/controller/retention fields must not be labelled Annex I minimum.

## SYNTHETIC_FULL_V1 registrar and intermediary

`DEC-030` admits APP-OPERATOR as the protected registrar UI. Separate
MAKER/CHECKER JWS authorize `/v1/admin/lifecycle`; REGISTRAR supplies only
scoped permission. SUSPENDED/CANCELLED is propagated into the signed
projection, and verifier `/v1/admission` denies with `RP_REVOKED` using the
current service-side admission view. Refresh/invalidation is use-independent;
no holder/session/presentation-triggered registry fetch or joined audit exists.
Stale/unknown projection remains fail-closed.

FULL adds separate synthetic records for the two DEC-022 membership RPs, a
J-15 intermediary and the TS12 PSP; the inherited E2E exact-two-record rule
continues only for E2E. The intermediary's actor, purpose, endpoints and
allowed attributes are explicit and distinct from the final RP, with no
shared data store. Catalogue reads use the FULL CTR-031 branch, exact
synthetic snapshot and current provider projection. Lifecycle/admission,
intermediary separation, wrong-role/JWS replay and no per-use lookup are
verified by negative tests plus human demo/smoke. Real actors stay gated.
