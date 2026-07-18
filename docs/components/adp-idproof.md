# ADP-IDPROOF — Identity Proofing Adapter

[← Component catalog](README.md) · [External integration](../integrations/ext-idproof.md)

| Field | Value |
|---|---|
| Kind / ownership | identity-proofing adapter / project-owned |
| Target path / work package | `adapters/identity-proofing/` / `WP-40` |
| Specification status | `DRAFT` |
| Primary contracts | internal result `CTR-004`; external provider `CTR-029` |

## Purpose and boundary

`ADP-IDPROOF` mediates the LoA High identification and delivery route used by
PID issuance. It normalises a completed external proofing ceremony into a
minimal, verifiable result. It neither authenticates the person by itself nor
equates Wallet Unit activation with civil-identity proofing.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-IDPROOF-001` | A purpose-, audience- and expiry-bound proofing session is created idempotently. | `SRV-026`, `ACC-002`, `ACC-046`, `ACC-059` |
| `CAP-ADP-IDPROOF-002` | Browser/app redirects and callbacks are accepted only from the approved route. | `SRV-026`, `ACC-002`, `ACC-046`, `ACC-059` |
| `CAP-ADP-IDPROOF-003` | State, nonce and transaction binding prevent correlation, replay and mix-up. | `SRV-026`, `ACC-002`, `ACC-046`, `ACC-059` |
| `CAP-ADP-IDPROOF-004` | Assurance method, subject binding and evidence reference are normalised without copying the ceremony. | `SRV-026`, `ACC-002`, `ACC-046`, `ACC-059` |
| `CAP-ADP-IDPROOF-005` | Cancellation, ambiguity, assisted and remediation outcomes remain distinct, terminal states. | `SRV-026`, `ACC-002`, `ACC-046`, `ACC-059` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-IDPROOF-001` | Session broker | Creates and correlates proofing transactions and redirect state. |
| `ELM-ADP-IDPROOF-002` | Callback verifier | Validates provider signature, audience, state, nonce and freshness. |
| `ELM-ADP-IDPROOF-003` | Result normaliser | Produces the minimal result and controlled evidence reference. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-004` | `SVC-PID/SVC-ATTEST ↔ ADP-IDPROOF` | `001`, `004`, `005` | Only the normalized, purpose-bound result crosses into an issuer; ambiguous/remediation outcomes remain non-success. |
| `CTR-029` | `ADP-IDPROOF ↔ EXT-IDPROOF` | `001`–`005` | Cancelled, expired, replayed, downgraded, ambiguous or remediation-required provider results never become success. |
| `CTR-035`, `CTR-036` | `OPS-IAM`, `OPS-KEYS` | `001`–`004` | Missing service authority or an unavailable signing/verification key blocks the transaction. |
| `CTR-037`, `CTR-038` | `OPS-OBS`, `OPS-EVIDENCE` | all | Audit/evidence failure is explicit; raw proofing artefacts are not copied to telemetry. |

## State, data and trust

The adapter accepts only an approved proofing authority, method/profile, signing
chain and freshness window. Durable data is limited to opaque session/subject
bindings, result, assurance metadata and evidence URI. Biometrics and document
images are not copied unless a separately approved legal/retention profile
requires them.

## Security, privacy and failure handling

Expired or replayed callbacks, wrong audience/state, weak assurance, ambiguous
subject binding, provider outage and user cancellation never produce a success.
Retry creates or resumes an explicitly linked session and cannot bypass a failed
proofing decision.

## Deployment and operations

The public callback edge is separated from the issuer network, protected by WAF,
rate limits and strict redirect allowlists. Provider keys, metadata and endpoint
changes use controlled rollout and rollback.

## Verification and traceability

Tests cover happy/cancelled/expired/ambiguous flows, replay and mix-up attacks,
callback substitution, assurance downgrade, duplicate delivery and privacy-safe
logging. Evidence binds the external result to the exact issuance transaction.

Primary coverage: `SRV-026`, `ACC-002`, `ACC-046`, `ACC-059`, `J-02`, `J-14` and
`CTR-004` and `CTR-029`.

## Decisions, risks and deviations

- `OPEN`: select the Bulgarian LoA High authority, approved proofing routes,
  assurance mapping, evidence retention and assisted-remediation authority.
- A provider response is not accepted as proof of LoA or subject identity until
  its exact profile and trust chain have been approved.

## Upstream references

- [PID issuer](../../upstream/eu-digital-identity-wallet/eudi-srv-pid-issuer)
- [Issuer authorisation backend](../../upstream/eu-digital-identity-wallet/eudi-srv-issuer-oidc-py)

These repositories inform protocol integration; they do not define the selected
Bulgarian LoA High authority or production ceremony.
