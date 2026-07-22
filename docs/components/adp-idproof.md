# ADP-IDPROOF — Identity Proofing Adapter

[← Component catalog](README.md) · [External integration](../integrations/ext-idproof.md)

| Field | Value |
|---|---|
| Kind / ownership | identity-proofing adapter / project-owned |
| Target path / work package | `adapters/identity-proofing/` / `WP-40` |
| Specification status | `DRAFT` |
| Primary contracts | internal result `CTR-004`; external provider `CTR-029` |

## Purpose and boundary

`ADP-IDPROOF` mediates the proofing route selected for PID issuance and
normalises its terminal outcome into a minimal, verifiable result. The selected
`SYNTHETIC_E2E_V1` branch is deterministic `synthetic-proofing-v1`: it emits only
reserved `SYN-*` subject/evidence references with `SYNTHETIC_ONLY` assurance and
performs no real identity ceremony or external-provider call. A LoA High route
is promotion-only. The adapter neither authenticates the person by itself nor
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
| `CTR-029` | `ADP-IDPROOF ↔ EXT-IDPROOF` logical port implemented by `synthetic-proofing-v1`; a real provider only after promotion | `001`–`005` | Non-`SYN-*`, cancelled, expired, replayed, downgraded, ambiguous, wrong-bound or remediation-required results never become success. |
| `CTR-035`, `CTR-036` | `OPS-IAM`, `OPS-KEYS` | `001`–`004` | Missing service authority or an unavailable signing/verification key blocks the transaction. |
| `CTR-037`, `CTR-038` | `OPS-OBS`, `OPS-EVIDENCE` | all | Audit/evidence failure is explicit; raw proofing artefacts are not copied to telemetry. |

## State, data and trust

The adapter accepts only the selected method/profile, signing chain and freshness
window. In the synthetic branch, purpose, audience, state, nonce, expiry and
issuer-transaction binding are mandatory, and durable references remain opaque
and `SYN-*`; raw ceremony, biometric and document artefacts do not exist. A real
authority/profile may add only the minimum separately authorised evidence under
its approved legal and retention profile.

## Security, privacy and failure handling

Expired or replayed callbacks, wrong audience/state, weak assurance, ambiguous
subject binding, provider outage and user cancellation never produce a success.
Retry creates or resumes an explicitly linked session and cannot bypass a failed
proofing decision.

## Deployment and operations

The selected synthetic callback/redirect endpoint is isolated under `.test`,
has no external egress and cannot be configured as a real authority. A future
public callback edge is separated from the issuer network, protected by WAF,
rate limits and strict redirect allowlists. Real provider keys, metadata and
endpoint changes use controlled rollout and rollback only after promotion.

## Verification and traceability

Tests cover happy/cancelled/expired/ambiguous flows, replay and mix-up attacks,
callback substitution, assurance downgrade, duplicate delivery and privacy-safe
logging. Evidence binds the selected proofing result to the exact issuance
transaction.
For `synthetic-proofing-v1`, fixtures also prove exact `SYN-*`/`SYNTHETIC_ONLY`
output, purpose/audience/state/nonce/expiry/transaction binding, terminal
negative outcomes and zero external-provider traffic.

Primary coverage: `SRV-026`, `ACC-002`, `ACC-046`, `ACC-059`, `J-02`, `J-14` and
`CTR-004` and `CTR-029`.

## Decisions, risks and deviations

- `SELECTED — SYNTHETIC_E2E_V1`: deterministic `synthetic-proofing-v1` with
  reserved opaque references and `SYNTHETIC_ONLY`; no LoA or real identity claim.
- `OPEN — PROMOTION ONLY`: Bulgarian LoA High authority, real proofing routes,
  assurance mapping, evidence retention and assisted-remediation authority.
- A provider response is not accepted as proof of LoA or subject identity until
  its exact profile and trust chain have been approved.

## Upstream references

- [PID issuer](../../upstream/eu-digital-identity-wallet/eudi-srv-pid-issuer)
- [Issuer authorisation backend](../../upstream/eu-digital-identity-wallet/eudi-srv-issuer-oidc-py)

These repositories inform protocol integration; they do not define the selected
Bulgarian LoA High authority or production ceremony.
