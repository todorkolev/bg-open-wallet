# ADP-SCA — Payment Strong Customer Authentication Adapter

[← Component catalog](README.md) · [Payment integration](../integrations/ext-payment.md)

| Field | Value |
|---|---|
| Kind / ownership | payment-SCA adapter / project-owned |
| Target path / work package | `adapters/payment-sca/` / `WP-70` |
| Specification status | `DRAFT` |
| Primary contract | `CTR-033` |

## Purpose and boundary

`ADP-SCA` connects the Wallet Unit to an approved payment/account-servicing
provider and supplies factor evidence plus transaction binding in support of
Strong Customer Authentication. It is not the QES Signature Creation
Application, does not initiate or execute a payment and does not determine
whether SCA is legally required, exempted or compliant; that determination
remains with the applicable PSP under the approved actor/scheme profile.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-SCA-001` | RP/provider identity, purpose and payment-SCA capability validate under the pinned profile. | `WAL-032`, `SRV-031`, `ACC-050` |
| `CAP-ADP-SCA-002` | Exact amount/currency, payee `name` plus payment-system `id`, and transaction context are parsed, canonically rendered and displayed without substitution. | `WAL-032`, `SRV-031`, `ACC-050` |
| `CAP-ADP-SCA-003` | At least two evidence-backed factors from distinct knowledge/possession/inherence categories are applied; their boundaries provide compromise isolation and protect authentication-data confidentiality. | `WAL-032`, `SRV-031`, `ACC-050` |
| `CAP-ADP-SCA-004` | A single-use authenticated result is cryptographically bound to the exact displayed amount and payee, transaction identifier and authorised audience. | `WAL-032`, `SRV-031`, `ACC-050` |
| `CAP-ADP-SCA-005` | Cancellation, expiry, retry and challenge status remain explicit and replay-safe. | `WAL-032`, `SRV-031`, `ACC-050` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-SCA-001` | Provider/profile verifier | Validates provider, RP, purpose, endpoint and capability metadata. |
| `ELM-ADP-SCA-002` | Transaction binding engine | Canonicalises WYSIWYS fields and binds device/user proof. |
| `ELM-ADP-SCA-003` | Challenge/result broker | Tracks idempotent challenge lifecycle and authenticated result. |
| `ELM-ADP-SCA-004` | Factor-policy validator | Validates distinct factor categories, approved independence boundaries and confidentiality-safe evidence without receiving factor secrets. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-033` | `APP-AND/APP-IOS ↔ ADP-SCA ↔ EXT-PAYMENT` | `001`–`005` | Altered, replayed, expired, wrong-audience, downgraded or unbound result fails closed. |
| `CTR-035`–`CTR-037` | platform identity, keys and audit | `001`, `003`–`005` | Missing authority/key or disallowed telemetry blocks processing; no payment credential enters shared logs. |

## State, data and trust

Processes transaction ID, exact amount, currency, exact payee, expiry,
challenge, factor-category/evidence references and result. Factor secrets and
raw authentication data never enter the adapter, logs or evidence export. It
trusts only registered RPs, approved payment providers and pinned signing/status
material. SCA-support evidence is purpose- and audience-bound and cannot be
replayed for QES or another payment.

## Security, privacy and failure handling

Transaction-data mismatch, changed amount/payee, replay, expired challenge,
missing or duplicate factor category, unproved independence boundary, known
factor compromise, authentication-data disclosure, unknown RP/provider,
device-integrity failure or provider outage fail closed. Compromise of one
factor boundary must not yield or authorize the other factor. User cancellation
is terminal for that challenge and is not retried silently.

## Deployment and operations

Provider connectors are separately configured and disabled until regulatory,
scheme and conformance profiles are approved. Sensitive data retention and
fraud-monitoring boundaries require an explicit controller/processor map.

## Verification and traceability

Tests cover two distinct factor categories, bidirectional single-factor
compromise isolation, authentication-data confidentiality, exact amount/payee
dynamic linking, WYSIWYS, replay/substitution, cancellation, cross-device flow,
provider outage, wrong audience and proof that no payment is executed by the
adapter. Evidence is labelled as SCA support and never as the PSP's regulatory
determination.

Primary coverage: `WAL-032`, `SRV-031`, `ACC-050`, `J-17` and `CTR-033`.

## Decisions, risks and deviations

- `OPEN`: approve the payment-sector legal actor, TS12/scheme profile,
  provider, cryptographic proof, retention and fraud-monitoring boundary.
- The adapter authenticates a payment transaction only; it neither initiates
  nor executes a payment and must not be presented as a QES SCA.
- The applicable PSP retains the decisions on SCA applicability, exemptions,
  transaction acceptance and PSD2/RTS compliance; adapter evidence cannot make
  those decisions automatically.
- `LAW-EU-023` and `LAW-EU-024` are `NOT_ASSESSED` candidate mappings, not a
  compliance verdict or actor allocation.

## Upstream references

- [TS12 v1.0.1 at the observed standards pin](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts12-electronic-payments-SCA-implementation-with-wallet.md)
- [TS12 payment data-model schema at the same pin](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/api/ts12-urn-eudi-sca-payment-1-data-model.json)
- [Testing application transaction-data scenario](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application)

No direct production payment adapter is available upstream.
