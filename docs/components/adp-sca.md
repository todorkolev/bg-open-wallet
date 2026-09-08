# ADP-SCA — Payment Strong Customer Authentication Adapter

[← Component catalog](README.md) · [Payment integration](../integrations/ext-payment.md)

| Field | Value |
|---|---|
| Kind / ownership | payment-sector connector / project-owned |
| Target path / work package | `adapters/payment-sca/` / `WP-70` |
| Specification status | `DRAFT` |
| Primary contract | FULL active-synthetic `CTR-033` under `DEC-030`; E2E disabled |

## Purpose and boundary

`ADP-SCA` is the selected FULL synthetic and future production boundary for connecting an approved ASPSP/PSP or payment RP to the project verifier
stack. It normalises provider identity, rulebook/profile, request delivery and
any later payment-network acknowledgement. It is **not** the Wallet Unit factor
engine, an SCA Attestation Provider, a generic project Attestation Provider, a
QES Signature Creation Application or a payment processor.

В `SYNTHETIC_E2E_V1` `CAP-033` е `DISABLED`: няма adapter capability
implementation, process, deployment, endpoint, issuer route или durable state.
Допустими са само contract/schema models и negative no-route fixture/stub;
следващите таблици пазят E2E gates и изрично добавят приетия FULL synthetic
branch по `DEC-030`; real-provider behavior остава promotion-only.

The ASPSP/PSP Attestation Provider issues the SCA Attestation directly to the
Wallet Unit through the approved external-issuer profile (`CTR-039`). At
authentication time the wallet returns an OID4VP/HAIP presentation; that
response is the SCA authentication result. Any later PSP decision to accept,
reject, exempt, initiate or settle a payment remains a distinct external state.

## Capabilities and internal elements

| Capability ID | Observable result | Controlled coverage |
|---|---|---|
| `CAP-ADP-SCA-001` | ASPSP Attestation Provider/payment-RP identity, role, trust/status, endpoint and exact SCA Attestation Rulebook validate. FULL: validate separate allowlisted synthetic PSP actor, type and status under DEC-030. | `WAL-032`, `SRV-031`, `ACC-050` |
| `CAP-ADP-SCA-002` | Connector passes a JAR-capable encrypted/signed OID4VP request with the SCA category, type metadata, disclosure policy and transaction schema context intact; it cannot replace wallet-side verification. FULL: execute JAR/signature/encryption and explicit unsigned-warning branches. | `WAL-032`, `SRV-031`, `ACC-050` |
| `CAP-ADP-SCA-003` | All four TS12 basic transaction types remain type/schema/version explicit and exact renderable payload is preserved without substitution. FULL: execute all four pinned synthetic transaction schemas. | `WAL-032`, `SRV-031`, `ACC-050` |
| `CAP-ADP-SCA-004` | Verifier-side result accepts only a holder-bound SD-JWT VC presentation with fresh unique KB-JWT `jti`, exact `response_mode`, `aud`, `nonce`, transaction hash and at least two distinct `amr` categories. FULL: validate emulator factor-isolation findings and exact KB-JWT bindings, without hardware/PSD2 claim. | `WAL-032`, `SRV-031`, `ACC-050` |
| `CAP-ADP-SCA-005` | SCA presentation result, provider acknowledgement and payment outcome have separate idempotent states; cancellation, expiry and replay never upgrade to success. FULL: preserve separate simulated PSP acknowledgement/payment outcome. | `WAL-032`, `SRV-031`, `ACC-050` |

| Element ID | Element | Responsibility |
|---|---|---|
| `ELM-ADP-SCA-001` | Actor/rulebook verifier | Validates provider/RP identity, role, trust/status, endpoint and pinned SCA Attestation Rulebook. FULL: active synthetic role under DEC-030 and the bounded TS12 rulebook. |
| `ELM-ADP-SCA-002` | Request connector | Preserves signed/encrypted OID4VP request, category/type/schema and disclosure-policy context. FULL: active synthetic role under DEC-030 and the bounded TS12 rulebook. |
| `ELM-ADP-SCA-003` | Result verifier bridge | Carries the response to `SVC-VERIFIER`/`PKG-RP-SDK` and preserves stable verification findings. FULL: active synthetic role under DEC-030 and the bounded TS12 rulebook. |
| `ELM-ADP-SCA-004` | Outcome separator | Keeps SCA authentication, external PSP acknowledgement and payment acceptance/settlement as different states. FULL: active synthetic role under DEC-030 and the bounded TS12 rulebook. |

## Interfaces and dependencies

| Contract | Direction / peer | Capabilities | Failure behavior |
|---|---|---|---|
| `CTR-039` | FULL internal PKG-TESTKIT ASPSP issuer ↔ wallet; SYNTHETIC_E2E_V1 disabled; real EXT-PAYMENT only after promotion | separate issuer prerequisite, never adapter issuance | FULL synthetic-ts12-sca-v1 validates issuer/type/rulebook, original signed type-separated status and holder binding; unknown/stale/conflicting input yields no usable SCA Attestation. |
| `CTR-033` | FULL internal synthetic payment RP ↔ ADP-SCA/PKG-RP-SDK/SVC-VERIFIER ↔ wallet; SYNTHETIC_E2E_V1 disabled | FULL `001`–`005`; E2E negative gate | E2E rejects before call/state. FULL category/type/schema/disclosure/signature/encryption/factor/binding/replay failure is terminal; real PSP authority remains promotion-gated. |
| `CTR-027` | FULL synthetic SCA specialization of the PKG-RP-SDK ↔ SVC-VERIFIER session (synthetic payment RP ↔ SVC-VERIFIER); SYNTHETIC_E2E_V1 specialization disabled | FULL `002`–`004`; E2E negative gate | FULL invalid RP session, request/result binding or callback state fails closed; no simulated payment acceptance is inferred from SCA authentication. |
| `CTR-028` | FULL SVC-VERIFIER ← signed SVC-TRUST/SVC-STATUS artefacts (original signed synthetic trust/status plus release-bound policy, read by SVC-VERIFIER on the adapter's behalf); transient validation is SVC-VERIFIER ↔ SVC-VAL over CTR-011; SYNTHETIC_E2E_V1 SCA disabled | FULL `001`, `004`; E2E negative gate | Missing/stale/inconsistent/wrong-type input fails closed; no validation-report cache or policy signer. Real-authority status admission remains promotion-gated. |
| `CTR-035`–`CTR-037` | platform identity, keys and audit | `001`, `002`, `005` | Missing authority/key or disallowed telemetry blocks processing; no attestation/payment payload enters generic logs. |

## State, data and trust

The adapter stores only bounded connector/session references, actor/profile
versions, request/response digests and external acknowledgement state. The
Wallet Unit retains the SCA Attestation and performs user authentication.
`SVC-VERIFIER` owns the RP presentation session; external actors own account,
fraud and payment state. Factor secrets, raw authentication data, account
credentials, full attestations and account/payment history never enter adapter
storage, telemetry or evidence exports.

Trust is pinned separately for the ASPSP Attestation Provider, payment RP,
attestation type/rulebook, credential status, request-signing/encryption keys
and OID4VP response verification. Project `SVC-ATTEST` authority is not reused.

## Security, privacy and failure handling

Wrong SCA category, undeclared transaction type/schema, failed disclosure
policy, invalid signed request, unsupported encrypted request, changed renderable
payload, expired request, wrong `aud`/`nonce`/`response_mode`, duplicate `jti`,
missing or duplicate `amr` category, invalid holder binding and provider
downgrade fail closed. An unsigned request follows the explicit TS12 warning and
separate-confirmation branch; it is never silently treated as signed.

The runtime may verify distinct `amr` categories but does not receive factor
secrets. Factor independence, compromise isolation and authentication-data
confidentiality are established by the approved wallet/device profile and
negative conformance evidence. User cancellation is terminal for that request.

## Deployment and operations

There is no E2E `ADP-SCA` deployment. FULL deploys the scoped synthetic connector. A future connector may be configured
only after actor, rulebook, trust/status, privacy, sectoral and conformance
profiles are approved. Sensitive-data retention and fraud/incident boundaries
then require an explicit controller/processor map; an outage can never create
an offline queued authorization for a later or changed transaction.

## Verification and traceability

Tests cover external SCA Attestation issuance, exact category/type metadata,
embedded disclosure policy, valid/invalid/unsigned signed-request branches,
JAR-encrypted request support, each of the four built-in transaction schemas,
canonical rendering and exact transaction authorization. Response tests cover holder binding,
fresh `jti`, `response_mode`, `aud`, `nonce`, transaction hash and two distinct
`amr` categories, plus compromise-isolation/confidentiality evidence. Negative
fixtures cover altered payment amount/payee and non-payment payloads, replay,
downgrade, cancellation, wrong actor and provider outage. They also prove that
the OID4VP result is not silently upgraded to PSP/payment acceptance.

Primary coverage: `WAL-032`, `SRV-031`, `ACC-050`, `J-17` and `CTR-033`.

## Decisions, risks and deviations

- `OPEN — PROMOTION ONLY`: approve the ASPSP Attestation Provider/payment-RP actors, exact TS12
  and SCA Attestation Rulebook pins, trust/status, external issuance,
  cryptographic profile, retention and fraud boundary.
- The applicable PSP retains SCA applicability, exemption, payment acceptance
  and PSD2/RTS compliance decisions.
- `LAW-EU-023` and `LAW-EU-024` are `NOT_ASSESSED` candidate mappings, not a
  compliance verdict or actor allocation.

## Upstream references

- [TS12 v1.0.1 at the locally recorded gitlink](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts12-electronic-payments-SCA-implementation-with-wallet.md)
- [TS12 payment schema at the same gitlink](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/api/ts12-urn-eudi-sca-payment-1-data-model.json)
- [Testing application at the locally recorded gitlink](https://github.com/eu-digital-identity-wallet/eudi-doc-testing-application/tree/142ffed5d41f57fc42d6ab245c208e58df76eaa2)

No direct production payment adapter is available in the linked upstream code.

## SYNTHETIC_FULL_V1 active boundary

`DEC-030` admits synthetic PSP issuer/payment-RP identities, TS12 1.0.1 and synthetic-ts12-sca-v1, with all four schemas and separate payment outcome.
The [FULL contract](../architecture/synthetic-full-v1.md) fixes actors, type/profile,
limits, privacy, failures and acceptance. All capabilities/elements above have
active synthetic implementation scope in FULL; E2E no-route fixtures and every
real authority/qualification/legal/promotion gate remain separate. Human demo,
automated smoke and all applicable negative tests are mandatory.
