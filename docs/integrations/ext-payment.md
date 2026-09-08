# EXT-PAYMENT — Payment and SCA Ecosystem

[← External integrations](README.md) · [SCA adapter](../components/adp-sca.md)

> **Status:** `DRAFT`

> **SYNTHETIC_E2E_V1 allocation:** SCA is disabled: no credential configuration,
> ADP-SCA process, payment-RP endpoint, factor evaluator, queue or state;
> `CTR-033`/`CTR-039` reject before call or wallet authorization.
> **SYNTHETIC_FULL_V1:** DEC-030 `synthetic-ts12-sca-v1` admits separate internal PKG-TESTKIT ASPSP issuer/payment-RP `.test` peers, four pinned TS12 schemas, independent emulator factors and original signed type-separated PSP status.
> FULL request/holder/KB-JWT transaction bindings and synthetic lifecycle execute through `CTR-033`/`CTR-039`; SCA authentication and simulated PSP outcome remain separate. Real actors, financial authority, payment networks and PSD2/platform assurance remain promotion-gated.

## Authority and ownership

The ASPSP/PSP Attestation Provider owns SCA Attestation issuance and lifecycle;
the payment RP owns the OID4VP authentication request; the applicable PSP owns
the account, fraud controls, SCA applicability/exemption decision and payment
outcome. The Wallet Unit performs approved SCA interaction but never initiates,
accepts or settles the payment merely by returning a presentation.

## Onboarding

Requires separate registration/trust for the ASPSP Attestation Provider and
payment RP, a pinned TS12 version and SCA Attestation Rulebook, attestation
type/status and external OpenID4VCI issuance profile, OID4VP/HAIP/JAR request and
response profile, transaction schemas/rendering rules, endpoint credentials,
controller map, fraud/incident contacts, SLA and conformance suite.

## Trust

Trust binds the external issuer, payment RP, SCA Attestation category/type and
status, embedded disclosure policy, request signing/encryption keys, declared
transaction type/schema, `aud`/`nonce`/expiry and holder-bound response. A valid
SCA Attestation does not by itself authenticate or authorise a transaction, and
a valid OID4VP response does not by itself prove later PSP/payment acceptance.

## Exchanged data

SCA Attestation/type metadata, minimised presentation fields, exact schema-valid
transaction payload, request signature/encryption context and bounded response
evidence. The wallet response includes KB-JWT `jti`, `response_mode`, `amr`,
`aud`, `nonce` and transaction-data binding. Account credentials, factor secrets,
raw authentication data, account history and unrelated wallet data remain in
their respective owner boundaries.

## Outage behavior

Unknown issuer/RP/status/rulebook, category/type/schema or disclosure-policy
failure, invalid signature/encryption, replay, changed transaction data, wrong
audience/nonce/mode or expired request fails closed. Unsigned request follows the
explicit warning/confirmation branch; it is not silently accepted as signed.
User cancellation is not converted to retry/success, and no offline queue can
later authorise a changed transaction.

## Evidence

Actor/rulebook/profile, registration/certificates/status, external issuance,
exact request and displayed transaction data, OID4VP/KB-JWT verification,
distinct-factor/profile evidence, replay/substitution tests, separate PSP
acknowledgement state, incident and retention approvals.

## Exit strategy

Disable the connector and client credentials, preserve required dispute/audit
evidence, notify affected RPs/users and onboard another provider only after new
contract, profile and conformance approval.

## Upstream references

- [TS12 at the locally recorded gitlink](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts12-electronic-payments-SCA-implementation-with-wallet.md)
- [ARF technical-specification index at the locally recorded gitlink](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/blob/c03dc5a5b185d4f7582cec550d3797cdd3d3023a/docs/technical-specifications/README.md)
- [Transaction-data test application at the locally recorded gitlink](https://github.com/eu-digital-identity-wallet/eudi-doc-testing-application/tree/142ffed5d41f57fc42d6ab245c208e58df76eaa2)
