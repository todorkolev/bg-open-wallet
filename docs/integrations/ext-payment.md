# EXT-PAYMENT — Payment and SCA Ecosystem

[← External integrations](README.md) · [SCA adapter](../components/adp-sca.md)

> **Status:** `DRAFT`

## Authority and ownership

The payment service provider, account-servicing provider and payment RP own the
payment transaction, account, fraud controls and sectoral obligations. The wallet
may perform approved SCA interaction but never executes or settles the payment.

## Onboarding

Requires provider/RP registration and trust, sectoral mandate/contract, TS12 and
payment profile, dynamic-linking fields, endpoint/client credentials, consent and
data-controller map, fraud/incident contacts, SLA and test scheme.

## Trust

Trust binds registered RP/provider identity, signed transaction data, amount,
currency, payee, nonce/audience/expiry and approved wallet authentication proof.
A valid wallet credential does not by itself authorise a payment.

## Exchanged data

Transaction/challenge identifiers, amount/currency/payee, purpose/context,
authentication request/result and bounded evidence. Account credentials and
unrelated wallet data remain in their respective owner boundaries.

## Outage behavior

Outage, changed transaction data, status uncertainty or expired challenge fails
closed. User cancellation is not converted to retry/success, and no offline
queue can later authorise a changed payment silently.

## Evidence

Profile/contract, registration/certificates, exact displayed and signed
transaction data, authentication result, replay/substitution tests, incident and
data-retention approvals.

## Exit strategy

Disable the connector and client credentials, preserve required dispute/audit
evidence, notify affected RPs/users and onboard another provider only after new
contract, profile and conformance approval.

## Upstream references

- [ARF technical-specification index (TS12)](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/blob/c03dc5a5b185d4f7582cec550d3797cdd3d3023a/docs/technical-specifications/README.md)
- [Transaction-data E2E tests](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application)
