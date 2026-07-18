# EXT-RP — Relying Parties and Intermediaries

[← External integrations](README.md) · [RP SDK](../components/pkg-rp-sdk.md)

> **Status:** `DRAFT`

## Authority and ownership

Each registered RP owns its service, lawful purpose, data processing and RP
instances. An intermediary remains a distinct regulated RP boundary and cannot
hide the legal RP or retain transaction content contrary to its obligations.
The project reference verifier is a reusable target integration asset, but it
does not transfer those RP responsibilities to the wallet project; production
deployment remains separately approved and profiled.

## Onboarding

Requires registration, intended use/allowed attributes, contacts/support URI,
instance endpoints, access certificate/key custody, optional registration
certificate, controller/retention information and tested verifier integration.

## Trust

Wallet trust is transaction-specific: registered identity and purpose, valid
access certificate, signed request, status/freshness and user consent. Successful
TLS or SDK use does not make an RP registered or authorised.

## Exchanged data

Signed presentation request, purpose/attribute set, nonce/state, RP/intermediary
identity, user-approved presentation and minimal result/errors. The RP receives
only claims approved for that transaction.

## Outage behavior

Unavailable RP, invalid/stale registration/certificate, mismatch or incomplete
response terminates the transaction without disclosure. The wallet retains only
the required local history and safe retry guidance.

## Evidence

Registration/certificate/status, request/response validation, consent and local
history records, interoperability tests, RP privacy/retention declaration and
incident/support contacts.

## Exit strategy

Suspend/cancel registration, revoke instance certificates, disable endpoints and
SDK versions, notify affected parties and retain/delete RP records according to
the authoritative registrar policy.

## Upstream references

- [Verifier endpoint](../../upstream/eu-digital-identity-wallet/eudi-srv-verifier-endpoint)
- [Verifier UI](../../upstream/eu-digital-identity-wallet/eudi-web-verifier)
- [Recruitment RP demo](../../upstream/eu-digital-identity-wallet/eudi-web-recruitment-service-demo)
