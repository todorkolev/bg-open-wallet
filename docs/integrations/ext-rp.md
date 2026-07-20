# EXT-RP — Relying Parties and Intermediaries

[← External integrations](README.md) · [RP SDK](../components/pkg-rp-sdk.md)

> **Status:** `DRAFT`

## Authority and ownership

Each registered RP owns its service, lawful purpose, data processing and RP
instances. An intermediary remains a distinct regulated RP boundary and cannot
hide the legal RP or retain transaction content contrary to its obligations.
The project reference verifier is a reusable target integration asset, but it
does not transfer those RP responsibilities to the wallet project; production
deployment remains separately approved and profiled. The RP also owns its
response to a user-initiated erasure hand-off and the actions it takes after an
approved incident notice; project dispatch evidence does not prove either
business outcome.

## Onboarding

Requires registration, intended use/allowed attributes, contacts/support URI,
instance endpoints, access certificate/key custody, optional registration
certificate, controller/retention information and tested verifier integration.
Onboarding separately verifies the `CTR-022` incident-recipient channel and the
`CTR-023` public support/erasure route, their authentication, availability,
retention and escalation contacts.

## Trust

Wallet trust is transaction-specific: registered identity and purpose, valid
access certificate, signed request, status/freshness and wallet disclosure authorization. Successful
TLS or SDK use does not make an RP registered or authorised. Incident dispatch
trust is package/authority/recipient specific, while erasure hand-off trust is
limited to resolving the registered RP contact; neither reuses presentation
success as authority.

## Contract semantics

| Contract | External interaction | Required semantic boundary |
|---|---|---|
| `CTR-005` | RP/registrar registration and signed discovery projection | registration state and certificate-provider state remain distinct; no per-presentation lookup |
| `CTR-008`, `CTR-027` | wallet presentation and RP/verifier session | only the user-approved presentation crosses; session success is not incident or erasure authority |
| `CTR-022` | `ADP-INCIDENT-NOTIF` dispatches an approved package to the registered RP channel | queued/delivered/failed/expired are transport states; delivery is not RP acknowledgement, remediation or closure |
| `CTR-023` | wallet resolves the RP support route through `SVC-RPREG` and hands the user to external browser/e-mail/phone | cancelled/no-channel/lookup-failed/handed-off are local states; hand-off is not authenticated submission, delivery or completed erasure |

## Exchanged data

Signed presentation request, purpose/attribute set, nonce/state, RP/intermediary
identity, user-approved presentation and minimal result/errors. The RP receives
only claims approved for that transaction. `CTR-022` separately carries a
recipient-specific, authority-approved and payload-minimised incident package.
`CTR-023` carries only the RP/contact/request metadata needed for user-controlled
external hand-off; claim values and credential payloads are excluded.

## Outage behavior

Unavailable RP, invalid/stale registration/certificate, mismatch or incomplete
response terminates the transaction without disclosure. The wallet retains only
the required local history and safe retry guidance. Incident-channel failure
remains recipient-specific and escalates through the approved alternate route;
it never becomes a delivered notice. Missing or failed erasure contact resolution
is shown as `no-channel`/`lookup-failed`, without claiming that an erasure request
was submitted or completed.

## Evidence

Registration/certificate/status, request/response validation, wallet disclosure authorization and local
history records, interoperability tests, RP privacy/retention declaration and
incident/support contacts. Evidence also covers `CTR-022` recipient binding,
dispatch/acknowledgement distinction and alternate-route failure, plus `CTR-023`
contact provenance, cancellation, failed hand-off and proof that hand-off is not
recorded as completed erasure.

## Exit strategy

Suspend/cancel registration, revoke instance certificates, disable endpoints and
SDK versions, notify affected parties and retain/delete RP records according to
the authoritative registrar policy.

## Upstream references

- [Verifier endpoint](../../upstream/eu-digital-identity-wallet/eudi-srv-verifier-endpoint)
- [Verifier UI](../../upstream/eu-digital-identity-wallet/eudi-web-verifier)
- [Recruitment RP demo](../../upstream/eu-digital-identity-wallet/eudi-web-recruitment-service-demo)
