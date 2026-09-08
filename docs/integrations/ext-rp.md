# EXT-RP — Relying Parties and Intermediaries

[← External integrations](README.md) · [RP SDK](../components/pkg-rp-sdk.md)

> **Status:** `DRAFT`

> **SYNTHETIC_E2E_V1 allocation:** the two direct synthetic RPs and pinned native
> online/proximity lanes; browser/DC-API and combined/intermediary paths are no-route.
> **SYNTHETIC_FULL_V1 allocation:** DEC-030 `synthetic-browser-intermediary-v1` adds
> synthetic browser, combined PID/membership and separately registered named-intermediary actors. Optional `CTR-007` remains disabled in both profiles.
> Institutional `CTR-022`/`CTR-023` hand-offs end at `.test` sinks; all real RP/recipient authority, external delivery and general browser interoperability remain promotion-gated.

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

Both profiles require registration, intended use/allowed attributes, synthetic
contacts, instance endpoints, access certificate/key custody and controller/retention information.
SYNTHETIC_E2E_V1 tests direct verifier integration only; SYNTHETIC_FULL_V1 additionally registers each browser RP, named intermediary and final RP separately under DEC-030, with distinct keys, audiences, purposes and allowed downstream scope.
FULL combined requests bind ordered PID/membership queries and each actor/purpose/claim/origin/audience/nonce/expiry; user authorization covers both scopes, and no intermediary inherits final-RP permission.
Real actors, optional registration certificates and real `CTR-022`/`CTR-023` channels remain promotion work with separate
authentication, availability, retention and escalation evidence; the FULL synthetic actor fixtures confer no external authority.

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
| `CTR-022` | active synthetic institutional hand-off; future `ADP-INCIDENT-NOTIF` dispatch to a registered RP channel | active receipt is `.test` only; future queued/delivered/failed/expired remain transport states, never RP acknowledgement/remediation/closure |
| `CTR-023` | active synthetic rights hand-off; future external browser/e-mail/phone route resolved through `SVC-RPREG` | active has no external/human delivery; future cancelled/no-channel/lookup-failed/handed-off remain distinct and never prove completed erasure |

## Exchanged data

Both profiles exchange a signed request, purpose/attribute set, nonce/state, registered RP identity, user-approved presentation and minimal result/errors.
SYNTHETIC_FULL_V1 additionally binds the distinct named-intermediary/final-RP identities and ordered combined claims under `synthetic-browser-intermediary-v1`; SYNTHETIC_E2E_V1 keeps those routes disabled.
The FULL browser bridge passes only origin/session-bound encrypted response bytes; intermediary forwarding has no decryption, persistence, queue/dead-letter, raw result/consent/handle cache or backup, including failure/retry/crash. Uncertain forwarding is terminal, partial success is never full success, and the final RP receives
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
