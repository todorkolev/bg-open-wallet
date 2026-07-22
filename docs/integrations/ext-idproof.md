# EXT-IDPROOF — LoA High Identity-Proofing Authority

[← External integrations](README.md) · [Adapter](../components/adp-idproof.md)

> **Status:** `DRAFT`

> **Active profile allocation:** `SYNTHETIC_E2E_V1` selects
> `synthetic-proofing-v1` as the isolated implementation of the logical
> `EXT-IDPROOF` port. No real provider is called, no external ceremony is
> simulated as real, and `SYNTHETIC_ONLY` is not a LoA claim. The real-provider
> integration below remains `OPEN` only for promotion.

## Authority and ownership

The designated identity-proofing/eID/delivery authority owns the civil-identity
ceremony, assurance result, remediation and source evidence. `ADP-IDPROOF` only
integrates an approved result into PID issuance.

## Onboarding

Requires institutional mandate, LoA/profile mapping, controller/processor roles,
metadata/endpoints/keys, test tenant, callback/redirect allowlists, assurance
method catalogue, incident contacts and retention agreement. These inputs are
materialised through the shared
[provider integration package](../delivery/onboarding-implementation-plan.md#provider-integration-package)
and the same portable scenarios used by the synthetic onboarding profile.

## Trust

Trust is based on the approved authority, authenticated channel, signed and
audience-bound result, method/assurance claim, freshness and subject binding.
Wallet Unit activation is not accepted as substitute identity proofing.

## Exchanged data

Opaque session/state, purpose, requested assurance, minimal subject binding,
result/method/time and evidence reference. Biometric or document evidence remains
with the authority unless separately authorised and necessary.

## Outage behavior

Outage, ambiguous identity, weak assurance, cancelled/expired session or invalid
callback blocks PID issuance. Assisted remediation follows the authority's
procedure and cannot be simulated by project operators. In the active synthetic
profile, an attempted real-provider call fails before egress and cannot trigger
a fallback success from the selected logical port.

## Evidence

Contract/profile version, signed result, callback validation, assurance mapping,
negative/replay tests, incident/SLA records and privacy/retention approval.
Promotion evidence includes proof that real endpoints, credentials and provider
claims are absent from the synthetic runtime.

## Profile decision

- `SELECTED — SYNTHETIC_E2E_V1`: `synthetic-proofing-v1`, generated `SYN-*`
  references and `SYNTHETIC_ONLY`, with no external or human ceremony.
- `OPEN — PROMOTION ONLY`: real authority, LoA route, trust chain, assurance
  mapping, remediation, retention, processor roles and operating evidence.

## Exit strategy

Support a second approved authority/profile or pause issuance. Existing PID and
evidence lifecycles follow issuer policy; sessions and authority-specific data
are deleted/archived according to the approved transition plan.

## Upstream references

- [PID issuer](../../upstream/eu-digital-identity-wallet/eudi-srv-pid-issuer)
- [Issuer authorisation backend](../../upstream/eu-digital-identity-wallet/eudi-srv-issuer-oidc-py)
