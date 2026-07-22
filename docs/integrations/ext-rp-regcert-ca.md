# EXT-RP-REGCERT-CA — Registration-Certificate Provider

[← External integrations](README.md) · [Adapter](../components/adp-rp-regcert-ca.md)

> **Status:** `DRAFT`

> **Active profile:** `CTR-007` is executable-disabled. Only schema/models and
> a negative no-route fixture exist; there is no adapter process/image,
> endpoint, CA identity, credential, egress, cache, queue or state. The active
> RP flow uses the separate access certificate and registry projection.

## Authority and ownership

The optional national Provider of registration certificates owns signing keys,
issuance/status and certificate policy. The Registrar remains authoritative for
registration facts; project code does not merge the two roles implicitly.

## Onboarding

Requires national mandate/option decision, provider notification and trust
anchor, certificate/schema profile, registrar synchronisation, lifecycle/status
endpoints, SLA, rollover and incident contacts plus a segregated test tenant.

## Trust

Trust combines valid provider chain/status with an exact match to the current
authoritative registration version. A signed certificate cannot legitimise an
unregistered or cancelled RP or expand its attributes/purpose.

## Exchanged data

RP/instance and registration-version reference, registered purpose/attribute
metadata, certificate/status/validity and receipts. Provider private keys remain
external; wallet-user activity is not shared.

## Outage behavior

If the certificate is optional, the pinned online Registrar path may be used. If
the profile makes it mandatory, outage/unknown/stale status blocks the operation.
The two cases remain distinguishable in UX and evidence.

## Evidence

Mandate/profile, trust entry, certificate and registry comparison, status and
rollover history, negative mismatch tests, outage exercise and key-custody proof.

## Exit strategy

Transition to online registry validation or another authorised provider under a
versioned profile, revoke old certificates/anchors and preserve required
registration evidence without indefinite certificate acceptance.

## Upstream references

- [ARF registration-certificate role](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/blob/c03dc5a5b185d4f7582cec550d3797cdd3d3023a/docs/architecture-and-reference-framework-main.md)
