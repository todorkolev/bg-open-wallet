# EXT-RP-ACCESS-CA — RP Access-Certificate Provider

[← External integrations](README.md) · [Adapter](../components/adp-rp-access-ca.md)

> **Status:** `DRAFT`

> **Active profile allocation:** `SYNTHETIC_E2E_V1` selects the isolated
> `synthetic-rp-access-ca-v1` implementation of the logical provider port behind
> `ADP-RP-ACCESS-CA`. No real CA is called and the test CA creates no notified,
> mandated or production trust claim. The real integration below remains `OPEN`
> only for promotion.

## Authority and ownership

The notified/mandated Access CA owns certificate policy, issuance, status,
revocation and CA signing keys. Project components can request and validate but
cannot self-assert the provider's legal or trust status.

## Onboarding

Requires notification/trust-list evidence, CP/CPS and certificate profile,
registrar linkage, CSR/key-ownership process, endpoints, trust/status anchors,
SLA, incident/rollover contacts and test CA separated from production.

## Trust

Trust is anchored in the approved CA LoTE/trust material, profile constraints,
certificate chain/status and binding to the current registered RP instance. The
CA does not grant broader intended use than the Registrar record.

## Exchanged data

Registration approval/reference, RP/instance identity, CSR and proof of key
possession; certificate, chain, status/revocation and receipts. RP private keys
remain in the RP-controlled/approved secure boundary.

## Outage behavior

Issuance outage delays onboarding/renewal. Unknown/stale/revoked status fails
closed under the pinned presentation freshness policy; no untrusted alternate CA
or endlessly cached `valid` result is accepted. In the active synthetic profile,
an attempted real-CA call fails before egress and never falls back from the
selected synthetic implementation of the logical provider port.

## Evidence

Notification/trust entry, CP/CPS/profile, CSR/key-possession receipt,
certificate/status history, rollover/revocation tests, SLA/incident reports and
proof that project systems do not hold a real external CA signing key. Promotion
evidence also proves the real endpoints, credentials and roots are absent from
the synthetic runtime and that the synthetic root is rejected outside it.

## Profile decision

- `SELECTED — SYNTHETIC_E2E_V1`: the logical `EXT-RP-ACCESS-CA` provider port is
  served by isolated `synthetic-rp-access-ca-v1`; no real CA call or claim occurs.
- `OPEN — PROMOTION ONLY`: real CA notification/mandate, CP/CPS, registrar
  linkage, profile, endpoints, trust/status roots, key custody, SLA and evidence.

## Exit strategy

Controlled cross-certification or replacement-CA migration, overlap issuance,
wallet trust update and old-certificate revocation. Emergency denylisting and RP
re-enrollment are rehearsed.

## Upstream references

- [RP registration/EJBCA reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-relyingparty-registration-py)
- [Trust validator](../../upstream/eu-digital-identity-wallet/eudi-srv-trust-validator)
