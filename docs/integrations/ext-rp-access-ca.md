# EXT-RP-ACCESS-CA — RP Access-Certificate Provider

[← External integrations](README.md) · [Adapter](../components/adp-rp-access-ca.md)

> **Status:** `DRAFT`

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
or endlessly cached `valid` result is accepted.

## Evidence

Notification/trust entry, CP/CPS/profile, CSR/key-possession receipt,
certificate/status history, rollover/revocation tests, SLA/incident reports and
proof that project systems do not hold CA signing keys.

## Exit strategy

Controlled cross-certification or replacement-CA migration, overlap issuance,
wallet trust update and old-certificate revocation. Emergency denylisting and RP
re-enrollment are rehearsed.

## Upstream references

- [RP registration/EJBCA reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-relyingparty-registration-py)
- [Trust validator](../../upstream/eu-digital-identity-wallet/eudi-srv-trust-validator)
