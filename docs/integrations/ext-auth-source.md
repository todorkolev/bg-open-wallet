# EXT-AUTH-SOURCE — Authentic Sources

[← External integrations](README.md) · [Adapter](../components/adp-reg.md)

> **Status:** `DRAFT`

> **Active profile allocation:** `SYNTHETIC_E2E_V1` selects the isolated
> `synthetic-registry-v1` implementation of the logical `EXT-AUTH-SOURCE` port
> behind `ADP-REG`. It receives only generated `SYN-*` requests and makes no real
> external endpoint, authority or identity claim. The real-source integration
> described below remains `OPEN` only for promotion. SYNTHETIC_FULL_V1 adds DEC-030 generated country-pair matching and DEC-022 internal membership fixtures; neither is a real authentic-source authority or external route.

## Authority and ownership

Each legally recognised public/private register or designated intermediary owns
its authoritative attributes, access decision, correction process and service.
The wallet project does not copy that authority by normalising a response.

## Onboarding

Per source: mandate, attribute/schema/purpose map, controller roles, endpoint and
auth profile, service identity, provenance/signature, freshness, retention,
support/incident contacts, test data and correction/remediation procedure. The
versioned artefacts, sandbox promotion and exit evidence follow the shared
[provider integration package](../delivery/onboarding-implementation-plan.md#provider-integration-package).

## Trust

Only approved source identity, signed/authenticated channel, TS11/OOTS/ETSI
119 478 discovery/profile and verifiable provenance are trusted. Endpoint
discovery is validated; DNS or configuration alone is insufficient.

## Exchanged data

Minimum requested identifiers/attributes, purpose and authorisation evidence;
result, provenance, source/schema version and timestamps. Bulk population copies,
unrelated attributes and durable identity hashes are prohibited.

## Outage behavior

Unavailable, stale, partial, ambiguous or schema-incompatible results fail
closed for issuance/verification. No unofficial cache or manual database query
is treated as an equivalent source. In `SYNTHETIC_E2E_V1`, any attempt to reach
a real external endpoint fails before egress rather than falling back from the
selected implementation of this logical port.

## Evidence

Authority/contract, attribute and legal-purpose map, endpoint/key pins, sample
signed results, conformance/security/privacy tests, access logs and retention
deletion evidence. Promotion evidence also includes a negative proof that the
external connector, credentials and endpoints are absent from the synthetic
runtime and its network trace.

## Profile decision

- `SELECTED — SYNTHETIC_E2E_V1`: the logical `EXT-AUTH-SOURCE` port is served
  only by `synthetic-registry-v1` through `ADP-REG`; no real external call occurs.
- `OPEN — PROMOTION ONLY`: mandate, real source, actor/controller allocation,
  lawful purpose, profile, endpoints, credentials, retention and evidence.

## Exit strategy

Migrate to another legally authorised source only after mapping and parallel
validation. Revoke source credentials, remove caches and preserve only required
provenance/evidence under the agreed retention.

## Upstream references

- [TS11 authentic-source interfaces](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts11-interfaces-and-formats-for-catalogue-of-attributes-and-catalogue-of-schemes.md)
