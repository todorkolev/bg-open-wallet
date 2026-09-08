# EXT-TS11 — Attribute and Attestation Catalogues

[← External integrations](README.md) · [Authentic sources](ext-auth-source.md)

> **Status:** `DRAFT`

## Authority and ownership

The European Commission/OOTS catalogue operators and authorised Member-State or
scheme owners govern attribute and attestation entries, Rulebooks, schemas and
verification-service discovery. The project is a consumer and, only if mandated,
an authorised change requester.

## Contract boundary

Active `SYNTHETIC_E2E_V1` has no connection to this boundary. `CTR-031`
rejects before call/state; the active unsigned local PID/RP manifest is an
embedded release input, not a TS11 mirror. There is no catalogue process/image,
source worker, endpoint, credential, egress, cache or state in SYNTHETIC_E2E_V1. Only after separate real-authority
promotion may `SVC-CATALOG` ingest from or submit an approved change request to
this external integration. FULL DEC-022/DEC-030 already admits an internal fixture-ingestion worker and common catalogue for `ADP-REG`, `APP-AND`, `APP-IOS`, `APP-VERIFIER`, `SVC-PID`,
`SVC-ATTEST`, `SVC-PREG`, `SVC-RPREG`, `SVC-TRUST`, `SVC-VAL` and
`SVC-VERIFIER`, serving namespaced exact JCS/digest-bound release snapshots with authenticated provider projection; none calls
`EXT-TS11` directly. FULL has no authoritative catalogue claim, new catalogue signer or presentation-time fetch; real-source trust/authority stays promotion-gated.
For `SVC-PREG`, the dependency is limited to exact provider-role/profile
catalogue input; it cannot turn a catalogue entry into registration,
qualification or certification authority.

## Onboarding

Pin TS11/OOTS/ETSI 119 478 interfaces, catalogue/discovery locations, schema and
Rulebook integrity/version rules, trust authorities, requestor roles, test data,
SLA/rate limits and change-notification contacts.

## Trust

Catalogue records require authenticated authoritative origin, exact schema and
Rulebook URI/integrity, status/version, trust-framework metadata and freshness.
Catalogue discovery does not itself prove an endpoint response or issuer trust.

## Exchanged data

Attribute definitions/namespaces/types, authentic-source service descriptors,
attestation SchemaMeta/Rulebook references, trust model, status/version and
change-request metadata. No citizen attribute values are catalogued.

## Outage behavior

Use only an integrity-checked cache within the approved freshness window. Unknown
or changed schema/Rulebook blocks new issuance/validation dependent on it; code
does not infer missing semantics.

## Evidence

Interface/profile pins, catalogue snapshot digest/time, Rulebook/schema integrity,
change history, discovery and stale/outage tests, trust-resolution and local
approval mapping.

## Exit strategy

Controlled version migration with dual-schema compatibility where permitted,
cache invalidation and explicit deprecation. Local copies remain historical
evidence and are never presented as a replacement Commission catalogue.

## Upstream references

- [TS11 specification](https://github.com/eu-digital-identity-wallet/eudi-doc-standards-and-technical-specifications/blob/b53874f1477a76f00a91c87cfd3f18abea572e65/docs/technical-specifications/ts11-interfaces-and-formats-for-catalogue-of-attributes-and-catalogue-of-schemes.md)
- [Attestation Rulebooks Catalog](../../upstream/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog)
