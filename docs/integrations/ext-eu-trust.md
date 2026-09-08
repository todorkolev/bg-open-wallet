# EXT-EU-TRUST — EU Trust and Status Infrastructure

[← External integrations](README.md) · [TS2](ext-ts2.md)

> **Status:** `DRAFT`

## Authority and ownership

The European Commission, Member-State Trusted List/LoTE providers and relevant
issuer/status authorities own their published trust/status artefacts. Project
mirrors or caches do not assume those publication duties.

## Contract boundary

Active `SYNTHETIC_E2E_V1` does not cross this boundary: `SVC-TRUST` uses only
generated synthetic roots and neither `SVC-TRUST` nor `SVC-CATALOG` has an
external-fetch process/image, source credential, egress or external-source
state. After separate promotion, the isolated `SVC-TRUST` source-ingestion
worker may cross through `CTR-009`; a future `SVC-CATALOG` source worker may
cross through `CTR-031` only for an approved authoritative catalogue. Their
validator, archive, admin and read workloads do not inherit external egress or
source credentials. `CTR-010` is not an
external-source contract: SYNTHETIC_E2E_V1 namespaces are WIA/KA, atomic PID
and narrow PoA. SYNTHETIC_FULL_V1 adds DEC-022 generic membership, original signed internal PSP status and DEC-030 SVC-PREG-owned provider status/projection, with separate owner/type/key/freshness.
Provider/catalogue consumers use authenticated CTR-040 and release-bound CTR-031 snapshots; no qualification or official TS2 inference. Real external namespaces and source workers remain promotion-gated. Internal status
consumers therefore obtain external trust material from the validated
`SVC-TRUST` projection rather than calling this integration as `SVC-STATUS`.

## Onboarding

Pin authoritative discovery locations, actor-scoped LoTL/TL/LoTE/status profiles,
root/bootstrap material, signature and rollover rules, history/archive,
freshness/SLA and incident contacts. Each actor type has an explicit trust path.

## Trust

Every artefact is authenticated from an independently provisioned root, checked
for schema/profile, signature, version/time, rollback and actor scope. TLS and a
well-known URL alone are insufficient.

## Exchanged data

Signed trust lists/LoTEs, provider/service identifiers, trust anchors, status and
validity history, distribution metadata and checkpoints. No wallet-user query or
presentation activity is sent to trust providers.

## Outage behavior

Consumers apply the pinned freshness/offline policy. Unknown, invalid, rolled
back or too-stale material fails closed for new sensitive operations; cached
valid data cannot silently live forever.

## Evidence

Root/bootstrap provenance, artefact digest/signature/version/time, update and
rollback detection, actor-scope mapping, freshness/outage tests and historical
archive integrity.

## Exit strategy

Official root/location transition with overlap and dual validation, emergency
denylisting, cache invalidation and rollback-safe consumer rollout. A project
cannot substitute its own unsigned list.

## Upstream references

- [Trust validator](../../upstream/eu-digital-identity-wallet/eudi-srv-trust-validator)
- [JVM trust manager](../../upstream/eu-digital-identity-wallet/eudi-lib-jvm-trust-manager-kt)
- [ETSI trust-list library](../../upstream/eu-digital-identity-wallet/eudi-lib-kmp-etsi-1196x2)
- [Trusted-list manager](../../upstream/eu-digital-identity-wallet/eudi-srv-web-trustedlist-manager-py)
