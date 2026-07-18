# EXT-EU-TRUST — EU Trust and Status Infrastructure

[← External integrations](README.md) · [TS2](ext-ts2.md)

> **Status:** `DRAFT`

## Authority and ownership

The European Commission, Member-State Trusted List/LoTE providers and relevant
issuer/status authorities own their published trust/status artefacts. Project
mirrors or caches do not assume those publication duties.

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
