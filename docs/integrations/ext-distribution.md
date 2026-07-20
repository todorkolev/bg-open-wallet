# EXT-DISTRIBUTION — Mobile Distribution and Update Channels

[← External integrations](README.md) · [Platform](../components/ops-platform.md)

> **Status:** `DRAFT`

## Authority and ownership

Apple/Google and any approved managed/private distribution operator control app
review, signing channel, rollout and removal mechanics. The project controls its
release artefact and policy, not store availability or vendor decisions.

## Onboarding

Requires verified organisational accounts, named custodians, signing identities,
store metadata/privacy declarations, review procedure, staged rollout and an
independent recovery path for account compromise.

## Trust

Users and operations trust platform code-signing validation plus the project's
signed release/update manifest, SBOM, provenance, minimum/blocked version and
schema compatibility. Store publication alone is not project release approval.

## Exchanged data

Signed application artefacts, metadata, screenshots, privacy declarations,
version/rollout/crash aggregates and review correspondence. Credential, PID,
disclosure-authorization and presentation payloads are prohibited from store analytics.

## Outage behavior

Store outage or review delay pauses rollout without weakening blocked/minimum
version rules. Emergency containment may block a compromised release; recovery
must retain a safe user communication and credential/reissuance path.

## Evidence

Artefact digest, signing identity, store receipt, rollout/version state,
provenance, independent install/update/rollback tests and account-access audit.

## Exit strategy

Maintain documented alternate approved distribution where legally/platform
permitted, signing-identity recovery, user export/reissuance guidance and a
sunset plan that does not abandon revocation/support duties.

## Upstream references

- [Android reference application](../../upstream/eu-digital-identity-wallet/eudi-app-android-wallet-ui)
- [iOS reference application](../../upstream/eu-digital-identity-wallet/eudi-app-ios-wallet-ui)
