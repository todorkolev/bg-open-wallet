# EXT-EUDI-WALLET — Independent EUDI Wallet Implementations

[← External integrations](README.md) · [Test kit](../components/pkg-testkit.md)

> **Status:** `DRAFT`

> **SYNTHETIC_E2E_V1:** `CAP-029` W2W is disabled and invocation rejects before
> peer call/disclosure, with no peer runtime/state beyond negative fixtures.
> **SYNTHETIC_FULL_V1:** DEC-026 admits actual QR/BLE W2W between two internal KVM wallet peers using dedicated synthetic ReaderAuth, use-independent signed unit status, local history and restart-safe 5/hour, 20/day, 50/week quotas; no WIA/KA disclosure.
> Independent external Wallet Providers, real peer authority and standardised STS9_30 authentication/conformance remain promotion-gated; the synthetic substitute is not a TS9 or physical/independent interoperability claim.

## Authority and ownership

Other Member-State/commercial Wallet Providers own their wallet solutions,
units, certification, keys, users and releases. This project treats them as
independent interoperability peers, not managed clients.

## Onboarding

Pin certified/test status, provider/solution identity, supported protocol/profile
matrix, formats, trust/status discovery, test contacts/tenant, data agreement for
test exchanges, incident route and compatible versions.

## Trust

W2W requires an approved verifier-wallet authentication mechanism and applicable
Wallet Provider recognition/status; WIA/KA are issuance-only and never peer-authentication credentials. FULL uses only the DEC-026 synthetic ReaderAuth/unit-status substitute.
Real certification, standardised peer authentication and independent interoperability require promotion; a successful demo or familiar source repository is not production
trust.

## Exchanged data

Only transaction-specific protocol messages, public metadata/trust/status and
user-approved presentations. No shared device/user registry, private keys or
cross-wallet activity graph is created.

## Outage behavior

Peer outage, incompatible version, failed wallet authentication or stale status
terminates the transaction and produces a clear interoperability error. It does
not trigger downgrade or proprietary fallback silently.

## Evidence

Peer/version/profile identity, trust/status, signed request/response, synthetic
or consented test data, conformance/interoperability result, negative cases and
incident/contact record.

## Exit strategy

Remove incompatible/retired peer profiles, retain test evidence, notify owners
and support a standards-compatible version overlap. No peer-specific fork becomes
the undocumented canonical protocol.

## Upstream references

- [Android wallet reference](../../upstream/eu-digital-identity-wallet/eudi-app-android-wallet-ui)
- [iOS wallet reference](../../upstream/eu-digital-identity-wallet/eudi-app-ios-wallet-ui)
- [EUDI testing application](../../upstream/eu-digital-identity-wallet/eudi-doc-testing-application)
