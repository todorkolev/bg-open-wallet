# EXT-EUDI-WALLET — Independent EUDI Wallet Implementations

[← External integrations](README.md) · [Test kit](../components/pkg-testkit.md)

> **Status:** `DRAFT`

> **Active allocation:** `CAP-029` wallet-to-wallet is executable-disabled. No
> external peer-wallet endpoint, credential, route, queue or state exists;
> invocation rejects before peer call/disclosure. Active work uses only bounded
> interoperability fixtures, while the peer boundary below is future-only.

## Authority and ownership

Other Member-State/commercial Wallet Providers own their wallet solutions,
units, certification, keys, users and releases. This project treats them as
independent interoperability peers, not managed clients.

## Onboarding

Pin certified/test status, provider/solution identity, supported protocol/profile
matrix, formats, trust/status discovery, test contacts/tenant, data agreement for
test exchanges, incident route and compatible versions.

## Trust

Trust uses the applicable Wallet Provider/solution lists, WIA/KA or approved
wallet authentication mechanism, certification/status and exact transaction
protocol. A successful demo or familiar source repository is not production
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
