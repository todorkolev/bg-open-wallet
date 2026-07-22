# EXT-ATTEST-ISSUER — External Attestation Issuer

[← External integrations](README.md) · [Authentic sources](ext-auth-source.md)

> **Status:** `DRAFT`

> **Runtime boundary:** [`CTR-039`](../architecture/interfaces.md#ctr-039)

> **Active profile:** `CTR-039` and generic EAA/PuB-EAA/QEAA issuance are
> executable-disabled; invocation rejects before call/state. The only active
> non-PID attestation is the internal narrow PoA `CTR-026` batch and it does not
> contact this boundary or `SVC-CATALOG`.

## Authority and ownership

The QEAA, PuB-EAA or non-qualified EAA Provider owns issuance, issuer keys,
identity/attribute verification, lifecycle, status and user support under its
scheme. The wallet consumes the service and does not confer qualified status.

## Onboarding

Requires provider registration/notification/trust status, approved Rulebook and
machine-readable schema, OID4VCI/profile metadata, formats, status/revocation,
disclosure policy, support/incident contacts and test environment.

## Trust

Wallet trust combines provider trust-list/LoTE status, access certificate,
registered attestation scope, exact Rulebook/schema/profile, signature and
fresh status. A repository name or self-declared `qualified` flag is insufficient.

## Exchanged data

Credential offer/request, wallet/key attestations and proof, minimal subject or
PID-derived authentication, requested attestation, encrypted response and
notification/status metadata. Only scheme-required data crosses the boundary.

## Outage behavior

Unavailable metadata/issuer/status, invalid trust, schema mismatch or incomplete
issuance leaves no usable credential. Deferred/resumable issuance follows the
pinned transaction state; retries cannot duplicate a bound credential.

## Evidence

`CTR-039` provider/Rulebook/schema/profile pins, trust/status, immediate,
deferred, batch, notification and negative issuance tests,
key lifecycle, authoritative-source provenance where applicable, DPIA/contract
and interoperability results.

## Exit strategy

Disable new offers, revoke trust/configuration, preserve user-visible status and
support, and reissue through another authorised provider only under its own
scheme and explicit issuance authorization—never by copying issuer keys.

## Upstream references

- [EUDI PID/EAA issuer reference](../../upstream/eu-digital-identity-wallet/eudi-srv-web-issuing-eudiw-py)
- [PID issuer reference](../../upstream/eu-digital-identity-wallet/eudi-srv-pid-issuer)
- [Attestation Rulebooks](../../upstream/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog)
