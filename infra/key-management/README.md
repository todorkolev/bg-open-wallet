# OPS-KEYS component

This module implements the typed `CTR-036` synthetic key boundary.  Its public
API accepts opaque logical key IDs and typed operations; it has no private-key,
PIN, PKCS#11 handle, backup, provider-selection, or fallback return path.

The checked-in tree intentionally contains neither an accepted provider lock
nor the BGOW-001.05 transport lock.  `ProviderLockAdmission` reads both locks,
validates their indexed G1 schemas and canonical bytes, binds the immutable
baseline and transport-root digests, and independently refuses every unresolved
provider or transport digest at the decisive active-admission boundary.
`ProviderLockMaterializer` returns canonical bytes only
after callers supply actual artifact digests and canonical transport-lock bytes
that pass the exact transport schema, immutable-baseline binding,
generated-root binding and no-placeholder checks; it never creates or
substitutes the transport lock.  Separate negative regressions exercise
materialisation, production admission and the explicitly non-deployable G1
fixture helper, so no placeholder path relies on another path's refusal.  For
absent owner paths, the catch-all around owner-lock reads is the real
enforcement: the preliminary `isRegularFile` check is redundant defence in
depth, and the missing-lock test asserts the fail-closed outcome rather than an
isolated mutation kill for that guard.
The admission attack uses canonical, schema-valid provider and transport bytes
with correct baseline, transport-lock and root bindings but zero edge-image and
provider-module digests.  Those bytes exist only below the ignored test build
directory and are refused by `ProviderLockAdmission`; no accepted owner-path
lock is manufactured.  The 36 schema mutation checks consume the existing
canon-generated G1 semantic fixture.

`TransportRootCustody` creates a P-256 self-signed root and atomically seals
root signing before the sole edge-certificate signature.  The returned opaque
edge custody retains that certificate's exact JCA P-256 key and can perform
only the TLS 1.3 `ecdsa_secp256r1_sha256` server `CertificateVerify` signing
operation from an exact 32-byte transcript hash; it constructs the RFC 8446
context input itself and never returns the private key.  This is
non-export-through-contract JCA custody, not provider-enforced
non-extractability.  The root surface exposes only DER and its DER/SPKI SHA-256
digests.  A later integrated-runtime owner can bind those values together with
the edge image and OpenSSL provider module.  Generic catalogue provisioning
skips both dedicated transport identities, so it cannot create an unrelated
second root or edge key under either logical key ID.

The catalogue resource is the exhaustive 45-row static and 29-row pattern
projection from the active profile, including `supply-chain-tool-signer` in
`supply-chain-tooling` and the `RELEASE_SUPPLY_CHAIN_TOOL_IMAGE` binding.

The condition ledger contains the manager-pinned 763 identifiers.  None is
observed at this component gate: no accepted provider lock exists at the
schema-fixed owner path and no composed runtime publishes the remaining
artefacts.  Every row names the missing settling artefact and an open successor.
The 36 G1 schema mutation checks are regression tests, not settlement evidence;
no candidate-authored evidence marker or reason is used to promote a row.
