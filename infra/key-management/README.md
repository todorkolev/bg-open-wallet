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

Per-object evidence custody resolves `syn-evidence-object-{object}` through the
pattern catalogue rather than static provisioning. The first authorised
`OPS-EVIDENCE` wrap for one logical object atomically materialises one fresh
`PER_RECORD_AEAD_AES256` custody key and refuses every reuse, including after
destruction. `wrap` generates a fresh 256-bit DEK and distinct 96-bit object and
wrapping nonces inside the broker, streams AES-256-GCM encryption with exact
caller AAD, and returns only ciphertext plus the wrapped DEK. `unwrap` performs
both authenticated decryptions internally and returns object plaintext, never
a DEK, `SecretKey`, provider handle or exportable key object. Exact SVID,
purpose and domain checks apply to wrap, unwrap and crypto-erasure; destruction
removes the key material and leaves a non-reusable tombstone so stale restore
fails closed.

The condition ledger contains the manager-pinned 763 identifiers. Every row
names its settling artefact and a manager-controlled backlog owner. An open
owner keeps the deferral live. Once that owner is `Done`, the terminal artefact
observed by this gate is the manager-authored discharge record in the owner's
backlog task: every acceptance and Definition-of-Done item is checked, and the
single final summary records matching candidate, reviewed and integrated
commits plus `PASS` review and verification results. `Cancelled`, nonexistent,
self and completed-without-discharge owners fail closed; the 763 rows and
identifiers remain unchanged.

This is intentionally a process assertion, not an inspection of the completed
owner's output bytes: it proves that the manager recorded independent review,
verification and integration of one exact candidate, but it does not prove that
the candidate's artefacts are semantically adequate. Candidate-writable paths,
including `modified_files`, are never settlement evidence, so arbitrary content
and symlink layout cannot promote a row. The 36 G1 schema mutation checks are
regression tests, not settlement evidence; no candidate-authored evidence
marker, path content or reason is used to promote a row.

Backlog front matter is resolved by the repository-pinned SnakeYAML 2.6 safe
constructor with duplicate keys rejected. Values consumed as `id`, `status` or
a `modified_files` item must resolve to strings; YAML nulls, booleans, integers,
special floats and structured values therefore fail closed instead of being
reinterpreted as path text. This removes the hand-written-reader hazard rather
than adding another syntax guard: the nine retained syntax points — mapping
keys, sequence entries, scalar values, block indicators, comments, null,
quoting, numeric forms and YAML-equivalent duplicate keys — are all resolved by
one conforming reader.

The test-only SnakeYAML coordinate and artefact digest were already present in
the repository's dependency verification metadata and provisioned offline
repository. The gate differentially checks all current task front matter plus
the retained syntax-complete synthetic corpus: every admitted result must agree
with the pinned PyYAML reference, and a value that cannot satisfy the task
record's string types is explicitly declined.
