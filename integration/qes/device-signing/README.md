# Synthetic device-signing integration

This module is the `SYNTHETIC TEST` integration for generated-PDF PAdES
Baseline B-B mechanics. It makes no timestamp, AdES/QC, QES, qualified-service,
legal-effect, certification, or production claim.

The harness compiles against and invokes the real Android signing core, the
real `SVC-VAL` PAdES request path, and the real `SVC-STATUS` device-signing CRL
publisher. The iOS side is deliberately a payload-free typed result seam; Swift
and `apps/ios-wallet` are not compiled here.

The module-owned gaps are:

- a stable P-256 `synthetic-signing-ca-v1` authority that validates the exact
  CSR/PoP/challenge JWS, holds replay/idempotency state for 24 hours, issues an
  identity-free 30-day leaf, and signs device-signing CRLs with the same key;
- a PostgreSQL journal and outbox for the 120-second drain, atomic cutover,
  predecessor deletion, revocation, and before/after-commit recovery;
- deterministic canonical WYSIWYS rendering and a pre-sign binding to the
  exact Android PDF template ByteRange content.

The iOS parity regression uses a test-only independent oracle. It separately
JCS-canonicalizes the signing intent, reconstructs the expected data to be
signed, hashes the signed PDF ByteRange bytes, and then drives the payload-free
typed adapter. It does not call the production WYSIWYS renderer or use its
output to compute expected values; it only compares the independent digest to
Android's claimed digest. Therefore a consistently wrong Android render digest
is refused instead of being echoed back as parity evidence.

The runtime fallback hazard is removed by construction inside the Android
client: `KeyAdapterSelector` selects one adapter once and the client has no
fallback route. A signed-manifest recheck remains necessary at the integration
boundary because the acceptance criterion explicitly requires runtime-change
rejection. Missing or unknown lane values are eliminated by the non-null closed
`DeviceSigningLane` type; cardinality and signed-digest mismatches remain
explicit admission guards because those malformed wire states must be rejected.
Rotation deliberately exposes zero selectable handles between the
atomic successor selection and confirmed predecessor destruction, so a private
operation cannot overlap the two generations.

Run `:device-signing-e2e:deviceSigningTest` for the full module suite. Set
`BGOW_DEVICE_SIGNING_TEST_FILTER` to an exact test name and run
`:device-signing-e2e:deviceSigningMutationTest` for an isolated attack proof.
The obligation-to-test map is in `device-signing-obligations.tsv`; the two JCS
files describe the exact composition and expected results.
