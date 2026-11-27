# Offline Android qualification boundary

This module implements the parts of BGOW-001.48 that can be verified in the
sealed repository build: exact Git-index source projections, native-lock and
foundation-tool bindings, strict Android owner-input validation, and the
acyclic request → apksigner/MobSF → DSSE-result → native-evidence producer
order using explicitly nondeployable fixtures.

No accepted Android qualification owner instance is emitted here. The accepted
toolchains input now contains exactly one `ANDROID` 2.4.0 row, so the preserved
conditional ledger's `ANDROID_TOOLCHAIN` row resolves and the live unresolved
count is fifteen. The required run context, runtime SDK executable receipt,
managed physical-device runner, and current non-exportable signer do not exist
in this environment. Writing their required digests as zeroes or invented
values would turn a known missing input into false release evidence.
`unresolved-qualification.tsv` remains byte-identical and records every
conditional oracle; it is parsed by both the Kotlin suite and the executable
qualification harness. Each row carries a typed trigger. The sole tool trigger
requires the complete `adb`, `apksigner`, and `bundletool` executable set.
Input-artifact triggers require selector-specific validation of the accepted
BGOW-001.50 release context or the accepted toolchains input with its required
`ANDROID` row. An input never settles a claim that an operation ran.

The other twelve rows use `EXECUTION_EVIDENCE`. Their targets are DSSE result
or receipt identities for SDK installation, a qualified managed-device run,
signer availability, device provisioning, split DNS/Private DNS, app links,
clean install, upgrade, rollback, teardown, wallet hardware keys, and verifier
ReaderAuth. Each probe requires a schema-validated canonical payload bound to
the exact accepted owner input and run inside a signed DSSE v1 envelope, and
then requires that signature to authenticate against a verifier-owned runner
authority established independently of the receipt. A key supplied by the
receipt itself is never an authority. The probe supports the specified
P-256/SHA-256 P1363 signature over the DSSE PAE bytes and verifies it against
the public key selected by the envelope `keyid` from that verifier-owned map.
No current repository contract pins a qualified managed-device runner receipt
key or trust set: the shipped authority map is therefore deliberately empty,
the probe reports that no authority is configured, and all twelve
execution-evidence rows remain permanently unresolved in this offline
environment. A configured authority's valid signature would resolve its row;
a signature from any other key fails signature verification. None of those twelve
result/receipt schemas or artefacts exists here either. Naming their exact
future identities does not weaken this authority requirement; a schema-valid
owner lock, a well-shaped self-signed receipt, or a forged signature clears no
row. The harness rejects physical install verification, release aggregation,
and any release PASS claim while any row remains unresolved.

The MobSF fixture outcome `PASS` is only the literal normalized scanner result
required by the G1 contract. It is never admitted as a physical-device,
release, production, Play/store, certification, or conformance claim. The
fixture producer cannot issue or sign an APK and does not provide a runtime
fallback. Its Android qualification result is the exact generated result-schema
shape, serialized as JCS and carried as the payload of a DSSE v1 envelope signed
only by an ephemeral nondeployable fixture key. Native fixture evidence binds
the stored envelope bytes, not a substitute descriptor.

`ANDROID_VERIFIER` binds the complete `apps/verifier` source tree, including the
standalone Android build under `apps/verifier/android`. The source input proves
which bytes are present. APK production and managed-device evidence are separate
qualification steps.

The hazard of accidentally publishing an apparently accepted input is removed
by construction: this module contains no owner-instance file. Scratch-only
regressions place validated input artifacts at their canon-fixed paths and prove
that only the matching input rows resolve. They also reproduce the review
experiment directly: a schema-valid owner lock leaves all twelve execution rows
unresolved.
