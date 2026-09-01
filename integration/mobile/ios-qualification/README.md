# Offline iOS qualification boundary

This module implements every part of BGOW-001.49 that is truthfully
verifiable in the sealed Linux build: the 47-field Apple owner-input contract,
deterministic simulator ustar production, DER AlgorithmIdentifier and unique
certificate-path checks, embedded CMS structure and content binding, exact
MobSF admission order, and the existing OPS-EVIDENCE protected-object contract.
The real Swift 6.2 package is built and its XCTest suite is executed by the
Gradle verification task.

No accepted Apple signing owner instance is emitted. There is no accepted
BGOW-001.50 release context, macOS/Xcode runner, six Apple verifier tools,
Package.resolved, trusted input-qualified time proof, Apple-issued certificate
or profile, reviewed official trust bundle, registered device, external
approvers, physical signing execution, MobSF IPA result, install/cleanup
receipt, or physical Secure Enclave evidence. Inventing any digest would turn
a known missing input into false release evidence.

`unresolved-qualification.tsv` records each absent oracle with its own typed
trigger. Inputs clear only their own artifact rows. Operations clear only on a
canonical DSSE execution receipt bound to the accepted owner input and signed
by a verifier-owned authority. The shipped authority set is deliberately
empty, because canon establishes no qualified Apple-runner receipt key here;
tests execute the positive configured-authority path and distinguish a wrong
key signature failure from an algorithm failure. Apple executables clear only
when the complete exact six-tool set is present. An unrelated executable or a
schema-valid fixture owner input resolves no execution row.

The executable harness rejects physical IPA signing verification, release
aggregation, and every PASS claim while any row remains unresolved. The
hazard of publishing an apparently accepted owner input is removed by
construction: there is no `locks/apple-development-signing-v1.lock.json`.
Likewise, `Package.resolved` is absent by construction and guarded before the
Swift lane; the package declares no dependencies.

`simulator-tar-producer-v1` writes normalized uncompressed POSIX ustar bytes
without using a host tar implementation. It validates source paths, NFC,
ordering, modes and link containment, applies the unique longest 155/100-byte
prefix/name split, recomputes checksums, and emits exactly two terminal zero
blocks. The regression suite sends its output to the independent
`scripts.release.archives.validate_simulator_tar_archive` oracle.

The MobSF fixture is explicitly nondeployable semantic evidence. It emits a
mobile static-assessment request, normalized assessment result, and iOS
qualification result in the shapes named by their authoritative schemas;
production code canonicalizes and validates each artifact against that schema
before it can advance. The normalized physical-IPA result must contain the
byte-identical authoritative tool row and literal `PASS`; either mismatch
rejects before the iOS DSSE result and native evidence stages. No fixture claims
issued signing, device execution, release, App Store, TestFlight, production,
certification, or conformance. The root `check` dependency remains as repository
convention; execution is evidenced by the root verification graph and its
actionable-task count, not by the presence of that declaration.
