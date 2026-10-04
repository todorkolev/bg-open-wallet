# Fail-closed synthetic release-candidate assessment

This module is the executable BGOW-001.45 boundary. It runs the repository-
derivable candidate-freeze, byte-closure, binding-graph, artifact identity,
MobSF byte-comparison, capability, route and signing-overlay checks, then emits
one RFC 8785 JCS project-evidence assessment to stdout.

The current sealed workspace has 27 of the 29 exact unresolved-qualification
rows owned by BGOW-001.44 unresolved: the accepted BGOW-001.85 key-provider and
transport owner locks lift `OWNER_LOCK_1` and `OWNER_LOCK_3` by the same full
owner-lock validator. The only honest verdict is therefore
`REJECTED_UNRESOLVED_QUALIFICATION`. Every row has its own missing producer,
input path, reason, blocked operation set, named lift regression and named
refusal regression. Supplying a fixture, placeholder, project predicate or
recorded answer cannot clear a row.

Execution evidence is conditional on the accepted `RUN_CONTEXT`; it is not an
unconditional refusal. The assessment validates that owner lock, reads the
bootstrap only at
`infra/platform/release/inputs/trust-synthetic-run-bootstrap.compact.jws`,
requires its exact SHA-256 and signer-SPKI digest to equal the accepted context,
verifies the bootstrap signature, and derives the sole current
`evidence-dsse-signer` key version and expected run ID from those authenticated
bytes. A receipt then lifts only its operation when its signature, authority,
run, operation-specific bindings and performed-at authority/run interval all
validate. No caller can pass an authority or expected run ID to the assessment.

`RUN_CONTEXT` and `OWNER_LOCK_2` intentionally name the same owner-lock path and
the same full schema validator in the immutable 29-row ledger. A genuine lock
therefore lifts those two rows together; making either lift alone would require
inventing a second lock or weakening one validator. Each execution-evidence
lift consequently leaves 26 blocks: its own row plus those two real
prerequisites lift, while the other 26 remain. All other non-shared artifact
inputs lift alone and leave 28.

No candidate-cut record, manifest, run-context or other release owner lock,
signed result, native output or release artefact is committed; the two
committed BGOW-001.85 owner locks are run inputs, not release outputs. The cut record is external and can be
created only after candidate commit C exists; excluding it from tree C removes
the self-reference hazard by construction. The module writes no repository
path and opens no socket.

The output is project evidence only. It is not certification, production
readiness, external independence, interoperability or legal conformance, and
it never reports RC PASS while any oracle remains unresolved.
