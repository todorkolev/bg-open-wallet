# Immutable release qualification run context

This module implements the executable BGOW-001.50 activation boundary. It
reserves a fresh identity and immutable horizon, reuses the final-review
trust-set and challenge verifiers, verifies handoff policy, inspects the real
activation environment, re-verifies the teardown-controller closure, installs
an immutable trigger, durably consumes nonces, and writes the exact 19-member
owner lock in a caller-supplied root.

It intentionally does not commit an accepted owner-lock instance. The accepted
key-provider lock, accepted transport lock, live-run bootstrap material,
external handoff store, durable external scheduler, and three institutional
keyholders do not exist in the offline repository. Supplying placeholders for
them would turn absence into a fabricated activation.

## Continuous integration lane

The path-filtered `release-run-context.yml` workflow checks the Python release
tooling contract against its hash-locked parser dependency and finishes with
`git diff --check`. It does not claim to execute this module's JVM activation
suite. `runContextTest` is exercised by the sealed Java 25 build runner, whose
offline Gradle inputs are supplied through its verified Docker volume.

## Honesty labels

| Module surface | Label | What the label means here |
|---|---|---|
| Reservation and horizon validation | `DRIVEN-REAL` | Generates a 16-octet OS-CSPRNG run ID and drives the >24h/≤30d boundaries. |
| Final-review trust set, challenge verification and activation timeline | `DRIVEN-REAL` | Uses the compiled `:final-review` implementation with three fresh Ed25519 pairs and exact JCS signatures. |
| Activation environment inspection | `BUILT-IN-MODULE` | `ActivationCoordinator` reads the two fixed accepted-lock paths, fixed external bootstrap/readiness/installation/proof paths, resolves and connects to the pinned production authorities, and snapshots the observed bytes for qualification. The snapshot type is only a convenience; the writer does not trust its construction history. |
| Institutional keyholder ceremony | `HONEST-REPRESENTATION` | Test-memory keys and staged proof bytes stand in for three missing external institutional keyholders. Production inspection requires the fixed trust-set path plus three stored proof digests equal to the already verified transaction; `EXTERNAL_KEYHOLDERS_MISSING` refuses absence or drift. |
| Durable nonce ledger | `BUILT-IN-MODULE` | File-locked, fsynced, atomic-replace compare-and-set state rejects replay when a genuinely separate JVM opens the same on-disk store. |
| Handoff readiness policy verifier and 12-member producer | `BUILT-IN-MODULE` | Real input bytes and policies are checked and the exact schema-valid JCS receipt is produced. |
| External handoff storage | `HONEST-REPRESENTATION` | A live loopback listener only proves the inspection path in tests. The production factory resolves and connects to `final-evidence.external.bg-open-wallet.test:443`; this offline tree therefore yields `EXTERNAL_HANDOFF_STORE_MISSING`, while policy failures still yield their exact named reasons. |
| Isolated control-plane composition verification | `DRIVEN-REAL` | Loads the committed composition, verifies repository bindings, then mutates its bytes in scratch to prove `DOCKER_SOCKET_ADMITTED`. |
| Controller-closure verification | `DRIVEN-REAL` | Re-digests all five referenced files and the committed closure manifest. |
| Immutable trigger receipt and fail-safe behaviour | `BUILT-IN-MODULE` | Produces the exact schema-valid 12-member receipt and drives immutable/lost-input/unsealed behaviour. |
| Durable external scheduler | `HONEST-REPRESENTATION` | A live loopback listener only proves reachability inspection in tests. Production resolves and connects to `release-scheduler.external.bg-open-wallet.test:443` and requires the fixed schema-valid installation receipt; absence, failed resolution or failed connection yields `DURABLE_SCHEDULER_MISSING`. |
| Owner-lock writer | `DRIVEN-REAL` | The activation path writes, reads back, digests and schema-validates exact 19-member RFC 8785 JCS in a scratch root. JVM callers can reach the writer and construct its Kotlin convenience types, so `write` treats them as untrusted: it rejects zero/malformed owner digests, re-verifies every raw input and cross-binding, re-derives the bootstrap run ID/horizon and exact owner bytes, and refuses any difference before creating a path. |
| Accepted provider/transport/bootstrap/root inputs | `HONEST-REPRESENTATION` | Tests stage schema-valid generated locks at the two canonical repository paths plus real P-256 bootstrap/projection signatures and a real self-signed transport CA at fixed external paths. Production can acquire those bytes only by looking at those paths; this offline tree refuses their absence. |
| Accepted owner-lock instance | `HONEST-REPRESENTATION` | No instance is committed; a real run needs all six external activation inputs and the caller-held trust pin. |

The build graph makes the private-key boundary structural: main code has no
private-key parameter or field. Fresh Ed25519 private keys exist only in test
memory. The test listeners demonstrate that endpoint reachability is actually
probed; they are not labelled or persisted as accepted external services.

Production inspection uses the accepted owner locks at
`infra/key-management/locks/synthetic-key-provider-v1.lock.json` and
`infra/platform/local/locks/synthetic-run-transport-v1.lock.json`, the trust set
at `integration/release/run-context/final-reviewer-trust-set-v1.jcs.json`, and
fixed paths below the caller-mounted external-input root for bootstrap,
handoff, scheduler and three keyholder-proof bytes. The production endpoint
factory has no address override; it pins the two external authorities above.

## Failure and mutation evidence

Each refusal test asserts its exact enum reason and, whenever a reason is shared
by checks, the check-specific detail as well. The obligation table is read by
the suite, and every mapped test name must resolve to an executable test. The
blanket mutation claim from the first candidate is intentionally not carried
forward: independent review showed that several named negatives died at an
earlier check or shared a reason with a later check. Rework 2's activation-chain
proof remains applicable: one passing control was followed by removal of the
coordinator inspection call and each of the six observations in an isolated
copy, and every corresponding activation-path check went red.

Rework 3 audited the remaining negative tests for earlier-check masking: all
horizon and ledger refusals; all eight handoff policy failures; all six absent
activation inputs; Docker admission and isolated-run profile/material/reuse/four
pre-start operations; all four trigger mutations, unsealed teardown and eleven
lost inputs; bootstrap format/signature/horizon, sequence-zero format/signature,
transport-root self-signature, trigger receipt bindings, four input-lock
bindings and direct-writer forgery. The shared production reasons enumerated by
that audit are `INITIAL_TRUST_PROJECTION_INVALID`,
`CONTROLLER_CLOSURE_MISMATCH`, `TRANSPORT_ROOT_INVALID`, `NOT_EXACT_JCS`,
`TRIGGER_IMMUTABLE`, `BOOTSTRAP_MATERIAL_MISSING`,
`DURABLE_SCHEDULER_MISSING`, `EXTERNAL_HANDOFF_STORE_MISSING`,
`EXTERNAL_KEYHOLDERS_MISSING`, `MUTABLE`, `UNRESOLVED_DIGEST`,
`BOOTSTRAP_SIGNATURE_INVALID`, `CONTROLLER_MEMBER_MISMATCH`,
`INSTALLATION_ORDER`, `RUN_ID_REUSED`, `SCHEMA_VIOLATION` and
`WRONG_DIGEST`. The former multi-check `INPUT_LOCK_BINDING_MISMATCH` was removed;
transport, provider, reviewer and handoff bindings now have distinct reasons.

Unmutated copied-tree controls passed all 67 tests and, after the final
observation/process refinements, the affected writer and durable-ledger filters.
The following isolated
mutations then made their named test red: bypassing writer requalification, its
repeated six-condition observation, or the eleven-owner-digest placeholder
check each failed `direct-writer-reverifies-hand-assembled-inputs`; removing
X.509 self-signature verification failed `unverified-transport-root-refused`;
bypassing each of the
four input-binding predicates failed its corresponding transport/provider/
reviewer/handoff test; bypassing the committed closure pin failed
`closure-accepted-digest-pin-refused`; changing the implementation closure
constant failed `oracle-reads-canon-and-obligations`; and replacing on-disk
ledger read-back with empty state failed `durable-nonce-restart-replay` in the
child JVM. The scratch copy was restored byte-for-byte and deleted.

The canon oracle reads `baseline/versions.lock`, the committed closure bytes
and generated schemas directly from `/workspace` (falling back to the checked-out
repository root). It recomputes the closure digest with the JDK SHA-256 provider
and compares that independent value to the non-const implementation pin.

Hazards removed by construction: no accepted lock path is a module output; no
private-key type crosses into main code; the trigger exposes only methods that
always refuse mutation; and durable nonce state is committed before activation
so a crash can force a new run but cannot make a challenge replayable. JVM
visibility cannot eliminate direct writer calls, so that hazard is guarded at
the write check itself: caller-proposed bytes and raw evidence are re-established
against canon before any filesystem mutation.
