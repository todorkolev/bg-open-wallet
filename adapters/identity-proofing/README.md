# ADP-IDPROOF synthetic identity-proofing adapter

This component implements the selected `synthetic-proofing-v1` side of the
logical CTR-004/CTR-029 boundary. Compiled Kotlin verifies an Ed25519-signed
synthetic provider callback, binds route, provider/version, profile, purpose,
audience, state, nonce, issuer/proofing transaction, issue/expiry time, subject,
source and provider key, then signs the normalized result with a separate
runtime-generated Ed25519 key. Every durable reference uses the reserved
`SYN-*` namespace and the result carries `assurance_claim: SYNTHETIC_ONLY`.

## CTR-004 G1 contract correction

`SRV-026-C03` requires the normalized outcome itself to carry
`assurance_claim: SYNTHETIC_ONLY`. The request-side member and envelope-level
`production_claim: false` do not satisfy that sentence: the former is not the
returned outcome and the latter is a different claim. The closed
`proofing_outcome` branch therefore gained one required, single-valued
`assurance_claim` member. Its generated model/fixture and the CTR-004 digest
pins in the onboarding reference traces were regenerated; no unrelated fixture
row, contract shape, or reference-trace row changed. Because this is a G1
contract surface, every CTR-004 consumer must accept and require the member
when it regenerates or validates outcome fixtures.

## Boundary and hazard elimination

There is no HTTP client, socket, real-provider endpoint, credential setting,
eAuthentication connector, LoA High selector, matching engine, queue, database,
PID/account mutator, operator override or fallback. Promotion-only entry points
have no collaborator to call and return a local refusal before bounded proofing
state or remediation audit is reached. ADP-MATCH is represented by that same
negative gate; no matching implementation is introduced.

Raw ceremony, document and biometric fields are absent from the Kotlin types,
so they cannot cross this boundary. The selected Compose service has no network
namespace, never pulls an image, exposes no port or volume, runs read-only and
non-root, and receives only synthetic/disabled profile selectors.

## State, keys, remediation and privacy

- Interface: closed CTR-004 request/outcome envelopes and a signed internal
  normalized result; CTR-029 real-provider and CTR-032 matching routes are
  executable-disabled.
- Data: opaque run-local bindings and digest-only evidence. Successful and
  terminal callbacks consume one bounded transaction entry that expires with
  the proofing request (at most 15 minutes).
- Keys: provider and result Ed25519 keys are separate OS-generated ephemeral
  runtime keypairs. No key or credential is loaded from configuration, source,
  Compose or a repository fixture.
- Trust: the adapter holds only the selected synthetic provider public key and
  exact provider/profile/version/source/key references for its process.
- Remediation: `REMEDIATION_REQUIRED` is never issuance success. The separate
  simulator requires an independent authenticator, admits at most three
  attempts per actor/transaction in 15 minutes, and records only a timestamped
  event digest. Eligibility, rolling-window cleanup, limit admission, attempt
  insertion and audit insertion share one per-transaction critical section, so
  simultaneous requests cannot admit a fourth attempt or corrupt either list.
  It has no authoritative-data collaborator.
- Retention: explicit expiry purge removes callback, result, rate-limit and
  audit state together; later teardown and non-resurrection evidence remains
  owned by the integration/teardown tasks.

## Verification and evidence classification

Kotlin tests run against compiled Kotlin in the pinned Temurin 25 build image.
They cover the positive result and signature, the CTR-004 schema, cancellation,
expiry, replay, liveness/device/evidence failure, all binding/provenance
mismatches, incompleteness, ambiguity, downgrade, remediation authentication
and a 32-request simultaneous rate-limit race, bounded expiry, and disabled
real/matching route effects. The concurrency regression drives the internal
guarded store directly, bypassing authentication, and uses a test hook whose
production default is a no-op. The hook is invoked after the `attempts.size`
limit check and before attempt insertion. When the monitor is removed, all 32
contenders rendezvous there after observing the pre-insertion count. The bare
lock-removal mutant was killed in 100 of 100 measured runs; no delay was added
to the mutant or production path.
Python is only a JSON Schema, ledger and mutation oracle; it is not an adapter
model.

All 111 pinned conditions are deferred: AC#1 24, AC#2 40, AC#3 9 and AC#4 38.
The apparent observation at AC1-23 has a canon literal, but this candidate adds
the `proofing_outcome.assurance_claim` model member, regenerates the schema and
emits the compared value, so the path is not independent. Other AC#1 bindings
either use adapter-result paths selected here or have no single canon literal;
the SYN rules are prefixes, and freshness/determinism/no-LoA are relations or
behaviour. AC#2 and AC#3 are runtime failure, remediation and boundary effects.
AC#4 is runtime disablement or release-inventory absence: Compose fixes its own
configuration vocabulary, not this project's environment names or a canon
literal that settles those conditions. The adapter emits no X.509, RFC 7517 JWK
or COSE artefact, and RFC 8785 fixes serialization rather than any of the 111
condition values. There is no running issuer, real provider or downstream
service at this gate. `condition-catalog.json` records that reason per row for a
human reader and upgrades nothing to observed; enforcement never loads any of
its descriptive fields. Its complete machine input is only 111 condition-ID /
owner-task pairs. For every pair the harness applies exactly three checks from
`backlog/tasks/`: the named task file exists, its status is open and it is not
BGOW-001.13. It reads no candidate-authored evidence classification, prose,
citation, predicate, expected case, artefact description or semantic name set.

Run:

```text
./scripts/build/run-target.sh verify
python3 -B adapters/identity-proofing/scripts/external_mutation_proof.py
docker compose -f adapters/identity-proofing/compose.yaml --profile synthetic config
```
