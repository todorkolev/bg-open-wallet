# Release tooling: what it is, how to run it, and what it cannot execute here

Owner task: BGOW-001.04. Profile: `onboarding-synthetic-v1`. Overlay:
`SYNTHETIC_E2E_V1`.

This file is the operator-facing description of `scripts/release/` and the
committed record of every acceptance obligation this gate could not execute.
Both live in one file on purpose: a reader who learns what the tooling does
should learn in the same place what it deliberately does not do.

## What this tooling is

`scripts/release/` is a set of canonicalizers and validators for the release
surface. It is **not** a release pipeline. It cuts no release, signs nothing,
opens no socket and writes no release object.

| Module | What it decides |
| --- | --- |
| `canonical.py` | RFC 8785 JCS serialization, exact-octet identity, digest and encoding rules |
| `artifact_set.py` | the exact 21-row / 20-family artifact set, platform application identity, version and build grammar, CycloneDX and native signature evidence bindings |
| `oci.py` | the one supported OCI image manifest/config and descriptor-bound layer-byte closure |
| `archives.py` | Android APK and iOS physical IPA ZIP plus simulator ustar parsers and byte-level safety limits |
| `release_identity.py` | the six-field artifact identity tuple, successor and rollback policy, DSSE / in-toto provenance, and cryptographic transparency verification |
| `crypto.py` | dependency-free low-S P-256/P1363/DER and Ed25519 verification for independently keyed non-release fixtures |
| `trust_capsule.py` | the pre-signature trust capsule and its content-addressed projection history |
| `cut_record.py` | the external post-candidate release-candidate cut record |
| `lock_index.py` | the repository-derived seven-owner / seven-schema / one-common-schema / 38-manifest / native-lock index with byte digests |
| `supply_chain.py` | the three-row vulnerability-feed bundle, OSV/Trivy archive contents and the Trivy trust lock |
| `evidence.py` | offline dependency, licence, NOTICE and CycloneDX evidence over the locked closure, and the schema-derived binding graph |
| `mobile_assessment.py` | accepted-lock byte/status/digest binding, the authoritative static-assessment tool row and `PASS` gate |
| `publication.py` | public/protected routing, per-object encryption/retention/copy/deletion evidence admission, and the profile-derived dynamic semantic closure: 44 non-layer roles plus one role for every Trivy and MobSF manifest layer |

## How it is run

Every property above is a repository gate, not a command someone remembers.
`scripts/build/verify-foundation.sh` runs
`python3 -B -m unittest discover -s scripts/build -p 'test_*.py'`, which
discovers `scripts/build/test_release_tooling.py`, so `make verify` exercises
all of it.

To run only this tooling's regressions:

```sh
python3 -m unittest discover -s scripts/build -p 'test_release_tooling.py'
```

`.github/workflows/supply-chain.yml` runs the same command in CI. That
workflow is itself a gated artefact: `test_release_tooling.py` asserts its
read-only permissions, that every action is commit-pinned to a reference
already pinned in `implementation.yml`, that no run step interpolates a GitHub
expression, and that it really invokes this tooling. A workflow no gate reads
is a file that rots.

To use a validator directly, import it as a package from the repository root:

```python
import sys; sys.path.insert(0, "scripts")
from release import artifact_set
artifact_set.validate_artifact_set(open("release-artifact-set.json", "rb").read())
```

Every byte-bearing validator takes exact stored octets, while policy helpers
take already-parsed values. Each raises
`canonical.CanonicalError` on the first violated rule, and returns the parsed
object on success. No validator has a permissive mode, an environment
override or a skip switch.

The regressions read only committed bytes and committed fixtures. They open no
socket. Lock-index validation runs the component registry's read-only Git-index
query against a temporary repository created by its regression; no subprocess
changes the live worktree. They are **not** protected by the build container's
`--network none`: that literal governs the image build and the workload run,
and verification discovery executes these tests on the manager host.

## Hazards removed rather than guarded

Recorded here because an unrecorded answer is indistinguishable from an
unasked question.

- **A self-referential release byte in tree C is unrepresentable, not
  detected.** The candidate-cut record is defined as external and created
  after commit C exists. This candidate therefore commits no cut-record
  instance at all, and `cut_record.py` refuses any record whose
  `source_commit` names a commit whose tree would contain the record. There is
  no cycle to detect because there is no committed instance to be in one.
  `cut_record.assert_absent_from_tree` fails if any committed file under a
  declared root validates as a cut record, and it carries no filename
  exemption: a rule keyed on a name could be evaded by choosing a name. This
  task therefore applies it to its own fixtures too -- every committed
  cut-record fixture is invalid, and the positive vector is constructed inside
  the regression rather than committed.
- **A cycle between an assessment report, its signed result and native
  evidence is rejected from the schemas that could create it.**
  `evidence.derive_binding_edges` reads the exact generated evidence schemas
  and validator field sets and derives every object-digest edge.
  `evidence.check_binding_edges` rejects a cycle or an outgoing edge from a raw
  terminal object, while `evidence.admit_generated_evidence_edges` validates
  Android and iOS qualification-result bytes against those same generated
  schemas before exposing their edges. A regression adds a reverse
  `native_signature_evidence_sha256` member to a copied qualification schema
  and proves the graph goes red; there is no hand-authored edge table that can
  remain unchanged.
- **A partial successor identity cannot be accepted.**
  `release_identity.classify_successor` returns one of exactly two kinds or
  raises. There is no code path that accepts a source-only, index-only or
  cut-record-only change, so no later reviewer has to reason about whether one
  was tolerated.

Guarded rather than removed, and why:

- **Trivy activation.** This task owns the trust-lock shape and eventual owner
  lock; BGOW-001.44 owns later release acceptance. The pending-to-accepted
  transition is a real state change guarded by
  `supply_chain.validate_trivy_trust_lock`, which requires the exact PENDING
  or ACCEPTED field set, because removing the state would remove the
  criterion.
- **Byte identity of the static-assessment tool row.** Acceptance criterion 6
  names the comparison itself as the mechanism, so it is a check, not an
  elimination.

## Named analysis tools that were not reached

Acceptance criterion 4 names ORT with local ScanCode and OSV. **None of them
ran, and nothing here claims otherwise.**

The pinned build image has exactly three stages -- `node`, `golang` and
`gradle` (`scripts/build/Dockerfile`) -- and contains no ORT, ScanCode, OSV or
Trivy execution input. Adding one would change the image input digest and the
locked build inputs, which are outside this task's declared paths. MobSF is
already exactly pinned in `scripts/build/toolchains.lock.json`; that is
evidence that a local exact tool pin is possible, so the pending
`quality-and-supply-chain` family is **not** used as an excuse or anchor here.

What was produced instead is the evidence outcome the criterion asks for,
computed offline over the locked closure by `evidence.py`: complete
dependency, licence-disposition and NOTICE evidence and a CycloneDX 1.6 bill
of materials, with exceptions justified and the proposed evaluation target
identified. The three local npm rows explicitly say `UNLICENSED`; because the
repository contains no licence grant or licence text, they are recorded as
first-party exceptions rather than misreported as explicit licences. That
closure is small and enumerable today -- five pinned toolchains, one
hash-pinned Python dependency and three npm entries, all of which are local.
This is a substitute for the named tools and is labelled as one; it is not a
scan, and it produces no vulnerability finding.

**This section is not a permanent excuse and is not allowed to become one.**
`test_release_tooling.py` derives the currently locked executable inputs from
the owner-local and native implementation locks, and fails if any of the four
named tools becomes a pinned/executable input while this paragraph still says
none ran. A family-status string cannot keep the claim green after a real local
pin appears.

## Deliberately not written

`scripts/release/supply-chain/trivy-trust-lock.json` is **absent**. The machine
profile names BGOW-001.04 as its producer and lock owner; this is this task's
unmaterialised runtime output, not a BGOW-001.44 deferral. Its
`PENDING_PROJECT_SIGNATURE` variant requires all fifteen fields, including
`image_digest`, `vulnerability_feed_bundle_digest` and
`vulnerability_feed_snapshot_at`, each of which needs an acquisition that
cannot happen in this gate. A partial instance would be schema-invalid, and
`scripts/build/component_registry.py` classifies that path without validating
its contents, so a bad lock would pass every machine gate and reach review. A
lock that claims an acquisition it did not perform is worse than an absent one.

Also not written: any durable release manifest, artifact set, lock index, trust
capsule, transparency bundle or evidence index output, and any `COMPONENT.yaml`
or Compose file. The files under `infra/platform/release/fixtures/` are visibly
non-release validator fixtures; they are neither published heads nor evidence
that a release operation occurred.

## Not executable at this gate

Every row states the acceptance criterion it concerns, what this candidate
delivers for it, the exact input it lacks, and the Backlog.md task that
produces that input. `test_release_tooling.py` parses this table and fails when
a row names no producing task, names a task that does not exist in
`backlog/tasks/`, or leaves any cell empty.

| Entry | Criterion | Delivered here | Missing input | Producing task |
| --- | --- | --- | --- | --- |
| NX-01 | AC#2 | `release_identity.validate_dsse_envelope` and `release_identity.validate_provenance_statement` enforce envelope/payload structure, exact binding and real low-S ES256 verification with caller-supplied non-release fixture public keys | the live typed non-exporting `release-provenance-signer` and `evidence-dsse-signer` key versions and signed release objects; fixture public keys do not claim a live signature | BGOW-001.22 |
| NX-02 | AC#2 | `cut_record.validate_cut_record` validates externally supplied post-C bytes and `cut_record.assert_absent_from_tree` makes a committed valid instance fail | the external post-candidate cut record bound to an exact release-candidate commit C, which cannot exist before C does | BGOW-001.45 |
| NX-03 | AC#2 | `cut_record.validate_cut_record`, `supply_chain.validate_feed_bundle` and `publication.reverify_publication_plan` enforce timestamp grammar, ordering, freshness windows and real low-S ES256 verification of caller-supplied non-release trusted-time proof bytes | a live `synthetic-trusted-time-v1` refresh proof and current public key; there is no trusted-time service in this profile and fixture keys do not claim live time | BGOW-001.19 |
| NX-04 | AC#3 | `publication.route_for`, `publication.public_response_for` and `publication.authorize_protected_fetch` enforce routing, unknown/protected constant-not-found and exact admission bindings | the isolated synthetic transport and admission plane with SPIFFE mTLS workload identities and `infra/platform/local/locks/synthetic-run-transport-v1.lock.json`; no listener, no TLS and no network exist here | BGOW-001.05 |
| NX-05 | AC#3 | `publication.validate_protected_object_inventory`, `publication.validate_protected_mapping`, `publication.validate_protected_retention`, `publication.validate_deletion_evidence` and `publication.validate_access_audit_record` enforce per-object AES-256-GCM decision records, unique nonce/wrapped-key identities, prohibited-copy locations, exact 180-day mapping expiry, bounded deletion, wrapped-key destruction, restore absence and meaningful audit fields; they do not claim the cryptographic or storage operations ran | the protected content-addressed namespace, random DEK generation, typed OPS-KEYS wrapping, physical ciphertext deletion and restoration probe execution that produce those validator inputs | BGOW-001.23 |
| NX-06 | AC#3 | `archives.validate_ipa_archive` derives physical-IPA ZIP structure and safety from exact bytes and `publication.authorize_protected_fetch` enforces routing bindings | the exact Xcode-exported IPA octets and a qualified macOS runner and device; no physical device or Apple toolchain exists in this profile | BGOW-001.49 |
| NX-07 | AC#4 | `supply_chain.validate_feed_bundle`, `supply_chain.validate_osv_archive` and `supply_chain.validate_trivy_feed_closure` validate bundle timing, every OSV entry and exact Trivy archive contents | an authenticated fetch of OSV `all.zip` and the two GHCR Trivy OCI feeds inside one 15-minute acquisition window, with a fetch time proof per row | BGOW-001.44 |
| NX-08 | AC#5 | `publication.validate_remote_object`, `publication.validate_publication_plan` and `publication.reverify_publication_plan` enforce response size/digest plus the complete typed Trivy, MobSF, per-scan and protected-IPA publication/reverification closure | a reachable release object endpoint able to serve the public and protected content-addressed bytes represented by the non-release fixtures | BGOW-001.05 |
| NX-09 | AC#5 | `lock_index.validate_lock_index` derives the registry/native-lock set and every row digest from repository bytes | `infra/platform/release/synthetic-e2e-v1-lock-index.json`, whose owner is another task and whose contents depend on locks that do not exist yet | BGOW-001.44 |
| NX-10 | AC#5 | `supply_chain.validate_trivy_trust_lock`, `supply_chain.validate_trivy_preactivation`, `supply_chain.validate_trivy_denylist`, `supply_chain.validate_trivy_rebuild_recipe`, `supply_chain.validate_trivy_source_diff`, `supply_chain.validate_trivy_review_evidence` and `supply_chain.validate_trivy_candidate` enforce the PENDING/ACCEPTED shapes and executable non-release image/preactivation/denylist/rebuild/diff/review/feed binding; no owner-lock instance is fabricated | authenticated acquisition bytes and project signature needed to materialize this task's own exact owner output at `scripts/release/supply-chain/trivy-trust-lock.json`; ordinary validator and fixture work is delivered here | BGOW-001.04 |
| NX-11 | AC#5 | `NO_CODE_BY_CRITERION` — emitting the final index here is prohibited by the task | the accepted implementation evidence index and its detached DSSE, which are produced after this gate | BGOW-001.46 |
| NX-12 | AC#5 | `release_identity.validate_transparency_bundle` cryptographically verifies independently keyed project ES256, C2SP P-256 and Ed25519 fixtures and binds the exact manifest leaf, checkpoint note, proof, cosignatures, key intervals, time order and durable 15-minute quorum | live Rekor v2 checkpoint/log output and a durable live two-of-three witness quorum; fixture verification is not live log evidence | BGOW-001.08 |
| NX-13 | AC#6 | `mobile_assessment.validate_normalized_result` binds exact accepted qualification-lock bytes/status/digest to the fixed repository toolchains-lock bytes/status/digest and rejects coordinated wrong-tool drift or non-`PASS` | the accepted `integration/mobile/android-qualification/locks/android-qualification-v1.lock.json` | BGOW-001.48 |
| NX-14 | AC#6 | `mobile_assessment.validate_normalized_result` applies the same accepted-lock byte/status/digest and outcome gate to the Apple lane | the accepted `integration/mobile/ios-qualification/locks/apple-development-signing-v1.lock.json` | BGOW-001.49 |
| NX-15 | AC#7 | `trust_capsule.validate_capsule` enforces exact fields, nine key identifiers, size, caller-supplied external pin, complete compact-JWS segment/header/alg/kid/typ/signature encoding and required-head byte/digest/sequence binding | the real run bootstrap, signer SPKI pin and sequence-zero trust projection bytes that run activation produces; structural fixture bytes are not run output | BGOW-001.50 |
| NX-16 | AC#7 | `trust_capsule.verify_projection_history` validates every complete compact JWS structurally, rejects invalid timestamps/validity, derives payload namespace/sequence/linkage from exact bytes, requires the capsule head, and rejects gaps/forks; `trust_capsule.verify_projection_history_cryptographic` authenticates the caller-pinned bootstrap and every independently keyed non-release projection | the live intervening projection objects and their live time-valid key versions; fixture keys do not claim a run history | BGOW-001.19 |
| NX-17 | AC#1 | `artifact_set.validate_artifact_set`, `oci.validate_image_closure`, `archives.validate_ipa_archive` and `archives.validate_simulator_tar_archive` validate exact fixture bytes | the 21 real artifact byte streams; every application and service root is an empty skeleton, so no APK, IPA, tar, OCI image, JAR or plugin exists to hash | BGOW-001.45 |
| NX-18 | AC#5 | `release_identity.validate_manifest_jws` enforces every compact segment, exact protected `alg`/purpose-bound `kid`/`typ`, canonical payload and real low-S ES256 P1363 verification, while `release_identity.validate_transparency_bundle` authenticates that manifest against an independently supplied fixture key version and interval | the current live `release-manifest-signer` public key version and signing interval; the non-release key is only executable proof of the verifier | BGOW-001.22 |

None of the above is simulated. No entry is discharged by a manufactured
artifact, and no validator returns a pass for an input it did not receive.

## What this file is not

Passing every gate named here is engineering state. It is not certification,
notification, conformity, production approval or a claim that any release was
cut. Nothing in `scripts/release/` produces a release, and nothing here should
be read as evidence that one exists.
