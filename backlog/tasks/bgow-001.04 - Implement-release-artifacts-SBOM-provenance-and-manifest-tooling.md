---
id: BGOW-001.04
title: 'Implement release artifacts, SBOM, provenance and manifest tooling'
status: Rework
assignee:
  - '@bgow-worker'
created_date: '2026-07-22 08:57'
updated_date: '2026-08-01 16:41'
labels:
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.02
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/architecture/capabilities.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/components/ops-keys.md
  - docs/components/ops-platform.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-017.md
  - docs/governance/risks.md
  - docs/integrations/ext-distribution.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/drafts/third-party-component-adoption.md
modified_files:
  - infra/platform/release
  - scripts/release
  - scripts/build/test_release_tooling.py
  - .github/workflows/supply-chain.yml
parent_task_id: BGOW-001
type: task
ordinal: 5000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: implement exact artifact-set, OCI/mobile admission, complete dependency/licence/vulnerability evidence, CycloneDX, provenance, signing, release-manifest chain, trust-capsule, heartbeat, kill, rollback and content-addressed closure mechanics.
requirement_ids: GOV-001; SEC-001; SUP-001; OPS-001
acceptance_ids: ACC-012; ACC-014; ACC-026; ACC-035; ACC-036; ACC-043
contract_ids: CTR-013; CTR-014; CTR-021; CTR-036; CTR-038
capability_ids: CAP-001; CAP-052; CAP-055
journey_ids: J-10
risk_ids: R-03; R-04; R-10; R-12; R-17; R-21
delivery_gate_ids: DOR-009; DOD-004–DOD-006; DOD-010
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Tooling enforces the exact 21-row/20-family artifact set and the platform identity and version rules. OCI validation checks every canonical manifest and config field and its exact value, including architecture, OS, user, entrypoint, workdir and labels, binds the embedded profile by exact bytes and digest, binds the cosign signature subject as `distribution.release_artifact_set.oci_artifact_byte_contract` in baseline/test-profiles/onboarding-synthetic-v1.yaml requires, recomputes every layer descriptor digest, size and diff ID from the exact referenced bytes, and validates the extracted filesystem as an ordered safe changeset with entrypoint and profile ownership and modes. Archive validation decides Android APK, physical iOS IPA and simulator ustar safety from parsed octets, enforcing the ustar path, header and end-of-archive rules and comparing path containment by resolved components, never by string prefix. Each named property has a regression that fails when that property's own enforcement check is deleted, not merely when a neighbouring check fires.
- [ ] #2 Producer tooling generates source-commit-bound external content-addressed release bytes, the acyclic raw Android apksigner report to DSSE result to native-evidence bindings and the exact iOS qualification-result bindings after candidate C, adding no self-referential bytes to Git tree C. Every content address is recomputed from the exact supplied object bytes, source_commit resolves against this Git repository, and every node is accepted by its own committed semantic validator before any edge referencing it is accepted. The binding graph is derived from the generated schemas and validator field sets, so a reverse digest member added to any real schema rejects.
- [ ] #3 Publication tooling derives the protected object set from the committed artifact-set table rather than accepting it from its caller, and rejects a public route or response for the physical iOS IPA on that basis alone. Public object and history paths return one constant not-found for protected, unknown and unauthorized alike. Every referenced record is accepted by its own semantic validator before any cross-record relation is evaluated, and every digest including the protected mapping digest is recomputed from the exact referenced bytes rather than compared as a supplied string. Validators enforce the per-object AES-256-GCM record shape and distinct key and nonce identities, the exact 180-day mapping expiry, prohibited copy locations, retention, deletion and crypto-erasure record relations, the access-audit record's semantic content including SPIFFE identity form and non-empty purpose, and the declared response-size, content-type and redirect bounds. This gate validates those canonical relations and does not claim that storage, transport, encryption or deletion occurred: BGOW-001.23 produces the protected store, AES-GCM and key custody integration, SPIFFE mTLS transport and deletion with crypto-erasure, and BGOW-001.45 exercises them for the exact release.
- [ ] #4 ORT with local ScanCode and OSV is not executed here and the record says so plainly. Offline evidence enumerates the complete locked dependency closure, explicit licences and NOTICE material, justified exceptions, CycloneDX rows validated against the immutable schema digest, and the complete proposed TOE without a certification claim. The delivered validators enforce the exact three-row vulnerability-feed bundle against committed fixture bytes: every OSV all.zip entry validates against the pinned ossf/osv-schema v1.8.0 schema bytes by exact digest, and Trivy DB and Java DB enforce the literal schema-2 OCI artifact and config, one feed-specific layer descriptor and the safe two-file metadata.json plus trivy.db or trivy-java.db archive. For OSV, each row's object_sha256 is recomputed from the exact all.zip response bytes; for TRIVY_DB and TRIVY_JAVA_DB it is recomputed from the exact top-level OCI manifest bytes, with every config and layer descriptor digest and size separately recomputed from the exact referenced bytes before the layer archive is validated. Trivy denylist, rebuild, source-diff, two-role review and preactivation validation are executable with non-release fixtures only. Trusted acquisition, the at-most-15-minute window and per-row candidate freshness need a fetch and an authenticated time source absent here: BGOW-001.19 produces trusted time, BGOW-001.44 owns acquisition and the window, and BGOW-001.45 applies per-row candidate freshness.
- [ ] #5 DSSE/in-toto tooling enforces the six-field release identity including candidate_cut_record_digest, chain, transparency and rollback relations, and two ordered {uri,digest} provenance descriptors. Canonicalizer, validator and negative fixtures cover the external post-C candidate-cut record and proof, the seven-owner/seven-schema/common-component-schema/all-38-manifest/native index derived from the committed component registry and recomputed from repository bytes, and remote byte validation by digest and size before use. The typed publication and reverification closure derives an exhaustive role-to-validator mapping from the committed profile — `distribution.retrieval_contract` and its size table, the artifact profiles and the closure tables in baseline/test-profiles/onboarding-synthetic-v1.yaml — where a permitted type is the independently selected semantic validator together with its media type and size limit, and never from the plan supplying the bytes. Every role in those tables is covered, and a regression substitutes valid bytes of one registered type under every incompatible role and requires each to reject. The final index is not emitted and Trivy is not activated.
- [ ] #6 Mobile assessment validators require normalized_result.static_assessment_tool to equal the byte-identical authoritative MobSF row in both the accepted platform qualification lock and the repository toolchains lock, with both lock digests recomputed from their own bytes, and normalized_result.outcome to equal PASS. Wrong tool bytes, coordinated drift across every supplied copy, wrong lock status or digest, and non-PASS all reject before DSSE qualification or native evidence publication.
- [ ] #7 Every manifest sequence binds one pre-signature immutable content-addressed RFC 8785 JCS trust capsule of at most 1 MiB in both the manifest and the transparency bundle, containing only the exact bootstrap JWS, the external caller-pinned bootstrap-signer SPKI digest, the initial projection, the required-head sequence, digest and compact JWS, the release key identifiers and created_at. Intervening projections are separate immutable content-addressed compact-JWS objects of at most 262,144 bytes, fetched backward by previous_digest and verified forward from sequence zero. Missing, gapped, forked, cross-run, wrong-profile and time-invalid history rejects, where time-invalid means RFC 3339 parse failure or a non-advancing or out-of-bounds validity window. Against non-release fixtures the tooling cryptographically verifies project ES256, C2SP P-256 and witness Ed25519 signature bytes using independently supplied fixture public keys and pins, rejecting high-S where applicable; verifies the inclusion proof for the exact manifest leaf against the parsed checkpoint tree size and root; binds the exact checkpoint origin, tree size, root and key line and each cosignature key identifier, timestamp and note body with the project bindings and time order; and enforces the ordered two-of-three distinct witness domains, the signer key intervals within the run horizon, and the 15-minute quorum deadline. Obtaining live key versions, checkpoint and log output and a durable witness quorum is deferred to BGOW-001.22, BGOW-001.08 and BGOW-001.45.
- [ ] #8 A task-local security exit record maps every applicable abuse case for this release tooling to the negative or security test that covers it, and names the reviewer role and gate that must assess it. The suite fails if any mapped test is missing or does not exist, if any abuse case in scope is unmapped, if any unresolved Critical or High finding is recorded open against the delivered paths, or if any named gate is bypassed. The record carries no review verdict: the independent assessment of this candidate is external post-candidate task evidence and is never self-reported in candidate bytes. The record makes no certification claim.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the release artifact, SBOM, provenance and manifest tooling as canonicalizers, validators, schemas and negative fixtures. All four declared paths are absent today, so this is greenfield. The inputs do exist and are current - the five declared contracts are READY with generated models under packages/contracts, and the vulnerability-feed contract is already committed in full as generated bytes, giving the three ordered feed identifiers, the literal OCI manifest, config and layer descriptors, the archive filenames and the pinned OSV schema with its version, commit and digest. Read those rather than restating them; every figure this plan names was checked against them and is correct.

Outcome 1 - what this gate produces is tooling, not a release. The artifact set, the candidate-cut record, the release identity, the trust capsule and the projection history are serialized, validated and exercised against fixtures. No real release is cut, no index is emitted and Trivy is not activated: those belong to BGOW-001.44 and BGOW-001.45 and the profile says so. The Trivy owner lock is not written. Its pending variant requires every one of its fields, including the feed image digest, the bundle digest and the acquisition timestamps, all of which need a network fetch that cannot happen here, so a partial instance would be schema-invalid - and the component registry classifies that path without ever validating its contents, so a bad partial lock would pass every machine gate and reach review. Deliver the canonicalizer and its fixtures instead and name the missing input. A lock that claims an acquisition it did not perform is worse than an absent one.

Outcome 2 - the evidence obligation is what the criterion asks, not the tool that is named. Complete dependency, licence, NOTICE and CycloneDX evidence is produced offline over the locked closure, with exceptions justified and the proposed evaluation target identified. That closure is small and enumerable today: five pinned toolchains, one hash-pinned Python dependency and three npm packages of which all are local. The criterion names specific analysis tools; none is present in the pinned image, whose three stages are node, golang and gradle, and adding one changes the image input digest and the toolchain lock, both outside this scope. There is a further reason not to install one: the whole quality and supply-chain product family is selected but carries a pending exact pin in the version baseline, so installing any version would either invent a pin or change an immutable canonical input. If the named tools cannot be reached within the declared scope, report that plainly and produce the evidence by other means rather than substituting silently or claiming a scan that did not run. The unadopted adoption draft this task references imposes no obligation on it; it is working material listed so the document is accounted for.

Outcome 3 - what cannot be executed at this gate is recorded with its producer named, never simulated. There is no network, no service, no signing key, no witness quorum, no transparency log and no physical device in this profile: every services and adapters root is an empty skeleton, the container runs with networking disabled, keys belong to BGOW-001.22, transparency and witnesses to BGOW-001.08, and the mobile qualification locks this task must compare against are produced by BGOW-001.48 and BGOW-001.49 and do not exist. So the channel-aware publication surface, remote byte validation, the physical iOS path, real signing and byte-identity against the accepted qualification locks are delivered as validators and negative fixtures, and their execution is recorded as not dischargeable at this gate with the producing task named. That record is the honest discharge, exactly as the semantic lab did for the one control it could not execute; a manufactured artifact is not. The record is a committed file under a declared path, not prose in a commit message, and it carries for each entry the criterion it concerns, the input it lacks and the identifier of the task that produces that input. The same file carries the operator-facing description of what this tooling does and how it is run, which is what the delivery gate on implementation-owned documentation asks for. Add a regression that fails when an entry names no producing task, so the record cannot decay into a list of excuses.

Outcome 4 - hazards removed rather than guarded, where the shape is available. The cut record is defined as external and post-candidate, so committing no instance makes a self-referential byte unrepresentable rather than detected, and the candidate-scope check already refuses any path outside the declared set. Do not cite the container's network isolation for the bytes this task adds. That literal governs the image build and the workload run, and neither ever executes anything under scripts/release; verification discovery runs the added tests on the manager host, which does have a network. Make the added tests hermetic by construction instead - they read committed bytes and fixtures and open no socket - and say so rather than borrowing a control that does not cover them. Make the binding direction between an assessment report, its signed result and the native evidence one-way in the schema, so a cycle cannot be expressed rather than being searched for - the same shape the build foundation used to make lock misattribution unrepresentable.

Outcome 5 - the tooling is enforced by the repository, not by a command someone remembered to run. Verification discovery already runs every scripts/build/test_*.py, so the declared scope gains scripts/build/test_release_tooling.py and the tooling's properties become gates there. Without it this task's Definition of Done has nothing to attach to, because the Makefile and the verification script are outside scope and nothing executes a second workflow: the security gate pins only the existing one. Add the supply-chain workflow only if something exercises it; if nothing can, report why rather than committing a file that never runs.

Machine-enforced constraints that will fail this candidate if crossed. Both declared roots are recursive roots of the component registry, which classifies a fixed set of basenames and suffixes as native locks and fails on an unregistered or untracked one; read that classifier rather than guessing which names qualify; the single exemption already granted is exactly this task's own trivy trust lock, so any other lock-shaped filename under those roots breaks the gate and the registry is outside scope. Add no Compose file anywhere: the compose check asserts exact equality over the twenty-nine active component roots. Do not change scripts/build/container-entrypoint.sh, the toolchain lock or the image. This task adds no bytes under packages/, so the twin ownership declaration the semantic lab introduced does not apply - if that changes, each file must be declared both in the ownership specification and in the independent exact-set literal or the drift gate fails.

Recorded rather than claimed: this task declares CAP-055 and ACC-036 for traceability, and the portable conformance suite they name is owned by BGOW-001.52; nothing here delivers it. No control in the control plan names this task as its owner - zero of 146 - so do not hunt for one and do not invent one. The reason is narrower than an earlier wording of this plan claimed: every traceability row in the profile is marked not assessed, so that marking gates nothing, and minting turns solely on a row carrying a valid non-pending control identifier. Two of this task's four requirements carry pending identifiers and mint nothing; the other two do have minted controls, owned by other tasks.

Excluded: no documentation, baseline, automation, backlog, .gitmodules or upstream change; no production endpoint, credential or key; no dependency added to the locked closure.

## Bounded to this gate, after three attempts and six reviews

The eight criteria above were rewritten by the repository owner's decision after
BGOW-001.04 failed three attempts and six independent reviews. The cause was not
worker quality: each attempt fixed exactly what the previous review named, at real
quality, and the same properties failed one layer deeper. Nothing in the earlier
criteria said where structural validation ended and content validation began, at
a gate that has no signing key, no transparency log, no witness quorum, no
authenticated time source and no runtime object store, so every review could
legitimately push one layer further and every attempt could legitimately deliver
real but incomplete work.

The bounding principle is uniform: for each object a criterion governs, it now
says whether the validator rejects on structure alone or on content bound to
another committed artifact, and where content binding needs something this gate
does not have, the criterion scopes it out and names its producing task.

Three findings were **not** boundary problems and are now hard requirements,
because they are derivable from committed bytes and were simply not derived:

- the protected object set must be derived from the committed artifact-set table,
  never accepted from the caller - a reviewer obtained `(200, plaintext_bytes)`
  for the physical IPA by supplying an empty protected set;
- the typed publication closure must take each object's permitted type from the
  committed registry, not from the same plan that supplies the bytes;
- every feed row's object digest must be recomputed from the bytes that row
  actually binds - the `all.zip` response for OSV, and the top-level OCI
  manifest for each Trivy feed, with config and layer descriptors recomputed
  separately. An earlier wording of this plan said "the archive bytes it names"
  for every feed; that is the wrong digest for both Trivy feeds and is superseded.

Two standards carry forward from the rework briefs and are not negotiable:

- **Deletion resistance.** A regression that names a property must fail when that
  property's own check is deleted. Two lost regressions were invisible to value
  mutation and obvious to deletion, and attempt 3 still had containment checks
  whose deletion left the named test green because a neighbouring check fired.
- **Reproduce before repairing.** Every bypass a reviewer constructed must be
  reproduced on the unmodified tree first, then fixed, then confirmed to reject.

Attempt 3's candidate is `4f19744aca481d990476db1ef47f6b7b4afcb05a`, preserved on
`origin`. Its implementation is worth reusing: it rejects all seven reconstructed
bypasses, its containment compares resolved path components, its compact-JWS and
DSSE admission is whole, and its test suite grew from 70 to 77 with none removed.
But it is not an ancestor of this plan - the two diverge at `f4a57a9` - so a
candidate based directly on it cannot descend from checkpoint A and could not be
fast-forwarded. The manager dispatches from the checkpoint carrying this plan and
candidate C must descend from that checkpoint: apply or cherry-pick `4f19744`'s
implementation changes onto the A-based worktree rather than branching from it.
Use a separate exact checkout of `4f19744` only for reproduce-before-repair
evidence.

## Proof standard, stated once

**Reproduce before repairing.** Every bypass an attempt-3 review constructed is
reproduced on the exact unmodified attempt-3 commit
`4f19744aca481d990476db1ef47f6b7b4afcb05a` first. Record the passing control and
the observed bypass, then record the rejection after repair. Three attempts have
shown that a defect not personally reproduced gets fixed cosmetically.

**Deletion resistance, per property.** For each named property, delete only that
property's own enforcement check and show that its own named regression fails. A
test that stays green because a neighbouring check fires does not cover the
property it is named for; attempt 3 still had containment checks in exactly that
state, and two earlier regressions were lost the same way — invisible to value
mutation, obvious to deletion.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 13
Worker branch: codex/bgow-001-04-attempt-13
Verification commands: python3 -m unittest discover -s scripts/build -p 'test_*.py' && make verify && git diff --check

Attempt 12 (candidate 1e4e78453ae257102ee602b9cb3ca06d20e6fe80) was reviewed by five independent lenses with adversarial refutation and a synthesis that reproduced every criterion-deciding claim itself against a paired control. Fifteen findings were refuted; seven survived, three blocking. The declared discovery passes with 248 tests OK and the container lane returns exit code 0 including reproducibility - DoD#1 passes for the first time.

SEVEN OF EIGHT CRITERIA DISCHARGED: AC#2, AC#3, AC#4, AC#5, AC#6, AC#7 and AC#8. The N1 self-reference repair holds - three lenses independently recomputed the identity and the AC#8 fixture pops its own row before hashing, so neither is self-referential. N3 is repaired at full strength: all 45 incompatible role substitutions now reject on their own validator applied to the substituted bytes, none on a companion-missing message. N5 boundary tests at 1048577 and 262145 stored octets are each decided by their own bound. Preserve all of it.

AC#1 alone fails, on two named properties that no test decides.

O1 BLOCKING. archives.py:741-742, the end-of-archive rule rejecting nonzero octets after the terminator, is enforced and decided by no test. Reproduced live: a one-entry ustar of 10240 octets with a valid two-block terminator followed by a 512-octet padded payload block, gzipped and passed to oci.validate_layer_archive with media type application/vnd.oci.image.layer.v1.tar+gzip, is rejected by exactly "oci layer: nonzero octets follow the tar terminator" and by nothing else; with only that clause removed the layer is admitted and the suite still reports 248 OK. It is the sole end-of-archive guard for every caller using the default exact_two_zero_blocks=False - oci.py:287, oci.py:339 and supply_chain.py:380. The sibling clauses at 731 and 736 each have their own regression, so the standard was applied at this granularity everywhere in the function except here. A refutation that AC#1 scopes ustar to the simulator lane was weighed and rejected: the deletion clause is written per named property, not per lane, and the OCI and Trivy lanes are precisely where 741 is the only enforcement. Add an isolated regression on the non-exact lane, ideally through oci.validate_layer_archive, asserting that exact message, and show that deleting only 741-742 turns that test red and nothing else changes.

O2 BLOCKING. oci.py:574-578, binding the embedded profile by digest, has no deletion-resistant regression and is the sole binding in the public default mode. Deleting only that require_const leaves the suite at 248 OK. validate_image_closure is public and declares active_local_profile_manifest_bytes: bytes | None = None at oci.py:305; with bytes=None a filesystem whose embedded profile content differs from the caller expected digest is rejected on the pristine tree by exactly "layer filesystem embedded profile digest: expected exactly ..., got ..." and is admitted with only that clause gone. validate_image_config binds the config label to the caller-supplied digest and never to the extracted file, so nothing else binds it in that mode - and NX-17 names oci.validate_image_closure as the validator BGOW-001.45 will run against the 21 real artifact byte streams. The only mirror test at test_release_tooling.py:4681 mocks canonical.sha256_hex to a constant, so by construction it can never decide the digest clause, and the record row OCI_EMBEDDED_PROFILE_SUBSTITUTION targets _validate_final_filesystem entire at test_release_tooling.py:305, so the record-bound deletion mechanism cannot isolate either clause. Add a regression calling the default mode with mismatching profile content, asserting the digest message, without mocking sha256_hex, and a deletion proof scoped to the clause rather than the whole function.

O3 BLOCKING, and it is the fourth appearance of this task recurring defect inside the coverage mechanism itself. At test_release_tooling.py:4696 _mapped_rejection is invoked inside mock.patch.object(canonical, "sha256_hex", return_value=digest), and _negative_case_id at :137-148 calls canonical.sha256_hex twice. Under the mock it returns the same value for any input: the reviewer verified numerically that b(quote)"profile":"different"(quote) and b(quote)TOTALLY DIFFERENT FIXTURE BYTES(quote) with an entirely different rejection string both yield sha256:c8ef061407adae225a6c25728fe2ebff24f973da3ee7d4427530152e5a234607, the committed identity for OCI_EMBEDDED_PROFILE_SUBSTITUTION at SECURITY-EXIT.json:50, which is simply sha256 of the expected profile bytes. For that row the identity column binds neither the fixture bytes nor the expected rejection, and test_case_identity_and_expected_rejection_are_independent_inputs asserts exactly the violated property but only outside the mock. This is the only such mock in the module. It does not fail AC#8 - the mapped test exists, covers the case and fails its own named deletion - but it is a false statement by the coverage mechanism about itself and it lands on the very property O2 leaves undecided. Compute the case identity from real bytes, hashing outside the patch context or making _negative_case_id hash independently of the mocked module, and recommit the corrected identity for that row.

O4 NON-BLOCKING, same family, three lines of test each. oci.py:523 setuid/setgid/sticky, oci.py:527 device, FIFO, socket and hard link, and oci.py:588 entrypoint must be a regular file - the only symlink guard on the extracted image filesystem. Each is the sole rejection for a real closure, each leaves the suite at 248 OK when deleted, and no test asserts any of their messages. No abuse case in SECURITY-EXIT.json covers unsafe layer content.

O5 NON-BLOCKING. NOT-EXECUTABLE-AT-THIS-GATE.md:148 promises the anti-decay gate fires if any of the four named tools becomes a pinned input, but the gate OSV key is osv-scanner while toolchains.schema.json constrains tool_id to ^[A-Z][A-Z0-9_]{0,127}$ with additionalProperties false. In the one candidate lock where a real OSV pin would land, osv-scanner is unrepresentable and neither OSV nor OSV_SCANNER matches anything, so one of the four tokens cannot fire on any schema-permitted spelling.
<!-- SECTION:NOTES:END -->
