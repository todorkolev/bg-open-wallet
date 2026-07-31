---
id: BGOW-001.04
title: 'Implement release artifacts, SBOM, provenance and manifest tooling'
status: Rework
assignee:
  - '@bgow-worker'
created_date: '2026-07-22 08:57'
updated_date: '2026-07-31 02:32'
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
Attempt: 6
Worker branch: codex/bgow-001-04-attempt-6
Verification commands: python3 -m unittest discover -s scripts/build -p 'test_*.py' && make verify && git diff --check

Attempt 5 (candidate 1e2e4b014d0a15a17beecf1dba6deb4c38a0942b) was reviewed twice, both REWORK, and the picture narrowed sharply. The honesty review found six of eight criteria discharged; the correctness review, applying the stricter deletion standard, confirmed AC#7 outright and located every remaining defect in one place: the typed publication closure and what it dispatches to. Container lane exit code 0.

ESTABLISHED AND NOT TO REGRESS. AC#7 in full - signature arithmetic, low-S enforcement, inclusion-root recomputation, externally pinned capsule and history verification, sequence linkage, timing, quorum, and signature verification across manifest, DSSE, trusted-time, bootstrap, projection, checkpoint and witness paths, with no regression found. The vendored exact pinned CycloneDX bytes with a passing control. The corrected licence and NOTICE evidence. The AC#8 independent abuse-case set, case-insensitive severity, gate prohibition and coverage discovery. The truth record digest. Tests 92 to 99, none removed.

G1 BLOCKING. The typed OCI publication validates manifest, config and layer separately and never calls the relation-checking closure at oci.py:271 (publication.py:1127). Worse, oci.py:216 takes the expected source, version, artifact identifier, profile digest and layer count FROM THE CONFIG BEING CHECKED, so those comparisons are self-derived and decide nothing. A manifest claiming config digest sha256:aaaa... and size 999 was accepted against a config with a different digest and size 585, plus an unrelated layer. This is the campaign-original defect - the expected side taken from the actual side - reappearing in a new module.

G2 BLOCKING. Scan request and result bytes are routed to generated JSON-Schema evaluation only (publication.py:1231 to evidence.py:196) and never reach the real MobSF validator at mobile_assessment.py:95. A schema-valid result with MobSF version 4.5.2 and HIGH: 7 against an empty finding set was accepted by publication, while the dedicated validator correctly rejected the same bytes. Request, result, redaction, time and artifact digest relations are never composed. This bypass undermines the otherwise-correct validator that F11 produced.

G3 BLOCKING. The 43-role registry is neither exhaustive nor wholly reachable. It asserts six MobSF fixed paths (publication.py:342) but creates only three static-input roles (publication.py:370), omitting config, rule data, request schema and result schema. Feed roles (publication.py:315) cover only top-level manifests, not their referenced config and layer objects. Trivy and MobSF image closures are fixed to layer [0] although the profile requires every layer. Conversely five simulator scan roles are constructed (publication.py:384) whose selected request and result schemas admit only the two Android APKs and the physical IPA, so an ordinary simulator request reaches its registered branch and can never pass - observed rejection: artifact_filename value is outside schema enum. No valid complete 43-role plan can currently be reverified. Investigate whether the schema or the role set is wrong before forcing either; report what canon actually requires.

G4 BLOCKING. The qualification-result repair is structural, not semantic (evidence.py:206). It evaluates ordinary JSON-Schema keywords but does not implement either schema x-bgow-semantic-rules. The candidate own Android control uses application identifiers bg.openwallet.synthetic.0 and .1 (test_release_tooling.py:1722) rather than run-bound verifier and wallet identifiers, and is admitted. Ordered exact artifact identities and byte-derived iOS code-object completeness are likewise not established.

G5 BLOCKING. Named-property regressions are not deletion-resistant, verified by ordinary test execution. Replacing all role dispatch with one rejecting default left test_release_tooling.py:3394 green, and also left the all four parsers are called test at :2740 green. Removing the OCI architecture comparison left :2439 green, and there are no rejection mutations for OS, entrypoint, workdir or most exact label values. Removing provenance semantic validation left the signed-closure test green because its wrong-subject case at :2627 changes the payload without re-signing, so signature rejection fires first and masks the deletion.

G6 BLOCKING MEDIUM. The pinned OSV schema evaluator treats any parsed value with a scheme as a URI (supply_chain.py:550). Entries with http://exa mple.com and http:// passed the exact pinned-schema validator, and http://[ raised an uncaught ValueError: Invalid IPv6 URL instead of a validator decision.

G7 BLOCKING. AC#8 mapped test coverage: the typed-closure mapping points at a test that stays green with all semantic dispatch removed, so it does not exercise the abuse case it declares. The independent set, severity handling and gate prohibition are otherwise repaired.

TEST-DESIGN DEFECT THAT LET THIS AREA PASS. The incompatible-role substitution regression supplies {} - invalid for every role - so it passes for the wrong reason. It must supply VALID bytes of one registered type under every incompatible role. A reviewer did exactly that: a valid android-wallet-apk request was accepted under SCAN_android-verifier-apk_REQUEST_DIGEST because the branch never binds artifact_id, platform or related digest fields to the selected role.
<!-- SECTION:NOTES:END -->
