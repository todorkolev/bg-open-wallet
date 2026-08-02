---
id: BGOW-001.04
title: 'Implement release artifacts, SBOM, provenance and manifest tooling'
status: To Do
assignee:
  - '@bgow-worker'
created_date: '2026-07-22 08:57'
updated_date: '2026-08-02 10:25'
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
- [ ] #1 Tooling enforces the exact 21-row/20-family artifact set and the platform identity and version rules. OCI validation checks every canonical manifest and config field and its exact value, including architecture, OS, user, entrypoint, workdir and labels, binds the embedded profile by exact bytes and digest, binds the cosign signature subject as `distribution.release_artifact_set.oci_artifact_byte_contract` in baseline/test-profiles/onboarding-synthetic-v1.yaml requires, recomputes every layer descriptor digest, size and diff ID from the exact referenced bytes, and validates the extracted filesystem as an ordered safe changeset with entrypoint and profile ownership and modes. Archive validation decides Android APK, physical iOS IPA and simulator ustar safety from parsed octets, enforcing the ustar path, header and end-of-archive rules and comparing path containment by resolved components, never by string prefix. The properties this criterion obliges are finite and enumerated, not implied by phrase: the candidate commits an AC1_PROPERTIES table under scripts/release/ that matches this task's manager-owned AC#1 property appendix exactly by identifier, rule and exact profile pin. Completeness is comparison to that pinned ledger set: neither the candidate nor a reviewer derives a different property set from profile prose. Deletion proofs are required exactly for the rows the appendix marks ENFORCED; the OUTSTANDING rows must be enforced but do not expand that fixed deletion-proof set. Each such proof fails when that property's own enforcement check is deleted, not merely when a neighbouring check fires. Value fidelity: for every ENFORCED row whose pin specifies an exact scalar, ordered list, exact member set, allowlist or cardinality, a regression obtains the canonical expectation independently from baseline/test-profiles/onboarding-synthetic-v1.yaml, exercises acceptance of that value and rejection of a distinct value, and fails if the implementation's enforced value differs; neither the expected value, the fixture nor the oracle may be imported from or derived from the implementation under test; enforcements outside the table must be present but are not obliged to be deletion-proofed, and the existing gate forbidding a deletion proof scoped to a whole public validator continues to prevent new untested enforcements from appearing silently.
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

## Bounded to this gate, after sixteen attempts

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

The tree to re-apply is always the most recent candidate named in the
Implementation Notes, not a fixed commit: this plan named attempt 3's candidate
for thirteen attempts after it was superseded, and following that literally would
have discarded every attempt since. A candidate commit is never an ancestor of the
checkpoint, so C is built by re-applying that tree onto the A-based worktree and
never by branching from it. Use a separate exact checkout of the previous candidate
only for reproduce-before-repair evidence.

## Proof standard, stated once

**Reproduce before repairing.** Every bypass an attempt-3 review constructed is
reproduced on the exact unmodified previous candidate named in the Implementation Notes first. Record the passing control and
the observed bypass, then record the rejection after repair. Three attempts have
shown that a defect not personally reproduced gets fixed cosmetically.

**Deletion resistance, per AC1_PROPERTIES row.** The obligation ranges over the
rows of the AC1_PROPERTIES table with status ENFORCED, not over every enforcement
in the delivered code. For each such row, delete only that property's own
enforcement and show that its own named regression fails. A
test that stays green because a neighbouring check fires does not cover the
property it is named for; attempt 3 still had containment checks in exactly that
state, and two earlier regressions were lost the same way — invisible to value
mutation, obvious to deletion.

## AC#1 property appendix — manager-owned, never edited by a worker

This is the enumeration AC#1 obliges. It is pinned here rather than derived by the
candidate for a reason established by a plan review: four independent derivations
from the same two subtables produced 141, 150, 102 and 95 items, and a fifth
framing counted 144 pinnable units. Bounding the clause to a finite list
terminates; bounding it to a finite list the candidate must itself derive only
moves the dispute from "did you cover every enforcement site" to "is your table
the list canon pins". Completeness is therefore a set comparison against this
appendix, which a reviewer performs in minutes.

The deletion obligation ranges over rows with status ENFORCED only. A row marked
OUTSTANDING needs its enforcement written before it can carry a proof;
DISCHARGED_BY_CONSTRUCTION carries an interface-shape assertion instead, and is
reserved for cases where the interface cannot express the violation - never for an
unenforced rule.

# BGOW-001.04 AC#1 property-classification appendix

Candidate inspected: `c7ce1c69f0d18bd25b716071d47c2810c9eff7ed`.

Status meanings are the closed vocabulary in the classification brief. A status describes the candidate’s present decision surface, not whether a dedicated deletion regression exists.

## Part 1 — Classified properties

| Identifier | Rule | Exact profile pin | Status |
|---|---|---|---|
| `OCI_MANIFEST_MEDIA_TYPE` | `manifest.mediaType` must equal the exact OCI image-manifest media type. | `distribution.release_artifact_set.oci_artifact_byte_contract.manifest_media_type` (L7060) | `ENFORCED` |
| `OCI_MANIFEST_SCHEMA_VERSION` | `manifest.schemaVersion` must be the integer 2. | `distribution.release_artifact_set.oci_artifact_byte_contract.manifest_schema_version` (L7061) | `ENFORCED` |
| `OCI_MANIFEST_EXACT_MEMBERS` | The manifest member set must be exactly `schemaVersion`, `mediaType`, `config`, and `layers`, with artifact subjects, indexes, nested manifests, and unknown members rejected. | `distribution.release_artifact_set.oci_artifact_byte_contract.manifest_artifact_type_or_subject` (L7062); `distribution.release_artifact_set.oci_artifact_byte_contract.image_index_or_nested_manifest` (L7066) | `ENFORCED` |
| `OCI_ARTIFACT_DIGEST_FROM_MANIFEST_BYTES` | The artifact digest must be recomputed as SHA-256 of the exact stored image-manifest octets rather than trusted from the caller. | `distribution.release_artifact_set.oci_artifact_byte_contract.artifact_digest_semantics` (L7059) | `ENFORCED` |
| `OCI_DIGEST_ONLY_RESOLUTION` | Blob and manifest references must be resolved only by descriptor digest, never by mutable tag or name. | `distribution.release_artifact_set.oci_artifact_byte_contract.mutable_tag_or_name_resolution` (L7063) | `DISCHARGED_BY_CONSTRUCTION` — interface-shape assertion: `validate_image_closure` receives manifest/config octets and `layer_blobs_by_digest: Mapping[str, bytes]`; it has no tag, name, registry-reference, or resolver parameter, and the mapping keys are checked against the manifest digest set. |
| `OCI_DESCRIPTOR_EXACT_FIELDS` | A descriptor’s member set must be exactly `mediaType`, `digest`, and `size`, with foreign URLs and inline data rejected. | `distribution.release_artifact_set.oci_artifact_byte_contract.foreign_or_nondigest_url` (L7128) | `OUTSTANDING` — `_require_descriptor_fields` permits `annotations`, so the stated exact-set rule is not enforced. |
| `OCI_DESCRIPTOR_DIGEST_FORM` | Every descriptor digest must be `sha256:` followed by 64 lowercase hexadecimal characters. | `distribution.release_artifact_set.oci_artifact_byte_contract.descriptor_digest_algorithm` (L7064) | `ENFORCED` |
| `OCI_DESCRIPTOR_NONNEGATIVE_SIZE` | Every descriptor size must be a non-negative integer and must not be a Boolean, string, or negative value. | `distribution.release_artifact_set.oci_artifact_byte_contract.descriptor_size_match` (L7065) | `ENFORCED` |
| `OCI_DESCRIPTOR_BYTES_MATCH_DIGEST_AND_SIZE` | Each descriptor’s size and digest must be recomputed from its exact referenced octets before use. | `distribution.release_artifact_set.oci_artifact_byte_contract.descriptor_size_match` (L7065); `distribution.release_artifact_set.oci_artifact_byte_contract.verification_order[3]` (L7134) | `ENFORCED` |
| `OCI_CONFIG_DESCRIPTOR_CARDINALITY` | The manifest must contain exactly one config descriptor. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_descriptor_cardinality` (L7068) | `ENFORCED` |
| `OCI_CONFIG_DESCRIPTOR_MEDIA_TYPE` | `manifest.config.mediaType` must equal the exact OCI image-config media type. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_descriptor_media_type` (L7069) | `ENFORCED` |
| `OCI_LAYER_MEDIA_TYPE_ALLOWLIST` | Every layer media type must be one of the three listed OCI layer media types. | `distribution.release_artifact_set.oci_artifact_byte_contract.layer_media_type_allowlist[0]` (L7124); `distribution.release_artifact_set.oci_artifact_byte_contract.layer_media_type_allowlist[1]` (L7125); `distribution.release_artifact_set.oci_artifact_byte_contract.layer_media_type_allowlist[2]` (L7126) | `ENFORCED` |
| `OCI_LAYER_DIGEST_UNIQUE` | Repeated layer descriptor digests must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.duplicate_descriptor_digest_cycle_or_repeated_fetch` (L7127) | `ENFORCED` |
| `OCI_CLOSURE_LAYER_SET_EXACT` | The supplied layer-blob set must equal the manifest layer descriptor digest set exactly. | `distribution.release_artifact_set.oci_artifact_byte_contract.closure` (L7129); `distribution.release_artifact_set.oci_artifact_byte_contract.verification_order[8]` (L7139) | `ENFORCED` |
| `OCI_CONFIG_DUPLICATE_MEMBER_NAMES_REJECTED` | Duplicate JSON member names anywhere in the config octets must reject before fields are consumed. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_schema` (L7071) | `ENFORCED` |
| `OCI_CONFIG_TOP_LEVEL_EXACT_FIELDS` | The config top-level member set must be exactly `architecture`, `os`, `config`, `rootfs`, and `history`, with the named optional and unknown members absent. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_exact_top_level_fields[0]` (L7073); `distribution.release_artifact_set.oci_artifact_byte_contract.config_exact_top_level_fields[1]` (L7074); `distribution.release_artifact_set.oci_artifact_byte_contract.config_exact_top_level_fields[2]` (L7075); `distribution.release_artifact_set.oci_artifact_byte_contract.config_exact_top_level_fields[3]` (L7076); `distribution.release_artifact_set.oci_artifact_byte_contract.config_exact_top_level_fields[4]` (L7077); `distribution.release_artifact_set.oci_artifact_byte_contract.config_created_author_os_version_os_features_or_unknown_top_level_member` (L7078); `distribution.release_artifact_set.oci_artifact_byte_contract.config_platform.variant` (L7082) | `ENFORCED` |
| `OCI_CONFIG_PLATFORM_OS` | `config.os` must be exactly `linux`. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_platform.os` (L7080) | `ENFORCED` |
| `OCI_CONFIG_PLATFORM_ARCHITECTURE` | `config.architecture` must be exactly `amd64`. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_platform.architecture` (L7081) | `ENFORCED` |
| `OCI_CONFIG_HISTORY_EMPTY` | `config.history` must be the exact empty array. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_history` (L7102) | `ENFORCED` |
| `OCI_CONFIG_OBJECT_EXACT_FIELDS` | `config.config` must contain exactly `User`, `Env`, `Entrypoint`, `Cmd`, `WorkingDir`, and `Labels`. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_exact_fields[0]` (L7084); `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_exact_fields[1]` (L7085); `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_exact_fields[2]` (L7086); `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_exact_fields[3]` (L7087); `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_exact_fields[4]` (L7088); `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_exact_fields[5]` (L7089) | `ENFORCED` |
| `OCI_CONFIG_USER` | `config.config.User` must be exactly `65532:65532`. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_values.user` (L7091) | `ENFORCED` |
| `OCI_CONFIG_ENTRYPOINT_EXACT_SINGLE_ELEMENT` | `config.config.Entrypoint` must be exactly the one-element array `["/opt/bgow/bin/entrypoint"]`. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_values.entrypoint_exact_single_element` (L7092) | `ENFORCED` |
| `OCI_CONFIG_CMD_EMPTY` | `config.config.Cmd` must be the exact empty array. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_values.cmd` (L7093) | `ENFORCED` |
| `OCI_CONFIG_WORKING_DIR` | `config.config.WorkingDir` must be exactly `/opt/bgow`. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_values.working_dir` (L7094) | `ENFORCED` |
| `OCI_CONFIG_ENV_EMPTY` | `config.config.Env` must be the exact empty array and carry no build secret or runtime configuration. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_values.env` (L7095) | `ENFORCED` |
| `OCI_CONFIG_LABEL_EXACT_FIELDS` | `config.config.Labels` must contain exactly the four listed labels. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_values.labels_exact_fields[0]` (L7097); `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_values.labels_exact_fields[1]` (L7098); `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_values.labels_exact_fields[2]` (L7099); `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_values.labels_exact_fields[3]` (L7100) | `ENFORCED` |
| `OCI_LABEL_REVISION_EQUALS_SOURCE_COMMIT` | `org.opencontainers.image.revision` must equal the exact release source commit. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_values.labels_values` (L7101) | `ENFORCED` |
| `OCI_LABEL_VERSION_EQUALS_RELEASE_VERSION` | `org.opencontainers.image.version` must equal the exact canonical release version. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_values.labels_values` (L7101) | `ENFORCED` |
| `OCI_LABEL_ARTIFACT_ID_EQUALS_ROW` | `bg.open-wallet.artifact-id` must equal the artifact-set row’s `artifact_id`. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_values.labels_values` (L7101) | `ENFORCED` |
| `OCI_LABEL_PROFILE_DIGEST_EQUALS_EMBEDDED_PROFILE` | `bg.open-wallet.active-local-profile-manifest-sha256` must equal the digest recomputed from the embedded profile bytes. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_object_values.labels_values` (L7101); `distribution.release_artifact_set.oci_artifact_byte_contract.verification_order[6]` (L7137) | `ENFORCED` |
| `OCI_CONFIG_ROOTFS_EXACT_FIELDS` | `config.rootfs` must contain exactly `type` and `diff_ids`. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_rootfs.type` (L7104); `distribution.release_artifact_set.oci_artifact_byte_contract.config_rootfs.diff_ids_cardinality_and_order` (L7105); `distribution.release_artifact_set.oci_artifact_byte_contract.config_rootfs.diff_id_formula` (L7106); `distribution.release_artifact_set.oci_artifact_byte_contract.config_rootfs.compressed_layer_processing` (L7107) | `ENFORCED` |
| `OCI_ROOTFS_TYPE_LAYERS` | `config.rootfs.type` must be exactly `layers`. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_rootfs.type` (L7104) | `ENFORCED` |
| `OCI_DIFF_ID_CARDINALITY_AND_ORDER` | There must be exactly one diff ID per manifest layer in descriptor order, with extra, missing, mismatched, or reordered values rejected. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_rootfs.diff_ids_cardinality_and_order` (L7105); `distribution.release_artifact_set.oci_artifact_byte_contract.config_rootfs.diff_id_mismatch_extra_missing_or_reordered` (L7108) | `ENFORCED` |
| `OCI_DIFF_ID_FORM` | Every diff ID must have the pinned `sha256:` lowercase-hex form. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_rootfs.diff_id_formula` (L7106) | `ENFORCED` |
| `OCI_DIFF_ID_RECOMPUTED_FROM_UNCOMPRESSED_BYTES` | Each diff ID must be recomputed as SHA-256 of the exact uncompressed layer tar stream and compared positionally. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_rootfs.diff_id_formula` (L7106); `distribution.release_artifact_set.oci_artifact_byte_contract.verification_order[5]` (L7136) | `ENFORCED` |
| `OCI_LAYER_DECOMPRESSION_MATCHES_MEDIA_TYPE` | Layer bytes must decompress once under the declared media type and invalid codec bytes must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_rootfs.compressed_layer_processing` (L7107) | `ENFORCED` |
| `OCI_CHANGESET_MANIFEST_ORDER` | Layer changesets must be applied in manifest descriptor order so later whiteouts and overwrites take precedence. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.semantics` (L7112) | `ENFORCED` |
| `OCI_LAYER_ABSOLUTE_PATH` | Empty or absolute layer entry paths must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.safe_paths` (L7113) | `ENFORCED` |
| `OCI_LAYER_BACKSLASH_OR_NUL_PATH` | Backslash- or NUL-bearing layer entry paths must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.safe_paths` (L7113) | `ENFORCED` |
| `OCI_LAYER_DOT_DOT_OR_ESCAPE_PATH` | A `..` component or layer path escaping the accumulated root must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.safe_paths` (L7113) | `ENFORCED` |
| `OCI_LAYER_PATH_UTF8` | Layer entry path header octets that are not valid UTF-8 must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.safe_paths` (L7113) | `ENFORCED` |
| `OCI_LAYER_WHITEOUT_SCOPE` | Only standard OCI whiteouts and opaque whiteouts may be honored, only within the root, and they must not materialize as files. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.whiteouts` (L7114) | `ENFORCED` |
| `OCI_LAYER_SAFE_ENTRY_TYPE` | Device, FIFO, socket, and hard-link layer entries must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.device_fifo_socket_setuid_setgid_or_world_writable_entry` (L7115) | `ENFORCED` |
| `OCI_LAYER_UNPRIVILEGED_MODE` | Setuid, setgid, or sticky mode bits on layer entries must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.device_fifo_socket_setuid_setgid_or_world_writable_entry` (L7115) | `ENFORCED` |
| `OCI_LAYER_WORLD_WRITABLE` | World-writable layer entries must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.device_fifo_socket_setuid_setgid_or_world_writable_entry` (L7115) | `ENFORCED` |
| `OCI_LAYER_DUPLICATE_PATH_WITHIN_LAYER` | Two entries resolving to the same path within one layer must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.duplicate_or_type_conflicting_path_within_layer` (L7118) | `ENFORCED` |
| `OCI_LAYER_NON_DIRECTORY_PARENT` | An entry whose applied ancestor is a non-directory must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.duplicate_or_type_conflicting_path_within_layer` (L7118) | `ENFORCED` |
| `OCI_LAYER_NON_DIRECTORY_REPLACES_PARENT` | A non-directory that would replace a path already parenting applied entries must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.duplicate_or_type_conflicting_path_within_layer` (L7118) | `ENFORCED` |
| `OCI_ENTRYPOINT_REGULAR_NON_SYMLINK_AT_CONFIG_PATH` | The final filesystem must contain a regular, non-symlink entry at the exact configured entrypoint path. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.entrypoint` (L7116) | `ENFORCED` |
| `OCI_ENTRYPOINT_ROOT_OWNED_MODE_0555` | The entrypoint must be owned by uid/gid zero and have mode exactly `0555`. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.entrypoint` (L7116) | `ENFORCED` |
| `OCI_EMBEDDED_PROFILE_REGULAR_NON_SYMLINK_AT_REQUIRED_PATH` | The final filesystem must contain a regular, non-symlink embedded profile at the exact required path. | `distribution.release_artifact_set.oci_artifact_byte_contract.required_embedded_profile_path` (L7109); `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.embedded_profile` (L7117) | `ENFORCED` |
| `OCI_EMBEDDED_PROFILE_ROOT_OWNED_MODE_0444` | The embedded profile must be owned by uid/gid zero and have mode exactly `0444`. | `distribution.release_artifact_set.oci_artifact_byte_contract.verified_layer_filesystem.embedded_profile` (L7117) | `ENFORCED` |
| `OCI_EMBEDDED_PROFILE_EXACT_BYTES` | Embedded profile content must be byte-identical to the active-local-profile-manifest JCS file. | `distribution.release_artifact_set.oci_artifact_byte_contract.embedded_profile_bytes` (L7110) | `ENFORCED` |
| `OCI_EMBEDDED_PROFILE_DIGEST` | The digest recomputed from embedded profile content must equal the release-manifest-bound digest. | `distribution.release_artifact_set.oci_artifact_byte_contract.embedded_profile_bytes` (L7110); `distribution.release_artifact_set.oci_artifact_byte_contract.verification_order[6]` (L7137) | `ENFORCED` |
| `OCI_COSIGN_DSSE_SIGNATURE` | The cosign DSSE signature must verify over the exact PAE input, and a forged or absent signature must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.verification_order[7]` (L7138) | `ENFORCED` |
| `OCI_COSIGN_SUBJECT_EQUALS_MANIFEST_DIGEST` | The in-toto subject must name this artifact ID and the digest derived from the exact manifest octets. | `distribution.release_artifact_set.oci_artifact_byte_contract.verification_order[7]` (L7138) | `ENFORCED` |
| `ARCHIVE_PATH_ABSOLUTE_BACKSLASH_OR_NUL` | An absolute, backslash-bearing, or NUL-bearing IPA or simulator entry path must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.safe_archive_paths` (L6986); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.safe_archive_paths` (L7033) | `ENFORCED` |
| `ARCHIVE_PATH_NFC` | An archive entry path that is not UTF-8 NFC normalized must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.path_encoding` (L7019); `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.safe_archive_paths` (L6986); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.safe_archive_paths` (L7033) | `ENFORCED` |
| `ARCHIVE_PATH_TRAVERSAL_COMPONENT` | A `.` or `..` archive path component must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.safe_archive_paths` (L6986); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.safe_archive_paths` (L7033) | `ENFORCED` |
| `ARCHIVE_DUPLICATE_PATH` | Two archive entries resolving to the same path must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.safe_archive_paths` (L6986); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.safe_archive_paths` (L7033) | `ENFORCED` |
| `ARCHIVE_CASE_COLLIDING_PATH` | Two archive paths differing only by case must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.safe_archive_paths` (L6986); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.safe_archive_paths` (L7033) | `ENFORCED` |
| `ARCHIVE_CONTAINMENT_BY_RESOLVED_COMPONENTS` | Archive containment must be decided by resolved path components rather than string prefix. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.symlink_rule` (L7002); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.root_entry` (L7018); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.symlink_rule` (L7048) | `ENFORCED` |
| `ARCHIVE_SYMLINK_RELATIVE_TARGET` | Absolute or NUL-bearing archive symlink targets must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.symlink_rule` (L7002); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.symlink_rule` (L7048) | `ENFORCED` |
| `ARCHIVE_SYMLINK_WITHIN_ROOT` | A symlink resolving outside the sole IPA app or simulator root must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.symlink_rule` (L7002); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.symlink_rule` (L7048) | `ENFORCED` |
| `ARCHIVE_SYMLINK_CYCLE` | A symlink graph cycle, including one mediated through a linked path component, must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.symlink_rule` (L7048) | `ENFORCED` |
| `ARCHIVE_SAFETY_FROM_PARSED_OCTETS` | Archive safety must be derived from stored octets without extraction and without trusting a caller-supplied entry list. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.post_digest_verification_order[0]` (L7005); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.post_digest_verification_order[0]` (L7051) | `DISCHARGED_BY_CONSTRUCTION` — interface-shape assertion: `validate_ipa_archive(raw: bytes)` and `validate_simulator_tar_archive(raw: bytes)` accept only stored octets, build their own entry tables, and expose no entry-list, extracted-tree, or filesystem-path parameter. |
| `IPA_SINGLE_PAYLOAD_APP_BUNDLE` | An IPA must contain exactly one `Payload/*.app` bundle and every entry must resolve at or below it. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.required_payload_app_cardinality` (L6985) | `ENFORCED` |
| `ZIP_METHOD_ALLOWLIST` | An IPA ZIP method other than STORED (0) or DEFLATE (8) must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.zip_methods_allowed[0]` (L6997); `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.zip_methods_allowed[1]` (L6998) | `ENFORCED` |
| `ZIP64_PROHIBITED` | ZIP64 sentinel counts, sizes, or offsets must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.zip64_encryption_multidisk_or_overlapping_entry_ranges` (L6999) | `ENFORCED` |
| `ZIP_ENCRYPTION_PROHIBITED` | An encrypted IPA ZIP entry must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.zip64_encryption_multidisk_or_overlapping_entry_ranges` (L6999) | `ENFORCED` |
| `ZIP_MULTIDISK_PROHIBITED` | Multi-disk or split-directory IPA ZIP structure must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.zip64_encryption_multidisk_or_overlapping_entry_ranges` (L6999) | `ENFORCED` |
| `ZIP_OVERLAPPING_ENTRY_RANGES` | Repeated local offsets or entry extents overlapping another record or the central directory must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.zip64_encryption_multidisk_or_overlapping_entry_ranges` (L6999) | `ENFORCED` |
| `ZIP_LOCAL_CENTRAL_HEADER_IDENTITY` | Local and central header name, flags, method, CRC, sizes, and offset must be consistent for every entry. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.data_descriptor_rule` (L7000) | `ENFORCED` |
| `ZIP_DATA_DESCRIPTOR_CONSISTENCY` | A data descriptor is admissible only when its CRC, sizes, and local placeholders match the central row exactly. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.data_descriptor_rule` (L7000) | `ENFORCED` |
| `ZIP_NO_PREPENDED_OR_TRAILING_BYTES` | Octets before the first local header or after the ZIP end record must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.prepended_or_trailing_nonzip_bytes` (L7001) | `ENFORCED` |
| `USTAR_MAGIC_AND_VERSION` | Every simulator header must carry POSIX ustar magic `ustar\0` and version `00`. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.stored_format` (L7016) | `ENFORCED` |
| `USTAR_TYPEFLAG_ALLOWLIST` | Unsupported typeflags, including PAX, GNU long-name, and sparse extensions, must reject at parse time. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.stored_format` (L7016); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.duplicate_header_trailing_garbage_sparse_or_concatenated_archive` (L7047) | `ENFORCED` |
| `USTAR_BLOCK_ALIGNMENT` | Stored ustar bytes must be a whole multiple of 512 octets. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.archive_termination` (L7046) | `ENFORCED` |
| `USTAR_HEADER_CHECKSUM` | Each header checksum must equal the checksum recomputed with its checksum field treated as spaces. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.header_normalization` (L7021) | `ENFORCED` |
| `USTAR_ASCII_OCTAL_NUMERIC_FIELD` | A numeric header field containing a non-octal ASCII octet must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.ustar_numeric_field_encoding` (L7045) | `ENFORCED` |
| `USTAR_BASE256_NUMERIC_FIELD` | A numeric header field using base-256 encoding must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.ustar_numeric_field_encoding` (L7045) | `ENFORCED` |
| `USTAR_NUMERIC_FIELD_PADDING_AND_TERMINATOR` | A numeric field not zero-padded with a standard NUL/space terminator must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.ustar_numeric_field_encoding` (L7045) | `OUTSTANDING` — `archives.py:819` strips NUL/space suffixes and leading spaces, so non-standard padding is accepted. |
| `USTAR_HEADER_FIELD_UTF8` | Name, prefix, link-target, uname, and gname fields must decode as UTF-8. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.path_encoding` (L7019) | `ENFORCED` |
| `USTAR_NAME_PREFIX_SPLIT` | A long path must use the unique longest valid slash split satisfying the prefix, name, and total-path byte limits. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.ustar_name_field_utf8_maximum_bytes` (L7038); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.ustar_prefix_field_utf8_maximum_bytes` (L7039); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.ustar_path_split` (L7040); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.path_utf8_maximum_bytes` (L7041) | `OUTSTANDING` — `_require_ustar_split` proves that some reconstructed-path split exists but does not prove that the stored prefix/name fields use the unique longest valid split. |
| `USTAR_PAYLOAD_WITHIN_ARCHIVE_BOUNDS` | An entry whose declared payload or padded extent exceeds the stored archive must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.duplicate_header_trailing_garbage_sparse_or_concatenated_archive` (L7047) | `ENFORCED` |
| `USTAR_ZERO_PADDING_AFTER_PAYLOAD` | Nonzero octets in the 512-block padding following an entry payload must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.duplicate_header_trailing_garbage_sparse_or_concatenated_archive` (L7047) | `ENFORCED` |
| `USTAR_NO_HEADER_AFTER_ZERO_BLOCK` | A nonzero header after a zero block must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.duplicate_header_trailing_garbage_sparse_or_concatenated_archive` (L7047) | `ENFORCED` |
| `USTAR_TERMINATION_TWO_ZERO_BLOCKS` | The simulator archive must end with exactly two 512-octet zero blocks immediately after the last entry. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.archive_termination` (L7046) | `ENFORCED` |
| `USTAR_NO_TRAILING_OCTETS` | Any simulator octet after its two-block terminator, and any nonzero octet after another parsed ustar terminator, must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.archive_termination` (L7046) | `ENFORCED` |
| `SIMULATOR_ROOT_ENTRY_FIRST` | The first simulator entry must be exactly `bg-open-wallet-synthetic.app/`. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.root_entry` (L7018) | `ENFORCED` |
| `SIMULATOR_ENTRY_UNDER_ROOT` | Every simulator entry must resolve at or below the pinned root entry. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.root_entry` (L7018) | `ENFORCED` |
| `SIMULATOR_ENTRY_ORDER_ASCENDING` | Simulator entries must be strictly ascending by UTF-8 path octets. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.entry_order` (L7020) | `ENFORCED` |
| `SIMULATOR_PARENT_DIRECTORY_BEFORE_CHILD` | A simulator child must not appear before its parent directory entry. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.entry_order` (L7020) | `ENFORCED` |
| `SIMULATOR_HEADER_NORMALIZATION` | Every simulator entry must have uid, gid, and mtime zero and empty uname and gname. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.header_normalization` (L7021) | `ENFORCED` |
| `SIMULATOR_DIRECTORY_MODE_0755` | A simulator directory mode other than `0755` must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.mode_normalization` (L7022) | `ENFORCED` |
| `SIMULATOR_SYMLINK_MODE_0777` | A simulator symlink mode other than `0777` must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.mode_normalization` (L7022) | `ENFORCED` |
| `SIMULATOR_REGULAR_MODE_0755_OR_0644` | A simulator regular file must be `0755` iff it is Mach-O or Info.plist-declared executable, and otherwise `0644`. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.mode_normalization` (L7022) | `OUTSTANDING` — the declared-executable discriminator is unreachable, so the iff rule is not decided. |
| `SIMULATOR_ENTRY_TYPE_ALLOWLIST` | Only directory, regular-file, and symbolic-link entries are admissible; all five named prohibited types must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.allowed_entry_types[0]` (L7024); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.allowed_entry_types[1]` (L7025); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.allowed_entry_types[2]` (L7026); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.prohibited_entry_types[0]` (L7028); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.prohibited_entry_types[1]` (L7029); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.prohibited_entry_types[2]` (L7030); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.prohibited_entry_types[3]` (L7031); `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.prohibited_entry_types[4]` (L7032) | `ENFORCED` |
| `IPA_STORED_FILE_MAXIMUM_BYTES` | Stored IPA bytes above 536,870,912 octets must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.stored_file_maximum_bytes` (L6987) | `ENFORCED` |
| `IPA_ENTRY_COUNT_MAXIMUM` | An IPA with more than 100,000 entries must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.entry_count_maximum` (L6988) | `ENFORCED` |
| `IPA_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES` | IPA total uncompressed bytes above 2,147,483,648 must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.uncompressed_total_maximum_bytes` (L6989) | `ENFORCED` |
| `IPA_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES` | An IPA entry above 536,870,912 uncompressed bytes must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.uncompressed_single_entry_maximum_bytes` (L6990) | `ENFORCED` |
| `IPA_COMPRESSION_RATIO_MAXIMUM` | An IPA entry whose uncompressed-to-compressed ratio exceeds 100 must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.compression_ratio_maximum` (L6991) | `ENFORCED` |
| `IPA_PATH_UTF8_MAXIMUM_BYTES` | An IPA path above 1,024 UTF-8 octets must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.path_utf8_maximum_bytes` (L6992) | `ENFORCED` |
| `IPA_PATH_COMPONENT_UTF8_MAXIMUM_BYTES` | An IPA path component above 255 UTF-8 octets must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.path_component_utf8_maximum_bytes` (L6993) | `ENFORCED` |
| `IPA_PATH_DEPTH_MAXIMUM` | An IPA path deeper than 64 resolved components must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.path_depth_maximum` (L6994) | `ENFORCED` |
| `IPA_SYMLINK_CHAIN_DEPTH_MAXIMUM` | An IPA symlink chain deeper than 16 links must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.symlink_chain_depth_maximum` (L6995) | `ENFORCED` |
| `SIMULATOR_STORED_FILE_MAXIMUM_BYTES` | Stored simulator tar bytes above 1,073,741,824 octets must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.stored_file_maximum_bytes` (L7034) | `ENFORCED` |
| `SIMULATOR_ENTRY_COUNT_MAXIMUM` | A simulator tar with more than 100,000 entries must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.entry_count_maximum` (L7035) | `ENFORCED` |
| `SIMULATOR_UNCOMPRESSED_TOTAL_MAXIMUM_BYTES` | Simulator total uncompressed bytes above 1,073,741,824 must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.uncompressed_total_maximum_bytes` (L7036) | `ENFORCED` |
| `SIMULATOR_UNCOMPRESSED_SINGLE_ENTRY_MAXIMUM_BYTES` | A simulator entry above 536,870,912 uncompressed bytes must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.uncompressed_single_entry_maximum_bytes` (L7037) | `ENFORCED` |
| `SIMULATOR_PATH_COMPONENT_UTF8_MAXIMUM_BYTES` | A simulator path component above 100 UTF-8 octets must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.path_component_utf8_maximum_bytes` (L7042) | `ENFORCED` |
| `SIMULATOR_PATH_DEPTH_MAXIMUM` | A simulator path deeper than 64 resolved components must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.path_depth_maximum` (L7043) | `ENFORCED` |
| `SIMULATOR_SYMLINK_CHAIN_DEPTH_MAXIMUM` | A simulator symlink chain deeper than 16 links must reject. | `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.symlink_chain_depth_maximum` (L7044) | `ENFORCED` |
| `OCI_MANIFEST_MAXIMUM_BYTES` | Stored image-manifest bytes above 4,194,304 octets must reject before JSON admission. | `distribution.release_artifact_set.oci_artifact_byte_contract.manifest_maximum_bytes` (L7067) | `ENFORCED` |
| `OCI_CONFIG_MAXIMUM_BYTES` | OCI config bytes or a config descriptor size above 16,777,216 octets must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.config_maximum_bytes` (L7070) | `ENFORCED` |
| `OCI_LAYER_DESCRIPTOR_CARDINALITY_MAXIMUM` | More than 128 OCI layer descriptors must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.layer_descriptor_cardinality_maximum` (L7119) | `ENFORCED` |
| `OCI_LAYER_MAXIMUM_COMPRESSED_BYTES` | A compressed OCI layer above 2,147,483,648 octets must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.layer_maximum_compressed_bytes` (L7120) | `ENFORCED` |
| `OCI_CLOSURE_MAXIMUM_COMPRESSED_BYTES` | A compressed OCI layer closure above 8,589,934,592 octets must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.closure_maximum_compressed_bytes` (L7121) | `ENFORCED` |
| `OCI_CLOSURE_MAXIMUM_UNCOMPRESSED_BYTES` | An uncompressed OCI layer closure above 17,179,869,184 octets must reject. | `distribution.release_artifact_set.oci_artifact_byte_contract.closure_maximum_uncompressed_bytes` (L7122) | `ENFORCED` |

## Part 2 — Excluded profile units

| Exact profile key path | Line | Exclusion reason |
|---|---:|---|
| `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.artifact_id` | L6981 | Routing or selector literal: selects the physical-iOS row; it is not an archive decision rule. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.filename_suffix` | L6982 | Routing or selector literal: selects the `.ipa` handler; it is not a byte-validation rule. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.stored_format` | L6983 | Routing or selector literal: names the producer format handled by the physical-iOS lane rather than an independently decidable archive clause. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.digest_scope` | L6984 | Routing or selector literal: names which stored octets the surrounding artifact digest binds; the digest rule lives outside this archive subtable’s validator decisions. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.artifact_id` | L7014 | Routing or selector literal: selects the simulator row; it is not an archive decision rule. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.filename_suffix` | L7015 | Routing or selector literal: selects the `.app.tar` handler; it is not a byte-validation rule. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.digest_scope` | L7017 | Routing or selector literal: names the octets bound by the surrounding artifact digest rather than a separate tar decision. |
| `distribution.release_artifact_set.oci_artifact_byte_contract.applies_to_artifact_id_prefix` | L7058 | Routing or selector literal: selects OCI artifact rows by prefix; it is not an OCI byte rule. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.install_input` | L7003 | Out-of-gate runtime step: the exact exported IPA and qualified macOS/device lane are absent; `BGOW-001.49` produces them. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.post_digest_verification_order[1]` | L7006 | Out-of-gate runtime step: safe extraction in a fresh directory requires the physical Apple lane produced by `BGOW-001.49`. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.post_digest_verification_order[2]` | L7007 | Out-of-gate runtime step: signed release-manifest bundle identity, version, build, and executable inputs are produced and exercised by `BGOW-001.49`. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.post_digest_verification_order[3]` | L7008 | Out-of-gate runtime step: the Apple chain and accepted qualification lock are produced by `BGOW-001.49`. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.post_digest_verification_order[4]` | L7009 | Out-of-gate runtime step: team, provisioning, device-scope, and entitlement inputs are produced by `BGOW-001.49`. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.post_digest_verification_order[5]` | L7010 | Out-of-gate runtime step: strict codesign execution for the app and nested code objects belongs to the Apple lane produced by `BGOW-001.49`. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.post_digest_verification_order[6]` | L7011 | Out-of-gate runtime step: the qualified runner and physical device are produced by `BGOW-001.49`. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.extraction` | L7049 | Out-of-gate runtime step: extraction and atomic installation-tree handoff are executed by the iOS lane produced by `BGOW-001.49`. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.post_digest_verification_order[1]` | L7052 | Out-of-gate runtime step: bounded, no-link-following extraction is executed by `BGOW-001.49`. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.post_digest_verification_order[2]` | L7053 | Out-of-gate runtime step: comparison against the extracted filesystem tree requires the materialized simulator app from `BGOW-001.49`. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.post_digest_verification_order[3]` | L7054 | Out-of-gate runtime step: bundle identity, executable, architecture, and entitlement inspection is produced by `BGOW-001.49`. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.post_digest_verification_order[4]` | L7055 | Out-of-gate runtime step: the simulator runtime and exact verified app root are produced by `BGOW-001.49`. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.physical.wrong_structure_limit_header_identity_signature_profile_entitlement_or_extracted_tree` | L7012 | Reject disposition already implied by each rule to which this aggregate disposition attaches; it adds no independent decision. |
| `distribution.release_artifact_set.ios_artifact_byte_contracts.simulator.wrong_header_path_link_mode_tree_bundle_architecture_or_entitlement` | L7056 | Reject disposition already implied by its attached rules; `DELETE_PARTIAL_BYTES` is the rejection cleanup disposition, not another validation property. |
| `distribution.release_artifact_set.oci_artifact_byte_contract.missing_blob_wrong_digest_size_media_signature_or_external_reference` | L7140 | Reject disposition already implied by its attached rules; `DELETE_PARTIAL_CLOSURE` is the rejection cleanup disposition, not another validation property. |
| `distribution.release_artifact_set.oci_artifact_byte_contract.verification_order[0]` | L7131 | Duplicate of `OCI_ARTIFACT_DIGEST_FROM_MANIFEST_BYTES`, `OCI_MANIFEST_MAXIMUM_BYTES`, and descriptor pre-use checks already classified in Part 1. |
| `distribution.release_artifact_set.oci_artifact_byte_contract.verification_order[1]` | L7132 | Duplicate of the manifest schema, exact-member, schema-version, and media-type rows already classified in Part 1. |
| `distribution.release_artifact_set.oci_artifact_byte_contract.verification_order[2]` | L7133 | Duplicate of digest-only resolution, exact closure, descriptor size/digest, and layer-bound rows already classified in Part 1. |
| `distribution.release_artifact_set.oci_artifact_byte_contract.verification_order[4]` | L7135 | Duplicate of the config schema, platform, rootfs, runtime-field, and label rows already classified in Part 1. |

## Part 3 — Notes

### Rows moved out of the enumeration

| Former item | Identifier | Reason moved |
|---:|---|---|
| 12 | `OCI_LAYER_LIST_NONEMPTY` | L7105 pins one diff ID per manifest layer in descriptor order; it does not say that the manifest layer list is nonempty. The candidate check and its regression remain, but this row has no profile pin in the two subtables. |
| 36 | `OCI_DIFF_ID_UNIQUE` | L7108 names mismatch, extra, missing, and reordered diff IDs; it does not name repetition or uniqueness. The candidate check and its regression remain, but the stated row is not pinned by that line. |
| 101 | `APK_METHOD_ALLOWLIST` | No profile line pins an APK byte contract: the profile has only `ios_artifact_byte_contracts` and `oci_artifact_byte_contract`. The candidate enforcement and regression remain. |
| 102 | `APK_SYMLINK_PROHIBITION` | No profile line pins an APK byte contract for the same reason. The candidate enforcement and regression remain. |

### Genuinely ambiguous status readings

- `OCI_DESCRIPTOR_EXACT_FIELDS` is `OUTSTANDING` under the row’s literal exact-set wording because `scripts/release/oci.py:391–395` permits `annotations`. A narrower reading of L7128 pins only rejection of `urls`, inline `data`, and other foreign or non-digest references; under that reading the candidate enforces the profile literal, but the retained row overstates it. The table uses the stated rule, not the narrower repair-by-interpretation.

- `OCI_EMBEDDED_PROFILE_EXACT_BYTES` is `ENFORCED` on the actual strict publication and signed-closure paths, which supply `active_local_profile_manifest_bytes` and compare exact content. The standalone `validate_image_closure` API makes those expected bytes optional and can decide only the digest when they are omitted; if that standalone API is itself considered an admission gate, the status would instead be `OUTSTANDING`.

### Status-affecting code defects

- `USTAR_NUMERIC_FIELD_PADDING_AND_TERMINATOR` is `OUTSTANDING`. At `scripts/release/archives.py:819`, `field.rstrip(b"\0 ").lstrip(b" ")` normalizes away the very padding and terminator spellings that the L7045 clause requires the validator to distinguish. This is not `DISCHARGED_BY_CONSTRUCTION`: malformed fixed-width numeric field octets are expressible at the raw-byte interface and are currently admitted.

- `SIMULATOR_REGULAR_MODE_0755_OR_0644` is `OUTSTANDING`. At `scripts/release/archives.py:856`, `_require_mode` reads `row.get("executable")`, but `executable` is absent from `TAR_ENTRY_FIELDS` and simulator policy rows are built through `require_exact_fields`; the `IFF_MACH_O_OR_INFO_PLIST_DECLARED_EXECUTABLE` half of L7022 is therefore dead code. This is not `DISCHARGED_BY_CONSTRUCTION`: raw tar entries can express the violating mode/content relationship, but the validator lacks the deciding input derived from Mach-O or Info.plist content.

**Accounting:** the subtables contain **144 pinnable units**; Part 1 contains **120 rows** representing **117 distinct units** because the reconciled enumeration has a net three extra rule-splits over compound pins, and Part 2 contains **27 entries**. The unit reconciliation is `117 + 27 = 144`, with every unit assigned to exactly one part.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 16
Worker branch: codex/bgow-001-04-attempt-16
Verification commands: python3 -m unittest discover -s scripts/build -p 'test_*.py' && make verify && git diff --check

Attempt 15 (candidate 5a79cb208a6572e9cf3aa25d4b7e22c7de8bf65b) was reviewed by five lenses including an INDEPENDENT re-sweep, with adversarial refutation. Fourteen findings refuted, twenty-four survived, five blocking of which three fail a criterion. Declared discovery 268 tests OK; lane exit 0 with reproducibility; one non-merge commit on the base; ten tests added, none removed.

SIX CRITERIA DISCHARGED: AC#3, AC#4, AC#5, AC#6, AC#7 and AC#8, each with a specific reason recorded by a reviewer who reproduced it. The reviewer also explicitly DECLINED to inflate about fifteen further observations into criterion failures - the ZIP data-descriptor and multi-disk clauses, the four _safe_path bound clauses, the entrypoint presence precondition which fails closed, rootfs diff_id cardinality, the validate_image_config_semantics duplication, the dead CONFIG_PROHIBITED_TOP_LEVEL loop, the two dead TERMINAL_KINDS members, _validate_role_bytes, _validate_generated_evidence_schema, three coarse split targets, the Q2 meta-test naming proxy and the NX module table. Those are coverage debt under criteria that require enforcement to be present, not deletion-proofed. They must not drive this pass.

THE SWEEP WAS HONEST BUT INCOMPLETE, and the incompleteness is the method rather than the effort. The independent re-sweep paired 205 of 211 sites and found NO site the worker called red that is actually green. But the enumeration was closed over top-level raise statements and call sites, not over clauses INSIDE the helpers those call sites reach: parse_ustar is called from validate_layer_archive and validate_simulator_tar_archive, both call sites are red, so the region was marked closed while four distinct rules living inside the helper were never individually enumerated. The re-sweep counted 252 sites against the worker 211. Both criterion-failing AC#1 findings are exactly there. Enumerate clauses inside helpers, not only call sites.

Also noted: the three retained sweep reports are not committed under any declared path and their control reads 267 tests against a 268-test candidate, so the 211/98/113 tally is worker narrative describing a pre-repair tree rather than candidate evidence. If sweep evidence is to be carried, it must be committed and match the candidate.

R1 BLOCKING, AC#2, and the fix is one line that the reviewer has already verified. evidence.py:217 registers schema_kinds[source.lower()] = source - the UN-normalised kind - while the source label is normalised at :183-187, and the _sha256 branch at :191-194 continues past the DIGEST_TARGETS fragment rule that would have resolved the member to the merged node. So one object still has two node identities, one hop from the pair Q3 fixed. Three reverse digest members added to the real mobile-static-assessment-result-v1.schema.json are ADMITTED: platform_qualification_result_android_sha256, platform_qualification_result_ios_sha256 and platform_qualification_result_android_digest, each yielding 23 edges with no raise, while paired controls in the same run correctly reject with cycle through MOBILE_STATIC_ASSESSMENT_RESULT to PLATFORM_QUALIFICATION_RESULT. Change: normalise the value returned from schema_kinds exactly as the source label is normalised. The reviewer control shows this leaves the pristine 22-edge graph byte-identical and converts all three admissions to the cycle rejection. Add a regression that fails when that normalisation is removed - the existing assertIn survives a full revert of the Q3 fix and must not be relied on.

R2 BLOCKING, AC#1. archives.py:809-817, _tar_octal, is an entire profile-pinned rule with zero deciding regression: ustar_numeric_field_encoding ASCII_OCTAL_ZERO_PADDED_WITH_STANDARD_TERMINATOR_NO_BASE256. The base-256 clause alone, the octal clause alone, and the whole rule replaced by a permissive parser each leave the declared discovery at 268 OK. It parses mode, uid, gid, size, mtime and checksum for every simulator and every OCI layer entry, and deleting it silently defeats header_normalization, which is decided. Add AC1_DELETION_PROOFS rows for both clauses with negatives carrying a base-256 field and a non-octal field.

R3 BLOCKING, AC#1. archives.py:740-744, the typeflag allowlist inside parse_ustar, has zero regression. Deleting it admits a five-entry OCI layer whose last member has type=None, because oci._require_safe_entry_type at oci.py:626-636 is a denylist rather than an allowlist. On the simulator path only the neighbouring TAR_ALLOWED_ENTRY_TYPES clause fires, which is exactly the crediting AC#1 last sentence refuses. Extract the allowlist into its own private helper and add an AC1_DELETION_PROOFS row whose negative is an OCI layer carrying an unsupported typeflag.

GRANULARITY IS NOT OPEN TO INTERPRETATION HERE. The candidate own AC1_DELETION_PROOFS already gives separate rows to OCI_LAYER_ABSOLUTE_PATH and OCI_LAYER_BACKSLASH_OR_NUL_PATH - two spellings of one profile literal, two rows. At that granularity the typeflag allowlist and the numeric-field encoding each plainly require a row.

MANAGER NOTE ON WHY THIS TOOK SIXTEEN ATTEMPTS. AC#1 last sentence, which I wrote, says each named property has a regression that fails when its own enforcement is deleted. AC#1 names properties in broad phrases covering dozens of individual enforcements, so the criterion cost scales with the number of enforcement sites in the code - the sweep measured 211, the re-sweep 252 - rather than with a bounded list of canonical obligations. Attempts 10 to 14 each closed exactly what the previous review named. Attempt 15 changed the acceptance test to the sweep itself and closed sixteen sites in one pass. This attempt closes the two the sweep method missed and the one real code defect. If a further review finds more AC#1-named sites undecided, the clause itself needs bounding to the properties AC#1 enumerates by name, and that is an owner decision rather than another attempt.
<!-- SECTION:NOTES:END -->
