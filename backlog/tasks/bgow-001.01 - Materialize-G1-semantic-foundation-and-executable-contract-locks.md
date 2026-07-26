---
id: BGOW-001.01
title: Materialize G1 semantic foundation and executable contract locks
status: In Progress
assignee:
  - '@codex-manager'
created_date: '2026-07-22 08:57'
updated_date: '2026-07-26 20:24'
labels:
  - foundation
  - implementation
  - security
  - controlled-change
milestone: m-0
dependencies: []
references:
  - baseline/README.md
  - baseline/change-watch.md
  - baseline/conformance-profile.md
  - baseline/eu-digital-identity-wallet-repositories.json
  - baseline/exceptions.md
  - baseline/legal-sources.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/README.md
  - docs/architecture/README.md
  - docs/architecture/adr/ADR-001.md
  - docs/architecture/adr/ADR-002.md
  - docs/architecture/adr/README.md
  - docs/architecture/capabilities.md
  - docs/architecture/capability-crosswalk.md
  - docs/architecture/data-and-events.md
  - docs/architecture/deployment.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/qes.md
  - docs/architecture/qtsp.md
  - docs/architecture/release-profiles.md
  - docs/architecture/security-and-privacy.md
  - docs/architecture/transparency.md
  - docs/audits/README.md
  - docs/audits/repository-audit-2026-07-20.md
  - docs/audits/upstream-source-audit-2026-07-20.md
  - docs/compliance/README.md
  - docs/compliance/gap-assessment.md
  - docs/components/README.md
  - docs/components/adp-idproof.md
  - docs/components/adp-incident-notif.md
  - docs/components/adp-match.md
  - docs/components/adp-notif.md
  - docs/components/adp-provider-notif.md
  - docs/components/adp-qtsp.md
  - docs/components/adp-reg.md
  - docs/components/adp-rp-access-ca.md
  - docs/components/adp-rp-regcert-ca.md
  - docs/components/adp-sca.md
  - docs/components/adp-support.md
  - docs/components/app-and.md
  - docs/components/app-ios.md
  - docs/components/app-selfcare.md
  - docs/components/app-verifier.md
  - docs/components/ops-evidence.md
  - docs/components/ops-iam.md
  - docs/components/ops-keys.md
  - docs/components/ops-obs.md
  - docs/components/ops-platform.md
  - docs/components/pkg-contracts.md
  - docs/components/pkg-policy.md
  - docs/components/pkg-rp-sdk.md
  - docs/components/pkg-testkit.md
  - docs/components/svc-attest.md
  - docs/components/svc-catalog.md
  - docs/components/svc-incident.md
  - docs/components/svc-pid.md
  - docs/components/svc-preg.md
  - docs/components/svc-rpreg.md
  - docs/components/svc-status.md
  - docs/components/svc-tlog.md
  - docs/components/svc-trust.md
  - docs/components/svc-val.md
  - docs/components/svc-verifier.md
  - docs/components/svc-wit.md
  - docs/components/svc-wp.md
  - docs/components/svc-wus.md
  - docs/delivery/README.md
  - docs/delivery/onboarding-implementation-plan.md
  - docs/delivery/operations.md
  - docs/delivery/qtsp-implementation-plan.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/drafts/README.md
  - docs/drafts/agent-implementation-and-automation-plan.md
  - docs/drafts/backend-tee-attestation.md
  - docs/drafts/development-environment-and-agent-isolation.md
  - docs/drafts/signing-architecture-and-certification.md
  - docs/drafts/web3-smart-account-recovery.md
  - docs/drafts/zkp-presentation-architecture.md
  - docs/evidence/README.md
  - docs/evidence/traceability.csv
  - docs/foundation/README.md
  - docs/foundation/baseline.md
  - docs/foundation/glossary.md
  - docs/governance/README.md
  - docs/governance/decision-register.md
  - docs/governance/decisions/DEC-002.md
  - docs/governance/decisions/DEC-003.md
  - docs/governance/decisions/DEC-004.md
  - docs/governance/decisions/DEC-005.md
  - docs/governance/decisions/DEC-006.md
  - docs/governance/decisions/DEC-007.md
  - docs/governance/decisions/DEC-008.md
  - docs/governance/decisions/DEC-009.md
  - docs/governance/decisions/DEC-010.md
  - docs/governance/decisions/DEC-014.md
  - docs/governance/decisions/DEC-015.md
  - docs/governance/decisions/DEC-017.md
  - docs/governance/decisions/DEC-021.md
  - docs/governance/decisions/DEC-023.md
  - docs/governance/decisions/DEC-028.md
  - docs/governance/decisions/DEC-029.md
  - docs/governance/risks.md
  - docs/integrations/README.md
  - docs/integrations/ext-attest-issuer.md
  - docs/integrations/ext-auth-source.md
  - docs/integrations/ext-cab-supervisor.md
  - docs/integrations/ext-ciras-spoc.md
  - docs/integrations/ext-device.md
  - docs/integrations/ext-distribution.md
  - docs/integrations/ext-dpa.md
  - docs/integrations/ext-eu-trust.md
  - docs/integrations/ext-eudi-wallet.md
  - docs/integrations/ext-hsm-kms.md
  - docs/integrations/ext-idproof.md
  - docs/integrations/ext-notify.md
  - docs/integrations/ext-payment.md
  - docs/integrations/ext-qtsp.md
  - docs/integrations/ext-rp-access-ca.md
  - docs/integrations/ext-rp-regcert-ca.md
  - docs/integrations/ext-rp.md
  - docs/integrations/ext-support.md
  - docs/integrations/ext-ts11.md
  - docs/integrations/ext-ts2.md
  - docs/requirements/README.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/incidents.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
  - docs/upstream/README.md
modified_files:
  - packages/contracts
  - packages/policy-model
  - packages/testkit/control-plans
  - packages/testkit/onboarding/manifests
  - packages/testkit/onboarding/reference-traces
  - scripts/contracts
  - scripts/build/verify_lock.py
  - scripts/build/component_registry.py
  - scripts/build/toolchains.lock.json
  - scripts/build/container-entrypoint.sh
  - automation/backlog_state.py
  - automation/verify_candidate.py
  - automation/tests/test_candidate.py
parent_task_id: BGOW-001
type: task
ordinal: 2000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-00
Foundation gate: G1
Blocking decisions: none

Outcome: derive versioned executable schemas, policy models, source/profile locks, contract-readiness rows, control-plan entries and deterministic reference traces from the immutable current canonical snapshot.
requirement_ids: WAL-001–WAL-036; SRV-001–SRV-033; INC-001–INC-007; GOV-001–GOV-004; DAT-001–DAT-003; SEC-001; SUP-001; OPS-001
control_ids: DAT-001-C01–C08; DAT-002-C01–C05; DAT-003-C01–C05; OPS-001-C01–C02; SEC-001-C01–C02; SRV-001-C01; SRV-010-C01–C06; SRV-012-C01–C04; SRV-021-C01–C08; SRV-022-C01–C07; SRV-023-C01–C02; SRV-024-C01–C04; SRV-025-C01–C03; SRV-026-C01–C04; SRV-027-C01–C03; SRV-028-C01–C03; SRV-029-C01–C05; SRV-030-C01–C05; SRV-031-C01–C05; SRV-032-C01–C04; SRV-033-C01–C05; WAL-001-C01; WAL-005-C01–C03; WAL-006-C01–C03; WAL-007-C01–C02; WAL-009-C01–C03; WAL-013-C01–C03; WAL-017-C01–C02; WAL-024-C01–C02; WAL-028-C01–C04; WAL-029-C01–C03; WAL-030-C01–C04; WAL-031-C01–C03; WAL-032-C01–C06; WAL-033-C01–C03; WAL-034-C01–C04; WAL-035-C01–C04; WAL-036-C01–C05
acceptance_ids: ACC-001–ACC-070
contract_ids: CTR-001–CTR-044
capability_ids: CAP-001–CAP-057
component_ids: ADP-IDPROOF, ADP-INCIDENT-NOTIF, ADP-MATCH, ADP-NOTIF, ADP-PROVIDER-NOTIF, ADP-QTSP, ADP-REG, ADP-RP-ACCESS-CA, ADP-RP-REGCERT-CA, ADP-SCA, ADP-SUPPORT, APP-AND, APP-IOS, APP-SELFCARE, APP-VERIFIER, OPS-EVIDENCE, OPS-IAM, OPS-KEYS, OPS-OBS, OPS-PLATFORM, PKG-CONTRACTS, PKG-POLICY, PKG-RP-SDK, PKG-TESTKIT, SVC-ATTEST, SVC-CATALOG, SVC-INCIDENT, SVC-PID, SVC-PREG, SVC-RPREG, SVC-STATUS, SVC-TLOG, SVC-TRUST, SVC-VAL, SVC-VERIFIER, SVC-WIT, SVC-WP, SVC-WUS
integration_ids: EXT-ATTEST-ISSUER, EXT-AUTH-SOURCE, EXT-CAB-SUPERVISOR, EXT-CIRAS-SPOC, EXT-DEVICE, EXT-DISTRIBUTION, EXT-DPA, EXT-EU-TRUST, EXT-EUDI-WALLET, EXT-HSM-KMS, EXT-IDPROOF, EXT-NOTIFY, EXT-PAYMENT, EXT-QTSP, EXT-RP, EXT-RP-ACCESS-CA, EXT-RP-REGCERT-CA, EXT-SUPPORT, EXT-TS11, EXT-TS2
journey_ids: J-01–J-27
risk_ids: R-01–R-29
delivery_gate_ids: DOR-001–DOR-012; DOD-001–DOD-011

All active contracts receive exact READY candidates and every disabled or promotion-only contract receives a machine-enforced DISABLED_GATE or PROMOTION_BLOCKED disposition; no candidate edits canonical inputs or claims external conformity.
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 All 146 canonical atomic controls appear exactly once with exact row digest, canonical snapshot digest, concrete accountable component, acceptance mapping, executable oracle, expected evidence and stage disposition.
- [ ] #2 All CTR-001–CTR-044 entries have versioned artifacts, immutable profile digests, owners, compatibility results and honest READY, DISABLED_GATE or PROMOTION_BLOCKED state with no invoked unresolved contract; CTR-036 G1 readiness is explicitly provider-neutral schema/fixture readiness and never a runtime-pin or provider-execution claim.
- [ ] #3 The exact adopted machine profile, versions lock, upstream gitlinks and canonical files are reproducibly digest-locked as read-only inputs; G1 emits only contract/profile/source locks plus the common owner envelope, exact seven-path lock/schema producer/acceptance registry, exact 29-active/9-inactive component registry, root-direct/exact-prefix native discovery with fixed-owner precedence, normalized path/digest/kind index schema and exact two-descriptor provenance contract, and never resolves executable runtime/tool pins or edits docs, baseline, .gitmodules or upstream.
- [ ] #4 G1 materializes exact schemas and negative fixtures for the protected physical-iOS-IPA retrieval/storage/retention class and for unlinkable public Apple review approvals plus their protected 180-day workforce mapping. Public schemas reject plaintext IPA/profile/device bytes, stable workforce hashes, cache/export/backup/hold, unauthorized retrieval and missing delete/crypto-erasure bindings.
- [ ] #5 Schemas and validators reject duplicate, missing, stale, cross-profile/run, placeholder or production-overclaim input. Materialize all seven indexed path-specific owner schemas and the common Draft-2020-12 component-manifest schema; exact Trivy pending/accepted and official OSV/Trivy DB/Trivy Java DB feed contracts including the pinned OSV v1.8.0 validation schema and literal OCI layer shapes; Android/iOS immutable input/result and acyclic raw-apksigner schemas; mobile-static-assessment request/result schemas; release-candidate-cut-record, release-final-evidence-handoff-readiness, release-teardown-trigger-installation and real-teardown-observation schemas; final-reviewer-trust-set-v1 and final-review-verdict-v1 schemas with three pairwise-distinct external Ed25519 rows and runtime-key rejection fixtures; Android source/toolchain/runner bindings; Apple trusted-time/path/device/CMS/entitlement contracts; and the key negative-oracle registry. Execute real unresolved-active-input negatives without issued values, artifacts, signing, PASS or provider-runtime claim.
- [ ] #6 G1 materializes packages/contracts/generated/evidence/final-review-request-v1.schema.json with exact request fields, trust-set digest and no future candidate SHA or verdict; .23 validator fixtures reject missing, extra, wrong-lineage or self-referential request bytes before FINAL.
- [ ] #7 The mobile normalized-result schema fixes static_assessment_tool to the byte-identical authoritative MobSF row from both accepted qualification and toolchains locks and fixes outcome to PASS; wrong tool bytes, any non-PASS outcome or reverse-cycle evidence binding rejects.
- [ ] #8 G1 materializes release-teardown-controller-closure-v1, release-teardown-inventory-v1, release-static-route-probe-set-v1, release-dynamic-gone-probe-set-v1, release-application-identity-purge-receipt-set-v1 and release-history-archive-reverification-v1 schemas with exact executable-file/controller-adapter closure, finite-source bijections, row fields/order/cardinality, embedded bounded non-identity absence/restart/restore receipts, separate controller and final-observer write-once capability lifecycles, external URI/digest-before-parse/retention rules, one-way inventory seal and negative fixtures. It also materializes final-review-keyholder-challenge-proof-v1 with duplicate-free exact fields and signed projection containing reserved_run_start and reserved_expires_at separately from five-minute proof expires_at, exact bootstrap/context horizon equality, matching-row Ed25519 verification, activation-before-all-expiries and replay/changed-horizon/cross-scope/runtime-key rejection.
- [ ] #9 Attempt discovery reads and validates only the exact historical task snapshot, remains fail-closed for malformed or ambiguous target-task history, and is not blocked by unrelated historical ledger rules introduced later.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build canonical snapshot and contract/profile/source digest locks first, not executable pins; implement JSON Schema/OpenAPI/AsyncAPI and typed policy artifacts, generate control/readiness outputs and deterministic vectors. Materialize the common owner envelope, seven lock/schema registry, common five-field component-manifest schema and registry validators, root-direct/exact-prefix native discovery with classification precedence, five index kinds and exact two provenance ResourceDescriptors. Generate exact Trivy state/preactivation and pinned OSV plus literal Trivy DB/Java DB feed schemas; Android/iOS pre-build/pre-sign, raw apksigner and DSSE result schemas; separate MobSF request/result schemas; external candidate-cut-record, final-review-request, final-reviewer-trust-set and final-review-verdict schemas; external-handoff readiness, canonical teardown controller-closure and trigger-installation schemas; finite teardown inventory and four terminal probe/receipt/reverification schemas with embedded purge receipts and separate external upload lifecycles; and the one-use final-review keyholder challenge-proof schema with exact reserved horizon binding and activation deadline. Enforce caller-pinned out-of-run scope keys and all negative fixtures. Keep CTR-036 provider-neutral, execute unresolved-pin negatives and do not claim provider, broker, Apple signing, artifacts or qualified-runner evidence. As a manager-owned controlled change, replace whole-ledger validation during attempt-history discovery with fail-closed validation of only the exact historical task blob, and cover version-skew, malformed, missing and ambiguous history cases. G1 owns the digest pins that bind its own generated artifacts, so when a canonical refresh changes those artifacts G1 migrates every consumer binding in the same reviewed candidate: scripts/build/verify_lock.py, scripts/build/component_registry.py, scripts/build/toolchains.lock.json and the scripts/build/container-entrypoint.sh lock digest, including the transitive MobSF OCI manifest and toolchains-lock cascades. B10 keeps ownership of the 38 physical COMPONENT.yaml manifests per docs/delivery/work-packages.md; G1 must never delete or alter them. B10 also owns one scaffold compose.yaml at each of the 29 active component roots, two of which, packages/contracts and packages/policy-model, lie inside G1 generated roots. The externally owned set inside G1 roots is therefore exactly four declared paths: packages/contracts/COMPONENT.yaml, packages/policy-model/COMPONENT.yaml, packages/contracts/compose.yaml and packages/policy-model/compose.yaml. The generated-file-set validator permits exactly those four while still rejecting every other unlisted path, and output preservation carries all four across regeneration. Preserving a path that does not yet exist must remain a no-op, because BGOW-001.02 creates the compose profiles after this task completes. Regressions must cover the permitted set, the not-yet-existing case and the unknown-extra case, and must assert the set equals exactly the declared B10-owned intersection. They must also execute, as distinct cases: an absolute output key rejected before any deletion; a preserved path that is a symbolic link to a directory; a preserved regular file whose link count exceeds one; a deterministic substitution of an intermediate path component that has NOT yet been opened, proving the link is refused when the walk reaches it; this must not assert containment after an already-opened inode is relocated, which the plan states is unachievable; a nested stale file, a stale nested directory and an empty directory, asserting their removal and the exact resulting file set; an output map containing an externally owned name, rejected before any mutation; and a deterministic injected failure immediately after a successful deletion inside packages/contracts or packages/policy-model and before any generated write, followed by a rerun. Interruption merely after deletion has begun is too weak, because an implementation could interrupt inside a root that contains no externally owned path and still hide a loss window in the two that do. The injected failure must fire on the first deletion INSIDE the root under test, not on the first deletion globally, or every case silently exercises whichever root is iterated first. Capture the fingerprints BEFORE the failure and compare the post-failure and post-rerun states against those captured values, rather than taking the post-failure state as the baseline. Assert, for all four externally owned paths before the failure, after it and after the rerun: device, inode, link count, bytes, mode, owner, group, size and modification time, and additionally prove, to the scope stated below for the audit regression, that generation performs no Python-level open of any of them. The metadata invariants are what carry the substantive guarantee, and they are necessary but not sufficient on their own: an implementation that merely reads the four files would still satisfy device, inode, link count and bytes, which is why the scoped audit regression exists alongside them. The regression matrix must be quantified rather than sampled, because the generator has five roots and a root-specific or operation-specific implementation could otherwise pass: exercise recursive-complement deletion and multi-level deepest-first pruning in each of the five roots, asserting the exact complete entry set including directories rather than regular files alone; cover injected namespace replacement separately for deletion traversal and for output writing, including an unprotected root; run independent interruption cases for both packages/contracts and packages/policy-model; and prove the whole tree is unchanged when a colliding output key is rejected. Also execute a relative in-repository but out-of-root key such as docs/README.md and prove it is rejected before any mutation. The never-opened regression must be scoped to what it can actually prove, and must prove that much soundly. Attribute patching is not exhaustive: builtins.open is io.open only by initial identity, and io.FileIO, _io.FileIO and posix.open each read a file while spies on os.open, io.open and builtins.open record nothing. Use a process-wide open audit hook via sys.addaudithook instead, in an isolated subprocess because such a hook cannot be uninstalled, and match recorded events against BOTH the normalized full paths and the protected final basenames COMPONENT.yaml and compose.yaml, asserting that no such event was recorded. Matching full paths alone is not enough: a descriptor-anchored open records only the basename, so os.open("COMPONENT.yaml", dir_fd=root_fd) emits an event naming COMPONENT.yaml with no directory part, and that is exactly the style this writer uses, so a full-path comparison would miss the very read the regression exists to catch. The subprocess must also install a POSITIVE CONTROL: after installing the hook, open a known harmless sentinel and assert that its exact event was recorded, because a hook that installs and then observes nothing reports an empty list that is otherwise indistinguishable from a clean run. State the limit of the claim in the test itself rather than overstating it: the audit hook covers the Python-level open APIs, and does not observe mmap over an existing descriptor, os.pread, os.sendfile, a descriptor inherited by a forked child, or a direct libc call through ctypes or a C extension. A universal negative about reads is deliberately not attempted, because it is not achievable by a portable regression and because it is not the property that matters. The substantive guarantees are that the four files are not deleted, that their bytes, mode, owner, group, size, modification time, device and inode are unchanged, and that no external content is imported in their place; those are proven by the fingerprint assertions and by the symlink and hard-link refusals, and the audit test exists to catch the ordinary case of an implementation that simply reads them. The namespace-replacement regressions must discriminate and must inject where they claim to: patching global os.stat now fires during the preflight, which runs first, so a case named for deletion-time replacement never reaches deletion traversal. Track entry into the prune recursion instead, plant content in the outside directory rather than leaving it empty, assert the specific failure rather than swallowing any OSError or FoundationError, and assert the expected state inside the repository, so that neither an inert writer nor one failing for an unrelated reason can satisfy them. None of these regressions may depend on thread timing or sleeps; use injected failures and injected namespace replacement. Full make verify remains a declared verification command. SOURCE_BASE_COMMIT must equal the exact attempt checkpoint commit the attempt is based on; reusing an earlier attempt's generated outputs must never carry an earlier attempt's source-base literal. The generated mobile normalized-result contract must reject wrong MobSF tool bytes. The canonical rule at baseline/test-profiles/onboarding-synthetic-v1.yaml line 6140 is EXACT_JCS_BYTE_IDENTICAL_AUTHORITATIVE_MOBSF_ROW_FROM_BOTH_THE_ACCEPTED_PLATFORM_QUALIFICATION_LOCK_AND_TOOLCHAINS_LOCK, which states an equality between three documents rather than a schema constant, and a standalone JSON Schema cannot express it: the accepted platform qualification lock is runtime evidence that does not exist at generation time, and the repository schema subset at scripts/contracts/foundation.py line 650 supports no $ref resolver. Two independent fixed points also forbid pinning the row into the schema. First, normalized_result_schema_sha256 is the digest of the result schema itself. Second, and decisively, scripts/build/mobile-static-assessment/Dockerfile lines 10 to 13 copy the request, result, android-qualification and apple-development-signing schemas into the MobSF image, so a const container_manifest_sha256 inside those schemas would name the digest of an image whose contents include those same schemas. Therefore G1 must not add MobSF value constants to any generated schema; doing so would also couple canonical generated bytes to a volatile B10 toolchain version. Instead the semantic validator must enforce the equality: in _validate_generated_canonical_delta_bundle, require the result artifact's static_assessment_tool row to be canonical-byte-identical to the row in the toolchains lock artifact and to the row in the accepted platform qualification lock artifact, all of which are reachable from the already schema-validated artifact map. The positive fixture bundle must be rebuilt so those three rows agree, which makes the positive fixture the executed evidence of the rule, and executed negatives must cover a changed version, a changed container manifest, each changed input digest, pairwise disagreement between any two of the three rows, and reverse or self-cycle evidence bindings. This mirrors the equality already enforced at runtime by B10 at scripts/build/mobile-static-assessment/mobsf-offline-assess.py line 432, extending it to downstream validation of a submitted result document, which is the actual gap. Output preservation must be containment-proven before any deletion, and the proof must be by resolved path rather than by component inspection: Normalize first, then validate the normalized form: derive the path components, rebuild the canonical relative path from them, and apply every rule to that rebuilt path rather than to the caller's raw string. Validating one spelling while writing another is the defect itself, so a check that inspects a string the writer does not use is by definition ineffective; a trailing separator, a ./ segment or a doubled separator must not be able to reach a name that the raw comparison rejects. Two distinct keys that normalize to the same target must be rejected. A key must also be rejected when an externally owned path is a proper prefix of it, not only when it equals one: those paths are legitimately absent until BGOW-001.02 creates them, so a descendant key would materialise a directory in place of a file owned by another task. Every component must be representable by the filesystem, so reject an embedded NUL byte and any component longer than 255 bytes; an unrepresentable component that survives admission raises only at write time, after the roots have been pruned, which leaves a cleared tree behind a rejection. An absolute key, or any key whose normalized path is not strictly inside one of the five generated roots, must be rejected before any mutation. Containment to the repository is not sufficient, because a relative key such as docs/README.md resolves inside the repository yet outside everything this generator owns, and the exact-file validator scans only those five roots and only after writing. Path joining discards its base when the right operand is absolute, so component checks alone are not a containment proof. Refuse a link at EVERY component, which is achievable and is what the generator must do: resolve each component individually with O_NOFOLLOW through open directory descriptors, in the writer, in the externally-owned-path preflight and in both places the read-only check touches the tree, and hold the generated-root descriptors from preflight through pruning. Do NOT require that a component replaced concurrently, after a check and before the work, cannot escape: that property is not achievable and the task must stop demanding it. Four attempts established it empirically and three independent reviews concurred, the last with kernel documentation: RESOLVE_BENEATH constrains a single pathname resolution and nothing else, it does not prove the base descriptor is still beneath the repository, it does not stop the returned inode being renamed afterwards, it does not constrain a later unlinkat, rmdir or listdir, and Linux offers no unlinkat2 with resolve flags, so resolution and mutation cannot be bound atomically for a multi-step tree operation. Record this as an explicit scoped limitation in the code and in the task rather than as a defect to chase: the generator runs at build time in the repository owner's own working tree, and an actor able to rename directories in that tree concurrently already has the access the control would be protecting. State in the code exactly which guarantee each path provides and which it does not. A hard link at a final component is a separate matter, unrelated to resolution and not covered by any of the above, so check st_nlink when reading a generated output. Descriptor ownership must be correct on failure paths: a helper that removes the descriptor it will return from its cleanup list before cleanup runs loses that descriptor entirely when closing an ancestor raises; apply the same correction to the policy loaders and their generated equivalents. State the limit of that mechanism in the code rather than asserting absolute containment: descriptor anchoring prevents re-resolution and symlink substitution, but it does not survive a concurrent rename of an already-opened directory, since operations follow the inode and the inode may be moved outside the root. That gap cannot be closed at all on Linux for a multi-step tree operation: RESOLVE_BENEATH constrains one pathname resolution and does not bind it to a later unlinkat, rmdir or listdir, and no unlinkat2 with resolve flags exists, so the claim must be scoped honestly exactly as the never-opened proof scopes its own. Preserved paths with a link count greater than one must be rejected, because a hard link imports outside content exactly as a symbolic link would. The externally owned paths must be preflighted before anything is deleted, and the preflight must resolve EVERY path component individually through open directory descriptors with O_NOFOLLOW, not by passing a multi-component relative path to os.stat with follow_symlinks=False, which suppresses following only for the final component and leaves every ancestor followable. Preflight EVERY generated root as well as every externally owned path, resolving each component, before the destructive loop begins: preflighting only the owned paths leaves a link at a later root refused after earlier roots have already been emptied. Calling an anchored helper and then performing the work through a path-resolving API is not anchoring at all but check-then-use with extra steps: the helper's descriptors must be the ones the read, the walk and the final inspection use, so the read-only inventory must be a descriptor-based walk with os.listdir on an open descriptor rather than rglob on a joined path, and expected-file reads must open relative to the held descriptor. Whatever traversal is used, the inventory must still report an unlisted symlink to an outside regular file as drift; skipping non-regular entries silently weakens the drift check the previous is_file walk performed correctly, which is a regression rather than a hardening. One anchored traversal helper must serve the writer, the preflight and the read-only check path alike, because ancestor handling is the single root cause that has re-appeared one component higher after each previous repair. For each owned path require a regular file with exactly one link when present, treat absence as the intentional no-op, and refuse before any pruning has begun. Checking them lazily while pruning means a refusal for one root arrives after another root has already been cleared, which is not preservation proven before deletion. The read-only check path must apply the same regular-file and single-link rules rather than Path.is_file, which follows symbolic links and never inspects link counts, and it must walk each generated root through the same anchored traversal rather than rglob from repo / root: rglob follows a symlinked root, so replacing a root with a directory symlink to an outside tree makes the validator accept bytes that are not in the repository at all. Preservation must be crash-safe by construction rather than by recovery. The generator does not own these files, cannot recreate them, and a rerun reads their absence as an intentional no-op, so no window may exist in which they are deleted. Delete the exact recursive complement selectively: within each root remove every entry that is not an externally owned path, descending through directory-file-descriptor anchored operations and pruning emptied non-protected directories deepest-first, and never remove a whole root that contains an externally owned path. Shallow deletion is not sufficient: the generated-file-set check collects only regular files, so a stale empty directory is invisible to it and a shallow deleter could pass both that check and a direct-child regression while leaving nested output behind. Do not stage, copy, read or rewrite the externally owned files; inspect them only with lstat. Open each generated output with O_CREAT and O_EXCL rather than O_TRUNC: pruning has already removed every generated path, so a name that still exists at write time is an anomaly to reject rather than something to overwrite, and O_EXCL closes the hard-link aliasing window that O_NOFOLLOW cannot, since a hard link is not a symbolic link. Descriptor cleanup must complete for every descriptor even when one close raises. The output map must also reject before any mutation if it contains one of those names, because a deleter that correctly skips a name could still overwrite it through the ordinary write loop. Staging before deletion is not an acceptable alternative: it would require a durably fsynced stage outside every deleted root, a recoverable journal, journal replay before absence is treated as a no-op, and atomic cleanup, and an implementation could satisfy a loose staging instruction while still losing the files after a crash. Because the externally owned files are never opened, there is no preserved-file read to fail; the corresponding oracle is that generation performs no Python-level open of them, within the stated scope of the audit regression, and leaves their bytes and metadata unchanged. Per-component native-lock attribution inside scripts/build/component_registry.py stays BGOW-001.02-owned and is carried durably as BGOW-001.02 acceptance criterion #5 and in that task's implementation plan, not as mutable attempt notes; G1 owns only the manifest-schema digest pin there and must not change registry attribution semantics. Row equality alone is insufficient: the compared rows must provably belong to the locks the request and result name. Schema validation does not bind qualification_lock_sha256 or toolchains_lock_sha256 to artifact bytes, and in the current positive fixture they do not match the artifacts they name, which violates baseline/test-profiles/onboarding-synthetic-v1.yaml lines 6161 to 6163 even though the three MobSF rows already agree. Rebuild the positive fixture bundle acyclically as toolchains, then the selected platform qualification lock, then the request, then the result, computing each named digest from the actual preceding artifact bytes, and validate both lock digests in the semantic validator with executed mismatch negatives for each. The executed negative set must also include an outcome=FAIL case, because acceptance criterion 7 and baseline/test-profiles/onboarding-synthetic-v1.yaml lines 6141 and 6164 require any non-PASS outcome to reject. The current positive fixture is always Android, so a validator hard-coded to the Android qualification artifact would pass every test; add an iOS positive proving Apple qualification selection and a negative proving that a difference in the unselected platform's row is correctly irrelevant.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Superseded evidence (immutable; not current acceptance):
Superseded attempt: 2
Superseded base: fc1ec48ea06e2fc965a761c9ad163934dc876292
Superseded candidate: 8755ad926576aca99a03237f4d15e51687964749
Superseded review verdict: REWORK
Superseded attempt: 3
Superseded base: a359c6aa7fbce09bffc0afb2fee7c96d7c89f965
Superseded candidate: 86edb9643d38e480ca28c80e4c76091d77d9fd2c
Superseded review verdict: NOT_REVIEWED_CANONICAL_DOCS_CHANGED
Bounded ALPM review: PASS_FROZEN_SNAPSHOT_F67A7B09
Supersession reason: CANONICAL_DOCS_CHANGED_BEFORE_CANDIDATE_REVIEW
Superseded attempt: 4
Superseded base: ef394a6804d960f3e21e4c9836818072556a0428
Superseded candidate: 133bad1fc9f4fe950573b43fd58bf6aa59fe83fa
Superseded review verdict: REWORK
Superseded attempt: 5
Superseded base: 83683683639a265579a011f0839e3cec7a8c1f0c
Superseded candidate: aafb2a1a17d4849701007f44134d35c409890262
Superseded reviewed candidate: aafb2a1a17d4849701007f44134d35c409890262
Superseded review verdict: PASS
Superseded verification result: PASS
Superseded integration commit: aafb2a1a17d4849701007f44134d35c409890262
Superseded canonical input-set digest: 93d2aaf5ef9ed9933f255a8f28762f7c52cf64779be181bf1286c97fefd1736a
Supersession reason: canonical input docs changed at 7d76fc7560fc601c418ff8fba22b0cea2588f7a3; prior generated snapshot is no longer current acceptance.
Superseded attempt: 6
Superseded base: 415194ef8927210b8713f8d162aec5cb771a24a0
Superseded candidate: 5f5790a34b7fb3324b14790366f1237b34a7d456
Superseded reviewed candidate: 5f5790a34b7fb3324b14790366f1237b34a7d456
Superseded review verdict: BLOCKED_CANONICAL_INPUT_CONTRADICTION
Superseded verification result: PASS_505_FOUNDATION_FILES_50_UNIT_TESTS_134_AUTOMATION_TESTS
Superseded integration result: NOT_INTEGRATED
Superseded canonical plan base: 09cbd9e2cbc28e7740213fd9bce7b2c91d98e9de
Superseded canonical input-set digest: 420c57f498f6d765862ae761d29bf48fa095e2605872beb76f2da278c4afc66e
Supersession reason: G1 provider-runtime wording and the 29-vs-24 exact key-oracle inventories contradicted canonical work-package ownership and pending versions.lock pins.
Regeneration focus after canonical repair: preserve accepted G1 semantics and protections; update every derived digest binding; materialize the exact ordered 33-item key-oracle registry and stage ownership; genuinely execute fail-closed UNPINNED_ACTIVE_EXECUTION_INPUT validation; retain provider-neutral CTR-036 G1 readiness; do not execute or claim provider runtime evidence.
Verification commands after reactivation: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest -v scripts/contracts/test_foundation.py && make verify && git diff --check

Attempt 7 regeneration focus: regenerate the teardown-inventory, four post-teardown evidence-object and final-review keyholder-challenge schemas, fixtures, profile snapshot and every derived digest from the current canonical profile; do not preserve attempt-6 generated bytes for these contracts.

Superseded attempt: 7
Superseded base: 8d5a729f187d4821a0548b9a249b41b13bb05b79
Superseded candidate: none
Superseded review verdict: BLOCKED_MANAGER_AUTOMATION_VALIDATOR
Superseded verification result: PASS_FOUNDATION_CHECK_TEST_53_UNIT_GIT_DIFF; MAKE_VERIFY_BLOCKED_ACTIVE_HISTORY_VERSION_SKEW
Superseded integration result: NOT_INTEGRATED
Supersession reason: automation attempt-history discovery validates unrelated historical ledger snapshots with current global release-gate rules.
Controlled-change replan: reuse all attempt-7 implementation bytes; add the minimal fail-closed exact-task historical snapshot loader and regression test; do not change canonical docs or baseline.

Superseded attempt: 8
Superseded base: 59ee1b1295a232df3f1c56765b90e1f98d7594a6
Superseded candidate: b44e9724582fa4855559e3a662e4649bc07b6a3f
Superseded reviewed candidate: b44e9724582fa4855559e3a662e4649bc07b6a3f
Superseded review verdict: REWORK
Superseded verification result: PASS_FOUNDATION_CHECK_TEST_53_UNIT_137_AUTOMATION_MAKE_VERIFY_GIT_DIFF_VERIFY_CANDIDATE
Superseded integration result: NOT_INTEGRATED
Supersession reason: final-review verdict fixture was an unsigned payload and forbidden runtime or OPS key use was controlled only by a mutable self-asserted Boolean.

Superseded attempt: 9
Superseded base: 03611cc883471ce03d5d39e1c9ae920492bb430f
Superseded candidate: aa00de180a1de5420b20073fca31e44e3b082a8f
Superseded reviewed candidate: aa00de180a1de5420b20073fca31e44e3b082a8f
Superseded review verdict: REWORK
Superseded verification result: PASS_GENERATE_540_FOUNDATION_TEST_54_UNIT_137_AUTOMATION_MAKE_VERIFY_GIT_DIFF_VERIFY_CANDIDATE
Superseded integration result: NOT_INTEGRATED
Supersession reason: final-review request validation omitted exact request/observation source, manifest, index-payload, index-DSSE and release-binding lineage equalities and accepted a cross-run teardown observation.

Superseded attempt: 10
Superseded worker branch: codex/bgow-001-01-attempt-10
Superseded reuse source: exact candidate aa00de180a1de5420b20073fca31e44e3b082a8f; preserve all unrelated implementation bytes.
Superseded repair focus: require observation and request run equality plus exact request/observation source, manifest, index-payload, index-DSSE and release-binding equality; add one executed negative vector per omitted binding. No canonical documentation or baseline changes.
Superseded verification commands: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest -v scripts/contracts/test_foundation.py && make verify && git diff --check
Superseded base: 02ee46b927ec68cc52625506ab580ac3b68b6771
Superseded candidate: 86f1cd3f0dfc36f2a42c04c12c94b32a01b72fbb
Superseded reviewed candidate: 86f1cd3f0dfc36f2a42c04c12c94b32a01b72fbb
Superseded review verdict: PASS
Superseded verification result: PASS
Superseded integration commit: 86f1cd3f0dfc36f2a42c04c12c94b32a01b72fbb
Superseded Done state commit: e34918260c4ec54614d62e9bcf4ef11ae6a6ace9
Superseded canonical input-set digest: 546dc9476bee9f5054a11cdfe111b6f8ebd34ff77b39ca16d5c88193d1f8b301
Superseded canonical source base: 4c19af0ece16521cf13024162bb8da96723da9da
Superseded ADR-002 SHA-256: 3bcd9e39f4063896eb0b0b56cf74f8cc59dfa2e4648fafe14a2948e02e3e7086
Supersession reason: canonical input docs changed after accepted G1 at e34918260c4ec54614d62e9bcf4ef11ae6a6ace9; prior generated snapshot is no longer current acceptance.

Current canonical input-set digest: bc88a3f97c20083158240a909a8e53f570ceb11c7c91b381645d6444273e1078
Current ADR-002 SHA-256: 7287e5cb58bfebb7e0e28e77847cb8381baa718ad37ef4cd7bc4751185d885f4
Regeneration focus after current canonical change: preserve accepted G1 semantics and protections; regenerate the canonical input-set descriptor and every derived digest-bound contract, control-plan, registry, schema, fixture and reference-trace artifact from the exact current canonical inputs; add focused regression evidence for the amended ADR-002 semantics. Do not edit canonical docs, baseline, .gitmodules or upstream.
Verification commands after reactivation: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest -v scripts/contracts/test_foundation.py && make verify && git diff --check
Superseded attempt: 11
Superseded base: b9551af3dc7f3468388f16cc16fc4df53224c4ff
Superseded candidate: 07e0865842e88248594353851f4b2a12b944e203
Superseded worker branch: codex/bgow-001-01-attempt-11
Superseded review verdict: REWORK
Superseded security review verdict: BLOCKED
Superseded verification result: foundation check 540 files PASS, foundation test PASS, unittest 54 PASS, swarm verify-candidate valid, verify-docs PASS, verify-automation 137 PASS, verify-devcontainer PASS, verify-build-foundation FAIL
Superseded integration result: NOT_INTEGRATED
Supersession reason: the canonical regeneration itself was independently confirmed correct and reusable (AC #1, #2, #4-#9 PASS; descriptor bc88a3f9, 252 records, ADR-002 7287e5cb; 41169 changed scalar leaves all classified as digest or source-commit replacements with zero structural change), but the candidate deleted the two B10-owned component manifests and left six downstream digest pins stale, so AC #3 and DoD #1 failed.

Replan P2 focus: reuse the verified attempt-11 regeneration rather than redoing it. Restore packages/contracts/COMPONENT.yaml and packages/policy-model/COMPONENT.yaml so the registry keeps exactly 38 manifests with 29 active and 9 inactive. Correct the generated-file-set validator so it permits exactly those two declared B10-owned manifests inside G1 roots while still rejecting every other unlisted path, with regressions for both cases. Migrate every consumer pin of a regenerated G1 artifact in the same candidate: scripts/build/verify_lock.py lines 18, 31, 32 and 39; scripts/build/component_registry.py line 22; scripts/build/toolchains.lock.json; and the scripts/build/container-entrypoint.sh lock digest, including the MobSF OCI manifest rebuild and the resulting toolchains-lock digest cascade. Full make verify must pass on the exact candidate; narrowing the declared verification commands was ruled an unacceptable weakening by both independent reviews and must not be attempted.
Superseded attempt: 12
Superseded worker branch: codex/bgow-001-01-attempt-12
Superseded verification commands: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest scripts/contracts/test_foundation.py && make verify && git diff --check
Superseded base: 2fa3fed5aa507f97072ed5440987d53ee2aac426
Superseded candidate: 1fa4a55dd415ee18f0688e5639deca457698fcba
Superseded reviewed candidate: 1fa4a55dd415ee18f0688e5639deca457698fcba
Superseded review verdict: REWORK
Superseded security review verdict: REWORK
Superseded verification result: foundation check 540 files PASS, foundation test PASS, unittest 54 PASS, swarm verify-candidate valid, all eight make verify targets PASS including verify-reproducibility, git diff --check clean
Superseded integration result: NOT_INTEGRATED
Supersession reason: every declared verification command passed, but two independent reviews each found the candidate does not satisfy its acceptance criteria. AC #3 failed because the candidate pins SOURCE_BASE_COMMIT to b9551af3dc7f3468388f16cc16fc4df53224c4ff, the attempt-11 checkpoint, instead of its own attempt base 2fa3fed5aa507f97072ed5440987d53ee2aac426; the canonical descriptor bc88a3f9 is identical because the three intervening commits touch only backlog/, but the recorded provenance names a superseded attempt and is false. AC #7 failed because static_assessment_tool fixes only tool_id and the six path strings while version and every digest remain open patterns, and the semantic validator compares the result row only against the request row rather than against the authoritative toolchains and qualification rows; both reviewers independently mutated the MobSF version to 9.9.9 together with every tool digest and the candidate accepted it at both schema and semantic level. The security review additionally found that the attempt-12 _write_outputs preservation step dereferences symlinks, so an allowlisted symlink to an external readable file is copied into the repository as a regular COMPONENT.yaml, and a symlinked ancestor can direct rmtree or write_bytes outside the repository. The plan-required ownership regressions for the permitted-manifest and unknown-extra cases were also not written.

Replan P4 focus: keep the attempt-12 candidate 1fa4a55dd415ee18f0688e5639deca457698fcba unintegrated and repair four defects in one new candidate. First, regenerate with SOURCE_BASE_COMMIT set to the exact attempt-13 checkpoint commit and migrate every resulting consumer digest; a reused earlier regeneration must never carry an earlier attempt's source-base literal. Second, satisfy AC #7: the authoritative row's normalized_result_schema_sha256 is the digest of the result schema itself, so it cannot be a schema const without a fixed point; bind every non-self-referential field of static_assessment_tool to the authoritative toolchains and qualification row, enforce the self-referential digest through external validation context, keep the request-to-result-to-lock direction acyclic, and add executed negatives for a changed version, a changed container manifest, each changed input digest, cross-lock disagreement and reverse or self-cycle bindings. Third, make the _write_outputs preservation symlink-safe: lstat every root, ancestor and preserved path before deletion, reject non-regular preserved files, enforce resolved containment, and cover absent, broken-symlink, symlink-to-file, symlink-to-directory, symlinked-ancestor and read-failure cases. Fourth, add the plan-required regressions proving both permitted manifests survive generation unchanged and an unlisted third path is rejected, plus an assertion that the allowlist equals exactly the registry intersection. Per-component native-lock attribution inside scripts/build/component_registry.py is BGOW-001.02-owned logic and is explicitly out of G1 scope; it is recorded against BGOW-001.02 instead. Full make verify remains a declared verification command and must not be narrowed.

Replan P6 correction: the AC #7 design prescribed in P4 was wrong and is replaced. P4 required binding every non-self-referential field of static_assessment_tool as a schema constant. That is structurally impossible and would also be harmful. It is impossible because scripts/build/mobile-static-assessment/Dockerfile lines 10 to 13 copy the request, result, android-qualification and apple-development-signing schemas into the MobSF image, so a const container_manifest_sha256 inside those schemas would have to name the digest of an image whose own contents include those schemas, which is a second fixed point independent of the known normalized_result_schema_sha256 one. It is harmful because pinning the MobSF version and container digest into canonical generated schemas would make every future MobSF bump force a full G1 regeneration and consumer-pin cascade, recreating the coupling class that caused this reopen. The canonical rule at baseline/test-profiles/onboarding-synthetic-v1.yaml line 6140 asks for byte equality between the result row, the accepted platform qualification lock row and the toolchains lock row, which no standalone schema can express because the qualification lock is runtime evidence and the repository schema subset at scripts/contracts/foundation.py line 650 has no $ref resolver. B10 already enforces exactly this equality at runtime at scripts/build/mobile-static-assessment/mobsf-offline-assess.py line 432; the real G1 gap is that downstream validation of a submitted result document never performs it. The corrected design therefore adds no constants and enforces the equality in _validate_generated_canonical_delta_bundle against the already schema-validated artifact map, rebuilds the positive fixture bundle so the three rows agree, and adds the executed negatives. A prior plan review ruled the P4 design a weakening of AC #7 and demanded literal schema constants; that finding is overruled on the evidence above, which shows the demanded design cannot exist.

Superseded attempt: 13
Superseded worker branch: codex/bgow-001-01-attempt-13
Superseded verification commands: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest scripts/contracts/test_foundation.py && make verify && git diff --check
Superseded base: 3ad7df45d4d52a10ee4677f8936953f187fc38d9
Superseded candidate: d6cabebba81cfb4fd2a53cf44ee8386a30f53ccb
Superseded reviewed candidate: d6cabebba81cfb4fd2a53cf44ee8386a30f53ccb
Superseded review verdict: REWORK
Superseded security review verdict: REWORK
Superseded verification result: foundation check 540 files PASS, foundation test PASS, unittest 62 PASS, swarm verify-candidate valid, all make verify targets PASS including reproducibility, git diff --check clean
Superseded integration result: NOT_INTEGRATED
Supersession reason: the MobSF repair is correct and both reviews accepted acceptance criterion 7. Result-only and qualification-only row mutations reject on every field, both lock-digest bindings reject, a non-PASS outcome rejects, Android and iOS both execute the comparison and the unselected platform lock is correctly irrelevant, and the comparison is on canonical bytes rather than parsed objects. The reviews also confirmed the exemption list matches exactly with no collisions and cannot conceal a missing generated output, and that no assertion, pin, enum, pattern, cardinality or negative vector was weakened anywhere in the 463 changed generated files. The candidate fails on the output containment code written for this attempt. _checked_path rejects the empty, dot and dot-dot path components but not the POSIX root component, and Path.__truediv__ discards its base when the right operand is absolute, so an absolute output key resolves outside the repository and the pre-deletion containment loop accepts it; a reviewer probe returned _checked_path(repo, "/etc/passwd") -> /etc/passwd, contained False. The containment proof required by acceptance criterion 3 therefore does not hold. Two further defects in the same code: the symlink protection is check-then-use rather than anchored to directory file descriptors, so a concurrent replacement of an intermediate component after the check redirects rmtree, mkdir and os.open, since O_NOFOLLOW protects only the final component; and preservation is held only in process memory while restoration begins after all five roots are deleted, so an interruption loses the externally owned files and a rerun treats their absence as the intentional no-op and cannot restore them. Hard links are also accepted as regular files, so an allowlisted path hard-linked to an outside pathname is read and re-materialised as repository content, which is exactly what the safety comment claims to prevent. Finally the MOBSF_ALL_ROWS_COHERENTLY_CHANGED vector changes only the qualification and result rows, never the toolchains row, so its name and the matching test assertion overstate coverage; a genuine three-row coherent rewrite is accepted, which both reviews ruled consistent with the relational equality rule because the toolchains lock is the named authority and the real anchor is external, so no generator constants are required.

Replan P9 focus: keep candidate d6cabebba81cfb4fd2a53cf44ee8386a30f53ccb unintegrated and repair the output containment code only; the MobSF, source-base, regeneration and consumer-pin work of attempt 13 is accepted by both reviews and must be preserved. Reject absolute output keys and any key whose resolved path is not strictly inside the repository, and prove containment by comparing resolved paths rather than by inspecting components alone. Replace check-then-use with directory-file-descriptor anchored operations, or an equivalent approach that is not defeated by replacing an intermediate component between the check and the use. Make preservation crash-safe so an interruption cannot destroy an externally owned file that the generator does not own and cannot recreate: stage the preserved bytes durably before the first deletion, or delete root contents selectively instead of removing whole roots. Reject preserved paths with a link count greater than one so the safety comment matches the behaviour. Rename MOBSF_ALL_ROWS_COHERENTLY_CHANGED to describe the two-row divergence it actually exercises, and add an executed case for the genuine three-row coherent rewrite recording that it is accepted, with the reason stated where a later reader will find it. Add the missing regressions the plan already required: an absolute-path escape attempt, an explicit symlink-to-directory preserved path, and a preserved-file read failure.

Superseded attempt: 14
Superseded worker branch: codex/bgow-001-01-attempt-14
Superseded verification commands: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest scripts/contracts/test_foundation.py && make verify && git diff --check
Superseded base: 50679c775f54ba31db4a60c40cd23d9db9d2f061
Superseded candidate: ec053dc717b24a0d1d745840c9ab2f2956a8261b
Superseded reviewed candidate: ec053dc717b24a0d1d745840c9ab2f2956a8261b
Superseded review verdict: REWORK
Superseded security review verdict: REWORK
Superseded verification result: foundation check 540 files PASS, foundation test PASS, unittest 70 PASS, swarm verify-candidate valid, all make verify targets PASS including reproducibility, git diff --check clean
Superseded integration result: NOT_INTEGRATED
Supersession reason: both independent reviews found the same blocking defect. _validated_output_parts builds a PurePosixPath, which silently drops empty and dot components, but then tests the ORIGINAL unnormalized string against the generated roots and the externally owned set while returning the NORMALIZED parts for writing. Both reviewers observed that packages/contracts/./COMPONENT.yaml, packages/contracts//COMPONENT.yaml and packages/contracts/COMPONENT.yaml/ are all accepted and all resolve to the exact owned path, which is then truncated and overwritten; the explicit empty and dot component checks are dead for those spellings. The guard added specifically to stop an owned file being overwritten is bypassed by one extra separator, so acceptance criterion 3 fails. The integrity review additionally found that the final output open uses O_TRUNC without O_EXCL: after pruning and before the write, a hard link placed at a generated output name aliases an inode outside the repository, and O_NOFOLLOW does not protect against hard links, so the outside inode is truncated and rewritten. Both reviews also found that the two interruption regressions are not independent: the injected failure fires on the first unlink globally and root iteration always begins with packages/contracts, so the policy-model test never interrupts inside policy-model, and pre-failure fingerprints are discarded so the post-failure state becomes the baseline instead of being compared against it. The namespace-replacement regression covers only deletion traversal in one protected root, with no output-writing case and no unprotected root. A minor finding: the descriptor cleanup loops abandon the remaining descriptors if one os.close raises. Everything else was accepted: acceptance criteria 1, 2, 4, 5, 6, 7 and 8 satisfied, the preserved MobSF control intact with the three-document equality and both named-lock bindings executing, no structural weakening across the changed generated files, and no key escape for absolute, dot-dot or out-of-root spellings.

Replan P13 focus: keep candidate ec053dc717b24a0d1d745840c9ab2f2956a8261b unintegrated and repair only the output writer and its regressions; everything else in attempt 14 was accepted and must be preserved. Normalize first and validate the normalized form: derive the path components, reconstruct the canonical relative path from those components, and apply the plain-relative, strictly-below-a-generated-root and not-externally-owned rules to that reconstructed path, never to the caller's raw string. Validating one spelling while writing another is the defect, so any check that inspects a string the writer does not use is by definition ineffective. Reject two distinct keys that normalize to the same target. Open each generated output with O_CREAT and O_EXCL rather than O_TRUNC, because pruning has already removed every generated path and a name that still exists at write time is an anomaly rather than something to overwrite; this also removes the hard-link aliasing window that O_NOFOLLOW cannot close. Make descriptor cleanup complete even when one close fails. The interruption regressions must fire the injected failure on the first deletion INSIDE the root under test rather than the first deletion globally, must capture the owned-file fingerprints BEFORE the failure and compare the post-failure and post-rerun states against those, and must exist independently for both protected roots. Add the missing namespace-replacement cases: one during output writing and one in a root that holds no externally owned file.

Superseded attempt: 15
Superseded worker branch: codex/bgow-001-01-attempt-15
Superseded verification commands: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest scripts/contracts/test_foundation.py && make verify && git diff --check
Superseded base: 3ae7ae38a5762663fcf62890c9d4660aa6ec40aa
Superseded candidate: 007f0a7b4d06da2d453a2cf4b33bc302c660e3a1
Superseded reviewed candidate: 007f0a7b4d06da2d453a2cf4b33bc302c660e3a1
Superseded review verdict: REWORK
Superseded security review verdict: REWORK
Superseded verification result: foundation check 540 files PASS, foundation test PASS, unittest 75 PASS, swarm verify-candidate valid, all make verify targets PASS including reproducibility, git diff --check clean
Superseded integration result: NOT_INTEGRATED
Supersession reason: eight of the nine acceptance criteria passed independently, including the MobSF three-document equality for the third consecutive review. Only acceptance criterion 3 failed, on the output writer and its regressions. The canonical-spelling rule closed every alias spelling that defeated attempt 14, but three admission gaps remain. Protected-path admission tests equality only, so a descendant such as packages/contracts/compose.yaml/child.json is admitted; because both compose.yaml paths legitimately do not exist yet, the writer would create a directory at an externally owned pathname, and where a manifest does exist the run prunes first and then fails opening a regular file as a directory. Component validation accepts values the filesystem cannot represent: an embedded NUL byte and a 256-byte component were admitted, and the resulting ValueError is raised after all five roots are pruned and outside the handler, so a rejected output leaves the generated tree cleared. The regular-file and single-link checks on the four externally owned paths run lazily while pruning rather than as a preflight, so a refusal for packages/policy-model arrives after packages/contracts has already been pruned, which contradicts the requirement that preservation be proven before any deletion. Two further defects are in the regressions rather than the implementation: the never-opened proof intercepts only foundation.os.open, so an implementation reading the files through Path.read_bytes, Path.open, io.open or the builtin would pass it, and the namespace-replacement cases start with an empty outside directory, swallow any exception and then assert only that the outside directory is still empty, so they cannot distinguish a correct writer from one that did nothing. The read-only check path also uses Path.is_file, which follows symlinks and never inspects link counts, so foundation.py check accepts a hard link or a symlink at an allowed external pathname.

Replan P14 focus: keep candidate 007f0a7b4d06da2d453a2cf4b33bc302c660e3a1 unintegrated and repair only the output writer, the check path and the named regressions; the MobSF work and the eight passing acceptance criteria are accepted and must be preserved. Reject any key that has an externally owned path as a proper prefix, not only a key equal to one, because the owned paths are legitimately absent and a descendant would materialise a directory in their place. Validate that every component is representable: reject an embedded NUL and any component longer than 255 bytes, and perform this before any deletion so no rejection can leave a cleared tree. Preflight the externally owned paths before pruning anything: lstat each one, require a regular file with exactly one link when present, treat absence as the intentional no-op, and only then begin deletion, so a refusal for one root cannot arrive after another has been cleared. Apply the same regular-file and single-link rules on the read-only check path instead of Path.is_file, which follows symlinks and ignores link counts. Scope the never-opened regression to what it can prove and prove that soundly: run generation in an isolated subprocess under a sys.addaudithook open audit hook with a positive control proving the hook observed a sentinel, assert no protected path appears in any recorded event, and state in the test that the hook covers the Python-level open APIs and not mmap, pread, sendfile, inherited descriptors or direct libc calls. The substantive guarantees are carried by the fingerprint assertions and the symlink and hard-link refusals. Make the namespace-replacement regressions discriminating: plant content in the outside directory rather than leaving it empty, assert the specific failure rather than swallowing any exception, and assert the expected state inside the repository, so a writer that does nothing cannot pass. Do not restructure deletion scope in this attempt; the current pruning already skips the externally owned paths by name without reading or deleting them, so the remaining defects are admission and ordering gaps rather than evidence that the preservation design is wrong.

Superseded attempt: 16
Superseded worker branch: codex/bgow-001-01-attempt-16
Superseded verification commands: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest scripts/contracts/test_foundation.py && make verify && git diff --check
Superseded base: f681f2d000d29d951e4dfb156555db9407122a8c
Superseded candidate: 336682ece2107b240b681ad31fec1175c93b1e56
Superseded reviewed candidate: 336682ece2107b240b681ad31fec1175c93b1e56
Superseded review verdict: REWORK
Superseded security review verdict: REWORK
Superseded verification result: foundation check 540 files PASS, foundation test PASS, unittest 79 PASS, swarm verify-candidate valid, all make verify targets PASS including reproducibility, git diff --check clean
Superseded integration result: NOT_INTEGRATED
Supersession reason: eight of nine acceptance criteria passed again, including the MobSF three-document equality for a fourth consecutive review, the 137 canonical-delta negatives, and a structural audit finding no weakened key, enum, pattern, required field or bound. All six attempt-15 repairs work at the leaf: owned-prefix rejection, NUL and over-length components, O_EXCL, and the hardened final-component checks. Acceptance criterion 3 fails on ANCESTOR components, which every repair so far has left unprotected. The preflight added in this attempt passes a multi-component relative path to os.stat with follow_symlinks=False, which suppresses following only for the FINAL component; a reviewer replaced packages/policy-model with a symlink to an outside directory holding a valid single-linked COMPONENT.yaml, watched the preflight pass, watched packages/contracts/stale.json get deleted, and only then saw traversal fail, so the refusal did not precede deletion after all. The read-only check path has the identical defect: it walks each root with rglob from repo / root, so a symlinked root is followed; a reviewer moved the whole packages/policy-model tree outside the repository, replaced it with a directory symlink, and the validator returned ACCEPTED over bytes outside the repository. The integrity review separately found that descriptor anchoring does not survive relocation of the opened directory itself: a concurrent rename moves the inode outside the root and operations through the held descriptor follow it, so the absolute containment claim in the comment is stronger than the implementation. It also found that the namespace-replacement tests inject during the new preflight rather than during deletion traversal, because they patch global os.stat and the preflight now runs first, and that they still accept any OSError or FoundationError without asserting the specific failure or the in-repository state.

Replan P19 focus: keep candidate 336682ece2107b240b681ad31fec1175c93b1e56 unintegrated and repair ancestor handling, which is the single root cause of both blocking findings; everything else in attempt 16 is accepted and must be preserved. The writer already resolves every path component individually with O_NOFOLLOW through open directory descriptors, and that is the correct primitive; the defect is that the preflight and the read-only check path do not use it. Extract that anchored traversal into one helper and use it in all three places, so a symlink at any component of a generated root or of an externally owned path is refused rather than followed, and refuse before any deletion has begun. Replace the rglob walk in the read-only check with the same anchored traversal so a symlinked root cannot present outside bytes as repository content. Do not claim more than the mechanism gives: descriptor anchoring prevents re-resolution and symlink substitution but does not survive a concurrent rename of an already-opened directory, because that would require openat2 with RESOLVE_BENEATH, which CPython does not expose; state that limit in the code comment rather than asserting absolute containment, exactly as the never-opened proof states its own scope. Fix the namespace-replacement regressions to inject during deletion traversal rather than during preflight, by tracking entry into the prune recursion instead of patching global os.stat, and assert the specific failure and the expected in-repository state rather than accepting any OSError or FoundationError.

Superseded attempt: 17
Superseded worker branch: codex/bgow-001-01-attempt-17
Superseded verification commands: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest scripts/contracts/test_foundation.py && make verify && git diff --check
Superseded base: b6468c0c91cf1d5aa974188b676bf02d525556f4
Superseded candidate: 8e95f730fe7b36fcc1ce56062e74b7e7cc0e6e0e
Superseded reviewed candidate: 8e95f730fe7b36fcc1ce56062e74b7e7cc0e6e0e
Superseded review verdict: REWORK
Superseded security review verdict: REWORK
Superseded verification result: foundation check 540 files PASS, foundation test PASS, unittest 81 PASS, swarm verify-candidate valid, all make verify targets PASS, git diff --check clean
Superseded integration result: NOT_INTEGRATED
Supersession reason: eight of nine acceptance criteria passed and the MobSF three-document equality was accepted by a fourth and fifth consecutive review. Acceptance criterion 3 failed on three blocking findings, all one class. The shared anchored helper is called and then its descriptors are closed, after which the work is done through path-resolving APIs: the expected-file read uses Path.read_bytes, the inventory uses rglob, and the final owned-name inspection uses a joined-path lstat. Both reviewers demonstrated reads and walks resolving outside the repository through a component replaced after the helper returned, so the candidate reintroduced check-then-use inside the code whose purpose is to remove it. The generated roots are also not preflighted at all, only the externally owned paths, so a link at packages/testkit removed the contents of packages/contracts and packages/policy-model before refusing, and a link at the final component of reference-traces pruned four roots first. Most seriously the change made an existing control weaker: the previous is_file walk counted an unlisted symlink to an outside regular file as drift and rejected it, while the new lstat walk skips non-regular entries and therefore accepts it. I reproduced this directly: previous walk sees packages/contracts/stray.json and reports drift, new walk sees nothing and reports clean. The namespace regressions now execute after the real prune call so the deletion-phase names are accurate, but their oracle still accepts any OSError or FoundationError without asserting the exact diagnostic or the post-failure repository state.

Decision pending from the repository owner on how to proceed. Three options were put: repair the read-only path fully inside this task with a descriptor-based read-only walker; narrow deletion so the externally owned files are never inside a deleted tree; or split, repairing the destructive path here and moving adversarial containment of the read-only check into its own task with an openat2 RESOLVE_BENEATH shim made a hard dependency of the release-candidate gate. Two repairs are required under every option and are not contested: preflight every generated root before the destructive loop begins, and restore drift detection so an unlisted symlink to an outside file is reported rather than skipped, because the current state is strictly worse than before this attempt.

Superseded attempt: 18
Superseded worker branch: codex/bgow-001-01-attempt-18
Superseded verification commands: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest scripts/contracts/test_foundation.py && make verify && git diff --check
Superseded base: 8b4adab97b637f14f1e5f561e17539a799a13f28
Superseded candidate: 932491d1f59508b4e1222da70c9ca44f404596c2
Superseded reviewed candidate: 932491d1f59508b4e1222da70c9ca44f404596c2
Superseded review verdict: REWORK
Superseded security review verdict: REWORK
Superseded verification result: foundation check 540 files PASS, foundation test PASS, unittest 84 PASS, swarm verify-candidate valid, all make verify targets PASS, git diff --check clean
Superseded integration result: NOT_INTEGRATED
Supersession reason: eight of nine acceptance criteria passed and MobSF row equality was accepted by a sixth consecutive review. Both reviewers confirmed that every STATIC link case now refuses with zero prune calls, so the remaining defect is narrower than before: the preflight opened each generated root and closed the descriptor, and the destructive loop reopened it, so a replacement between the two let four roots enter pruning before the refusal. Separately the read-only check still performed six reads and one owned-path lstat through joined paths after its anchored passes, and the artifact reader did the same.

Replan P21 focus: hold the generated-root descriptors from preflight through pruning so the prune operates on the inode that was proven, rather than reopening. Convert every remaining repository-relative joined-path read in the generator, not only the sites a review names: enumerate them mechanically across the whole file and re-enumerate after the change until the count is zero, because fixing the named sites is what produced three consecutive rejections in the same class.

Superseded attempt: 19
Superseded worker branch: codex/bgow-001-01-attempt-19
Superseded verification commands: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest scripts/contracts/test_foundation.py && make verify && git diff --check
Superseded base: 2d9703ff105bae6820c12de4704812c5b84fd984
Superseded candidate: 659c31d93636f48b44f124a6462d59f4bcdeefa8
Superseded reviewed candidate: 659c31d93636f48b44f124a6462d59f4bcdeefa8
Superseded review verdict: REWORK
Superseded security review verdict: REWORK
Superseded verification result: foundation check 540 files PASS, foundation test PASS, unittest 84 PASS, swarm verify-candidate valid, all make verify targets PASS, git diff --check clean
Superseded integration result: NOT_INTEGRATED
Supersession reason: eight of nine acceptance criteria passed again and MobSF row equality was accepted by a seventh consecutive review. The general review found writer containment, link refusal, preservation and read-only drift behaviour mostly working, and reduced its blocking findings to two narrow ones: _anchored_dir_fd removes the descriptor it will return from the list before _close_all runs, so a failure closing an ancestor loses the returned descriptor entirely, with the same incomplete-cleanup shape in the policy loaders at foundation.py 18924 and 18956 and their generated equivalents; and the deletion-time replacement regressions still call the real prune to completion before swapping, so they exercise post-prune behaviour rather than replacement during traversal. The integrity review added the decisive one: holding a root descriptor does not stop the inode being renamed outside the repository, so pruning would delete from the relocated tree, and the read-only validator still checks with _anchored_lstat and then reopens through _anchored_read, where a hard link at the final generated filename is opened and read because O_NOFOLLOW does not stop hard links.

Superseded replan P22 focus (its openat2 prescription was disproved by the plan review of c0a615f and must not be implemented): four bounded repairs and no fifth approximation. Fix the descriptor ownership in _anchored_dir_fd so the returned descriptor is closed when cleanup of an ancestor fails, and apply the same correction to the policy loaders and their generated equivalents. Check st_nlink when reading a generated output, because O_NOFOLLOW does not stop a hard link placed at the final component. Make the deletion-time replacement regressions inject INSIDE the prune recursion rather than after the real prune returns, so a case named for replacement during traversal actually exercises it. And resolve paths with openat2 and RESOLVE_BENEATH through a small ctypes shim rather than approximating that guarantee: four attempts have now established empirically, and an independent review has stated, that no pure-Python construction satisfies replacement-after-check-cannot-escape, because holding a descriptor does not stop relocation and re-resolving does not stop substitution. The kernel refuses escape atomically during resolution; this environment runs Linux 6.12 and the flag exists since 5.6. Provide a documented fallback to the current anchored traversal where the syscall is unavailable, state clearly in the code which guarantee each path provides, and skip rather than silently weaken the corresponding regression when the syscall is missing.

Replan P23 focus: implement three bounded repairs and record the residual rather than chasing it. Fix the descriptor ownership so a helper that returns a descriptor still closes it when cleanup of an ancestor fails, and apply the same correction to the policy loaders and their generated equivalents. Check st_nlink when reading a generated output, because a hard link at a final component is not a path-resolution problem and no resolution flag covers it. Move the replacement regressions inside the prune recursion, and scope them to substitution of a component not yet opened, since containment after an opened inode is relocated is unachievable and is now recorded as a limitation rather than required. Do NOT implement an openat2 shim: a plan review established with kernel documentation that RESOLVE_BENEATH constrains a single pathname resolution only and cannot bind resolution to a later unlinkat, rmdir or listdir.


Superseded attempt: 20
Superseded candidate: 13aef12f9405f84de1202f018e3813bddc2948ba
Superseded verification result: foundation check 540 files PASS, foundation test PASS, unittest 83 PASS, swarm verify-candidate valid, all eight make verify targets PASS, git diff --check clean
Superseded integration result: NOT_INTEGRATED
Supersession reason: both independent reviews returned REWORK. All four planned repairs were independently CONFIRMED, including descriptor ownership on cleanup failure, st_nlink refusal on generated-output reads, complete policy-loader cleanup inlined into the emitted runtime, and substitution timing that fires before the component is opened. Every digest pin was recomputed independently and agreed. The blocking defects were coverage rather than logic. The replacement probe swallows any OSError and FoundationError and asserts no specific refusal, so it passes even when generation succeeds, which is exactly what the plan forbids; and _prune_complement treats the substituted component as an ordinary non-directory and unlinks it, so no refusal occurs at all. The output-writing substitution case required separately from the deletion case was dropped without replacement when three older probes were rewritten into two. No checked-in regression injects a close failure into _anchored_dir_fd, either policy loader or the emitted runtime, and _anchored_read has no direct hard-link regression. Three regressions mutate the live repository rather than a temporary clone, one of which moves the whole packages/policy-model root out and replaces it with a symlink. The scoped-limitation comment at foundation.py 28714 still prescribes openat2 with RESOLVE_BENEATH, which this task already established cannot close that gap.

Replan P25 focus: repair the coverage mechanism itself, not only the seven findings. The recurring failure across attempts 11 to 20 is not wrong logic but missing or vacuous coverage that leaves the suite green, so the plan is discharged by reading a 47-clause prose specification with no machine check that every clause still has a live test. Add an explicit obligation-to-test table and a meta-regression that fails when a named covering test is absent or renamed, and an AST-level regression that fails when a test wraps the system under test in an exception handler that swallows OSError or FoundationError without asserting a specific failure. Both controls must fail on the attempt-20 tree to be considered effective. Then make _prune_complement refuse a symbolic link found anywhere inside a generated root with a specific error rather than unlinking it, since a generated root legitimately contains no symbolic links and a component substituted between listing and descent is an anomaly to fail closed on. Rewrite the substitution regressions to assert that exact refusal and to assert the repository state afterwards, and cover deletion traversal and output writing as separate cases including an unprotected root. Add checked-in close-failure injections for _anchored_dir_fd, both policy loaders and the emitted runtime, and a direct hard-link regression for _anchored_read. Move every regression that mutates the live repository onto a temporary clone, following the pattern already used by test_uncommitted_canonical_change_cannot_change_generation. Correct the scoped-limitation comment to state that no Linux mechanism closes the relocation gap for a multi-step tree operation, rather than naming openat2. SOURCE_BASE_COMMIT must equal the attempt-21 checkpoint, not the attempt-20 one.

Attempt: 21
Worker branch: codex/bgow-001-01-attempt-21
Verification commands: python3 scripts/contracts/foundation.py check && python3 scripts/contracts/foundation.py test && python3 -m unittest scripts/contracts/test_foundation.py && make verify && git diff --check
<!-- SECTION:NOTES:END -->
