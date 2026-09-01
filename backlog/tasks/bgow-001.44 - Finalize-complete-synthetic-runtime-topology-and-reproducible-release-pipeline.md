---
id: BGOW-001.44
title: Finalize complete synthetic runtime topology and reproducible release pipeline
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-09-01 17:00'
labels:
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.04
  - BGOW-001.09
  - BGOW-001.27
  - BGOW-001.30
  - BGOW-001.33
  - BGOW-001.36
  - BGOW-001.39
  - BGOW-001.43
  - BGOW-001.48
  - BGOW-001.49
  - BGOW-001.50
  - BGOW-001.54
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/architecture/deployment.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/components/ops-keys.md
  - docs/delivery/README.md
  - docs/delivery/operations.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/incidents.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - Makefile
  - package.json
  - package-lock.json
  - go.work
  - go.work.sum
  - infra/platform/local
  - infra/platform/release
  - scripts/platform
  - scripts/release
  - .github/workflows/synthetic-e2e.yml
  - settings.gradle.kts
  - scripts/build/test_release_tooling.py
parent_task_id: BGOW-001
type: task
ordinal: 44000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: assemble every active component into the isolated Docker topology and complete reproducible build, verification, artifact, SBOM, provenance and release-controller execution for the exact profile.
requirement_ids: GOV-003; GOV-004; OPS-001; SEC-001; SUP-001; DAT-001–DAT-003; WAL-001–WAL-036; SRV-001–SRV-033; INC-001–INC-007
acceptance_ids: ACC-001–ACC-070
contract_ids: CTR-001–CTR-044
journey_ids: J-01–J-27
risk_ids: R-01–R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 After index freeze, build and test every active target from exact inputs and exercise exact provenance, mobile-result producer, contract, smoke, integration, security, privacy, retention, upgrade/rollback, ZAP and disabled-route paths. Teardown/destructive suites run only in disposable cloned projects, never the accepted release run. Mobile owner locks are stable inputs; Android raw apksigner reports, final-C APK/IPA/native-signature/MobSF/install results and qualification results are regenerated externally by .45 and are not inserted into or used to mutate the index.
- [x] #2 Integrated publication and retention tests prove the exact physical IPA is never present on the public object endpoint, CDN/cache or D0 archive; only authorized runner/reviewer mTLS can stream digest-verified decrypted bytes until the exact later-of boundary, after which ciphertext/metadata/DEK and restore copies are absent. They also prove Apple public approval evidence has fresh non-linkable refs and no stable workforce-derived value, with protected mapping expiry at 180 days. They further prove the protected IPA stays byte-identical and installable through the authorized path until its exact boundary, and that after crypto-erasure the public digest evidence still verifies; an install that fails before the boundary, or public evidence that stops verifying after erasure, fails. Where a network fetch, a physical device or IPA, an Android emulator, an iOS simulator or an image pull required by this criterion is unavailable in this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the validation, bounding and closure logic against real inputs, fail closed on the unresolved oracles, and reject candidate freeze and any PASS claim while that state holds, recording each missing input as a machine-enforced unresolved row naming it rather than filling it with a placeholder or zero digest.
- [x] #3 Before index freeze fetch only OSV all.zip, Trivy DB and Trivy Java DB within one trusted at-most-15-minute window. Validate the exact pinned OSV v1.8.0 schema bytes and literal one-layer OCI/config/media/title plus safe two-file archive contracts; retain every proof, schema, manifest, config and layer byte. Repeat clean Trivy rebuild/review, recompute exact preactivation and transition PENDING to ACCEPTED by changing only status/declared additions. Generate the bounded JCS index with seven owner locks/schemas, common component schema, all 38 manifests and native locks, rejecting every source/schema/state/discovery/path/kind/status/digest/mutation defect. Where a network fetch, a physical device or IPA, an Android emulator, an iOS simulator or an image pull required by this criterion is unavailable in this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the validation, bounding and closure logic against real inputs, fail closed on the unresolved oracles, and reject candidate freeze and any PASS claim while that state holds, recording each missing input as a machine-enforced unresolved row naming it rather than filling it with a placeholder or zero digest.
- [x] #4 Continue exact BGOW-001.50 context without allocating another. Keep control plane, transport, required signers, static publication and evidence live through .45 and .46, while .44 may only controlled-deploy/restart candidate workloads and run destructive/teardown suites in disposable clones. The immutable automatic exact-horizon trigger is never delayed; if required downstream work cannot finish before it, the context and affected stages reopen.
- [x] #5 Publish and verify exact baseline/indexed schemas/locks, all component manifests, complete Trivy activation/image/feed/OSV-schema/time-proof closure and authoritative zero-allowlist MobSF image/static-input plus request/result/redaction/time-proof replay mechanics as candidate inputs. Prove six-field identity including candidate-cut-record binding, successor/rollback/retention, 21-row/20-family set, SBOM/provenance/signatures and closure. No real accepted-run teardown, inactive runtime, real data, external scan egress, backup/fallback, stale feed or post-index mutation enters; make verify and diff checks pass. Reject the candidate unless every active component has a complete GOV-003 dossier covering ownership, interfaces, data, keys, trust, dependencies, verification, threat model, deployment and deviations, and every artefact those dossiers reference exists and verifies.
- [x] #6 OSV ingestion is a streaming bounded safe-ZIP verifier: compressed response at most 4 GiB, at most 2,000,000 entries, each entry at most 64 MiB and total uncompressed bytes at most 16 GiB, with all existing path/type/duplicate/UTF-8/JSON/schema rejects. Tests include a feed larger than the obsolete 4-GiB uncompressed limit and reject every cap+1 case without unbounded memory or disk extraction.
- [x] #7 Before final index/candidate freeze, materialize infra/platform/release/synthetic-e2e-v1-teardown-inventory.jcs.json and validate exact bidirectional equality against final G1 active HTTP contracts plus deployed edge route configuration and active component data inventories plus deployed Compose state resources. Classify every static route, every dynamic route/method plus fixed unknown cases and every purge surface exactly once. Require teardown_controller_artifact_sha256 to equal the accepted .50 context and canonical .36 closure manifest, resolve every controller_adapter_id to the exact surface-kind/operation/entrypoint row, then one-way CAS-seal the exact inventory SHA-256 plus run/context/controller/source binding into the .50 scheduler before candidate freeze. Record and read-back-verify the immutable seal receipt. Missing/extra/duplicate/nonconcrete/sensitive rows, closure mismatch, second seal, post-seal mutation or unsealed candidate reject and require a new run; no accepted-run teardown occurs here. Independently prove that every root, leaf, status reference, credential and retention cap resolves to the same verified BGOW-001.50 horizon; any artifact or cap resolving to a different, locally derived or extended horizon fails. Where the accepted BGOW-001.50 run context or the teardown-inventory seal run required by this criterion is absent from this sealed offline environment, the seal itself is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711, while the inventory is still materialized and both equality directions are still executed against an authoritative side derived from artefacts this task did not author.
- [x] #8 A system-wide component-to-abuse-case-to-negative-test map is produced and its security gates executed, and the candidate is rejected while any applicable case is unmapped or any Critical or High finding or exit-gate bypass is unresolved
- [x] #9 Every wire-visible value and permitted log field is inventoried for both presentation formats, and repeated cross-session, two-RP and issuer-provider collusion tests run against an explicit format-specific unlinkability strategy with declared residuals; an uninventoried stable wire value, or a collusion test that links across sessions beyond the declared residual, fails. The matrix also compares credential and status material that is not itself wire-visible, names every deliberately disclosed or linkable value with its bounded purpose and residual risk, proves no other stable cross-RP handle exists, and treats every profile outside this criterion as disabled with no unlinkability claim
- [x] #10 A complete Android and iOS diagnostics absence matrix proves by dependency, process, API, filesystem, DNS, packet and endpoint inspection that no analytics, crash, third-party SDK, upload or export, remote-support, stable install identifier or longer-than-24-hour diagnostics path exists; any surviving path fails Where a network fetch, a physical device or IPA, an Android emulator, an iOS simulator or an image pull required by this criterion is unavailable in this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the validation, bounding and closure logic against real inputs, fail closed on the unresolved oracles, and reject candidate freeze and any PASS claim while that state holds, recording each missing input as a machine-enforced unresolved row naming it rather than filling it with a placeholder or zero digest.
- [x] #11 Android and iOS upgrade tests prove transactional credential-data schema migration with crash-safe rollback, no export of non-exportable keys or key material, and rejection of a prohibited downgrade; a partially migrated store after an injected crash, any key export, or an accepted downgrade fails Where a network fetch, a physical device or IPA, an Android emulator, an iOS simulator or an image pull required by this criterion is unavailable in this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the validation, bounding and closure logic against real inputs, fail closed on the unresolved oracles, and reject candidate freeze and any PASS claim while that state holds, recording each missing input as a machine-enforced unresolved row naming it rather than filling it with a placeholder or zero digest.
- [x] #12 For every adopted upstream component the candidate records and verifies its reuse class, the reuse-versus-fork decision, the bounded dependency or fork scope, licence and SBOM disposition, synthetic hardening gaps, prohibited demo defaults and a named maintenance owner; a component missing any of those, or carrying a demo default, fails
- [x] #13 The owner-lock index validates lock *contents*, not only their presence and schema: an index containing a schema-valid provider or transport lock whose required digests are all-zero or otherwise unresolved is rejected. `scripts/release/lock_index.py` currently accepts such an index because owner-lock contents are never inspected, which was found while reviewing BGOW-001.22 after the same placeholder defect had already been closed at that task's materialisation and admission paths. Removing the check must fail exactly this case.
- [x] #14 Every component Compose profile image reference that is still unresolved at this point is given its exact digest, or the component is refused: at minimum the Keycloak, OpenBao, Nginx edge and SPIRE references in `infra/iam/compose.yaml`, which BGOW-001.06 correctly declined to invent and BGOW-001.59 deferred here by name. A profile that reaches this gate with a floating or untagged reference fails. Where a network fetch, a physical device or IPA, an Android emulator, an iOS simulator or an image pull required by this criterion is unavailable in this sealed offline environment, it is discharged by entering and enforcing the unresolved-qualification state canon defines at profile lines 7708 to 7711: implement and execute the validation, bounding and closure logic against real inputs, fail closed on the unresolved oracles, and reject candidate freeze and any PASS claim while that state holds, recording each missing input as a machine-enforced unresolved row naming it rather than filling it with a placeholder or zero digest.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Continue exact .50 context while freezing identity/horizon/key/transport and accepted locks; deploy/restart only controlled candidate workloads and isolate teardown tests in disposable clones. Fetch/validate the pinned OSV schema and literal Trivy DB/Java DB OCI archives, rebuild/review Trivy, preserve pending fields and perform only the accepted transition. Validate all 38 manifests, five-kind component/native discovery and complete MobSF static/request/result/redaction/time-proof replay closure. Materialize the exact teardown inventory by bijectively reconciling final G1 HTTP contracts/deployed edge routes and active data inventories/deployed state resources; require its controller digest and every adapter mapping to reverify against the accepted .50 context and canonical .36 closure. Before candidate freeze perform the scheduler's one-way CAS from empty to exact inventory/run/context/controller/source binding, record and read-back-verify the immutable seal receipt, then prohibit topology, inventory, controller or adapter changes. Exercise all targets with non-final clone evidence, publish every baseline/schema/lock/Trivy/feed/MobSF closure input, and leave exact-C native outputs/cut record to .45, evidence-index signing to .46 and fresh real automatic-controller/public/offline teardown evidence to .47.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-44-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: 5fa1fecbd70a1ff3077d18db3ceffc8a85619dfd
Candidate commit: 3680d4d1a509cd7843ee3bc2dba258d05189ad40
Reviewed candidate: 3680d4d1a509cd7843ee3bc2dba258d05189ad40
Review verdict: PASS
Verification result: PASS
Integration commit: 3680d4d1a509cd7843ee3bc2dba258d05189ad40

Nine criteria are executed and five rest on the enforced unresolved state, which
rejects candidate freeze and every PASS claim by name while it holds. AC#13 is
the keystone other tasks relied on all campaign: the owner-lock index now
validates lock contents recursively, rejecting all-zero, single-zero and nested
digests and unresolved sentinels by their own reasons, with no exemption left on
any path. AC#6's bounded streaming verifier is driven through its public entry
point with ZIP64, a ratio bomb, cap+1 and a logical total above four gibibytes.
AC#7 derives its authoritative side from the committed lifecycle fixture, READY
contract models, component data inventories and Compose volumes, and both
equality directions fail independently. AC#8 executes a distinct real negative
per component through the sealed gate.

Three review rounds each found the same family - the binding mechanism exists,
but the side meant to be independent or executed is not bound - and each was
repaired as a property. Content admission was skipped entirely for a repository
without a committed HEAD, and the pre-existing fixture encoded that behaviour, so
the task's scope was widened by scripts/build/test_release_tooling.py: updating a
test that asserted the defect is a consequence of fixing the control. An
inventory was compared against a source the candidate also authored. A
completeness map stood in for executed gates. Hand-authored observations stood in
for behavioural transcripts. A private helper stood in for the public path.

The last finding was the sharpest: four components were called unreachable
offline by a directory-local filename heuristic while negatives for all four
existed elsewhere in the repository. A claim of unreachability must be
established by searching the whole space where the thing could be, not only where
it conventionally lives. The search now covers 114 tracked sources across all 29
components, the other 25 mappings were re-derived and proved already correct, and
narrowing the search back turns a named test red.

Where work genuinely could not execute the worker reported BLOCKED rather than
fabricating a green candidate. Two of those blockers were real and were cleared
by a new checkpoint; the third rested on conflating "may not edit" with "may not
read", since consuming and running out-of-scope material is exactly what makes
evidence candidate-independent.
<!-- SECTION:SUMMARY:END -->
