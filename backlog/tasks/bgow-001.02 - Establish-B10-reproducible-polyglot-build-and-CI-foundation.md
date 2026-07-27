---
id: BGOW-001.02
title: Establish B10 reproducible polyglot build and CI foundation
status: Done
assignee:
  - '@claude-worker'
created_date: '2026-07-22 08:57'
updated_date: '2026-07-27 15:58'
labels:
  - foundation
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.01
references:
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/adr/ADR-001.md
  - docs/architecture/adr/ADR-002.md
  - docs/delivery/work-packages.md
  - docs/delivery/quality-gates.md
  - docs/drafts/development-environment-and-agent-isolation.md
  - baseline/versions.lock
  - docs/components/ops-platform.md
modified_files:
  - Makefile
  - settings.gradle.kts
  - build.gradle.kts
  - gradle.properties
  - gradlew
  - gradlew.bat
  - gradle
  - build-logic
  - package.json
  - package-lock.json
  - go.work
  - .devcontainer
  - .github/workflows/implementation.yml
  - scripts/build
  - scripts/check-docs
  - adapters/identity-proofing/COMPONENT.yaml
  - adapters/incident-notifications/COMPONENT.yaml
  - adapters/identity-matching/COMPONENT.yaml
  - adapters/notifications/COMPONENT.yaml
  - adapters/provider-notifications/COMPONENT.yaml
  - adapters/qtsp/COMPONENT.yaml
  - adapters/authentic-sources/COMPONENT.yaml
  - adapters/rp-access-ca/COMPONENT.yaml
  - adapters/rp-registration-ca/COMPONENT.yaml
  - adapters/payment-sca/COMPONENT.yaml
  - adapters/support-reporting/COMPONENT.yaml
  - apps/android-wallet/COMPONENT.yaml
  - apps/ios-wallet/COMPONENT.yaml
  - apps/selfcare-portal/COMPONENT.yaml
  - apps/verifier/COMPONENT.yaml
  - infra/evidence/COMPONENT.yaml
  - infra/iam/COMPONENT.yaml
  - infra/key-management/COMPONENT.yaml
  - infra/observability/COMPONENT.yaml
  - infra/platform/COMPONENT.yaml
  - packages/contracts/COMPONENT.yaml
  - packages/policy-model/COMPONENT.yaml
  - packages/rp-sdk/COMPONENT.yaml
  - packages/testkit/COMPONENT.yaml
  - services/attestation-provider/COMPONENT.yaml
  - services/catalogue/COMPONENT.yaml
  - services/incident-orchestration/COMPONENT.yaml
  - services/pid-provider/COMPONENT.yaml
  - services/provider-registry/COMPONENT.yaml
  - services/rp-registry/COMPONENT.yaml
  - services/status-service/COMPONENT.yaml
  - services/transparency-service/COMPONENT.yaml
  - services/trust-publication/COMPONENT.yaml
  - services/validation-service/COMPONENT.yaml
  - services/verifier/COMPONENT.yaml
  - services/witness-service/COMPONENT.yaml
  - services/wallet-provider/COMPONENT.yaml
  - services/wallet-unit-services/COMPONENT.yaml
  - adapters/authentic-sources/compose.yaml
  - adapters/identity-proofing/compose.yaml
  - adapters/incident-notifications/compose.yaml
  - adapters/rp-access-ca/compose.yaml
  - adapters/support-reporting/compose.yaml
  - apps/android-wallet/compose.yaml
  - apps/ios-wallet/compose.yaml
  - apps/selfcare-portal/compose.yaml
  - apps/verifier/compose.yaml
  - infra/evidence/compose.yaml
  - infra/iam/compose.yaml
  - infra/key-management/compose.yaml
  - infra/observability/compose.yaml
  - infra/platform/compose.yaml
  - packages/contracts/compose.yaml
  - packages/policy-model/compose.yaml
  - packages/rp-sdk/compose.yaml
  - packages/testkit/compose.yaml
  - services/attestation-provider/compose.yaml
  - services/incident-orchestration/compose.yaml
  - services/pid-provider/compose.yaml
  - services/rp-registry/compose.yaml
  - services/status-service/compose.yaml
  - services/transparency-service/compose.yaml
  - services/trust-publication/compose.yaml
  - services/validation-service/compose.yaml
  - services/verifier/compose.yaml
  - services/wallet-provider/compose.yaml
  - services/witness-service/compose.yaml
parent_task_id: BGOW-001
type: task
ordinal: 3000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Foundation gate: B10
Blocking decisions: none

Outcome: provide pinned Gradle, npm and Go workspaces, deterministic root verification targets, the canonical Docker-in-Docker development entry point and minimal CI over an empty implementation skeleton.
requirement_ids: GOV-001; GOV-003; GOV-004; SEC-001; SUP-001
acceptance_ids: ACC-026; ACC-035; ACC-036; ACC-041
delivery_gate_ids: DOR-009; DOR-011; DOD-001; DOD-002; DOD-004–DOD-006
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Pinned JDK/Gradle/npm/Node/Go toolchains build and test from a clean checkout through repository-owned Docker entry points
- [x] #2 GitHub Actions verifies or provisions its locked manager runtime, executes the same locked root commands, and keeps the existing Backlog, automation and generated-agent drift checks green
- [x] #3 Materialize exactly one tracked regular RFC-8785-JCS/YAML-1.2-JSON-subset COMPONENT.yaml at every one of the 38 machine-registry paths within this task's declared scope. Exactly 29 active rows carry SYNTHETIC_E2E_V1 and at least one normalized native-lock row; 9 inactive rows carry empty overlay/lock arrays. Discovery, common-schema validation and five-kind/53-fixed-row fixture checks reject missing, unknown, duplicate, wrong ID/path/activation, symlink, untracked, non-JCS, shared-kind or native-registration drift.
- [x] #4 scripts/build/toolchains.lock.json validates against its indexed schema/common owner header and records the sole authoritative MobSF row. The row binds the complete image closure, four .02-owned policy/config/command/rule files, and exact path/digests of both G1-owned mobile-static-assessment-request-v1.schema.json and mobile-static-assessment-result-v1.schema.json. The no-shell offline command mounts exact artifact, request, accepted qualification/toolchains locks and trusted-time proof; wrapper validates all digests and copies only an allowlisted .apk/.ipa filename into tmpfs. Config covers exactly two Android APKs and the physical iOS IPA, allowlist is empty, Critical/High/Medium/Unknown fails, raw output is deleted, and unresolved closure/schema/request/rule/config/redaction/count drift, floating input or runtime network rejects.
- [x] #5 Every one of the 38 registry components binds to its exact expected native-lock set through a declared per-component mapping that is independent of manifest content, enforced in scripts/build/component_registry.py. Independent means the mapping is not derived from the manifest it validates: a manifest may not be the authority for which native lock belongs to its own component. Validation rejects a manifest whose native lock is individually valid but attributed to the wrong component; the exact 38/29/9 counts and the global native-lock union are not sufficient evidence of attribution. Executed negative fixtures cover at least one valid-but-misattributed native lock.
- [x] #6 Exactly one repository-owned scaffold-level compose.yaml exists at each of the 29 active registry component roots and is structurally verified over the empty component skeleton by a repository-owned check that runs in local and CI verification, satisfying the WP-10 build-foundation READY prerequisite before the G2 task. The nine inactive components have no profile. These are bounded skeleton profiles only: they are not DOD-011 deployable runtime evidence, they do not require component inner images to exist yet, and they do not implement the isolated transport, network or admission plane owned by BGOW-001.05.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Create minimal polyglot workspaces and consume current G1 contracts. Materialize all 38 registry COMPONENT.yaml files in their exact paths, then discover root-direct/exact-prefix Git-index native locks with exclusions and classification precedence and fixture-test the five kinds/53 fixed rows. Materialize toolchains.lock.json and exactly one authoritative MobSF row; produce four digest-bound policy/config/no-shell-command/rule-inventory files, reference both G1 request/result schemas, and wire the exact request/artifact/qualification/toolchains/time-proof command dataflow with zero allowlist and complete offline OCI closure. Pin devcontainer and CI/security tools, then execute SBOM/licence/provenance and clean rebuild tests. B10 emits no Trivy verdict: the optional non-reusable FOUNDATION_DIAGNOSTIC is omitted here because .04 owns the locked Trivy input and .44 owns activation of final release inputs. Never edit baseline or claim release trust; .04 validates publication, .48/.49 consume the row, .44 activates final release inputs. Registry validation must prove exact component-to-native-lock attribution, not merely that every active component carries some valid lock and that the global lock union matches: bind each registry path and component ID to its exact expected native-lock set through a declared per-component mapping that is independent of manifest content, which is the input the finding attacks: a manifest may not be the authority for which native lock belongs to its own component, enforce that mapping in scripts/build/component_registry.py, and execute negative fixtures in which an individually valid native lock is attributed to the wrong component. docs/delivery/work-packages.md lines 120 to 128 include repository-owned component Docker Compose profiles in the WP-10 build-foundation READY set, and that milestone unlocks only the G2 task, so this task delivers them before BGOW-001.03. docs/components/ops-platform.md lines 29 to 35 and docs/architecture/implementation-technology-stack.md lines 92 to 99 say every component owns a bounded repository-owned Compose profile, and docs/delivery/work-packages.md lines 521 to 524 exempt the nine inactive components, which fixes the population at the 29 active registry components. No current document states a filename, so this task adopts the Docker Compose default name at the component root: exactly one compose.yaml at each of the 29 active component roots, all of which are declared in modified_files. These are scaffold-level profiles verified structurally over the empty component skeleton; they are not DOD-011 deployable runtime evidence and do not implement the isolated transport, network or admission plane owned by BGOW-001.05, whose exact paths under infra/platform/local remain that task's. Three of the 29 roots, packages/contracts, packages/policy-model and packages/testkit, are also roots that BGOW-001.01 populates, so B10-owned files sit alongside G1 output. The cross-task invariant is that G1 generation never deletes or modifies a B10-owned file under those roots, whether that file already exists or is added later. How BGOW-001.01 achieves that invariant is its own decision and this plan does not prescribe it, because prescribing another task's mechanism previously turned a better design in that task into an apparent scope violation. The invariant holds for a file that does not yet exist, so the ordering .01 before .02 is sound. The adjacent per-component Dockerfile and inner-image requirement in those same passages is not part of the WP-10 build-foundation READY list and stays with each component's own implementation task; B10 profiles must therefore be structurally verifiable without requiring those images to exist yet. ADR-002 lines 94 to 95 permit this because the contracts come from BGOW-001.01 and this task creates the component scaffold before its own profiles.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Superseded evidence (immutable; not current acceptance):
Superseded attempt: 1
Superseded base: 8f26355d6bfaa62c2deaafa755cb139e968631f4
Superseded review verdict: STALE_TASK_NO_CANDIDATE
Supersession reason: canonical Trivy trust staging changed before B10 dispatch.

Superseded attempt: 2
Superseded base: 571f1f65b2494db0c69d1ad52ed3ab0cc2b4fd2c
Superseded candidate: 303e4ac6dfb322778eee7db1ecbb5f0e67882958
Supersession reason: full make verify exposed the pre-existing final-LF gate contradiction for exact RFC-8785 JCS bytes; implementation was preserved unchanged.

Superseded plan refresh P: ef014963e89348883a333e044256b9be4ff147dd
Superseded fresh semantic plan review: PASS bound to ef014963e89348883a333e044256b9be4ff147dd

Superseded attempt: 3
Superseded base: f3481ea00854acdef4bae12892ef432dac3e2b86
Superseded candidate: a4e5aedbc02b25b772188a6a2faa242f2e458f7b
Superseded reviewed candidate: a4e5aedbc02b25b772188a6a2faa242f2e458f7b
Superseded review verdict: REWORK
Superseded verification result: make verify and git diff --check PASS
Supersession reason: independent review found MobSF process termination and WORK_ROOT deletion failures were suppressed, allowing accepted output without mandatory confirmed shutdown/raw-state deletion.

Superseded attempt: 4
Superseded worker branch: codex/bgow-001-02-attempt-4
Superseded reuse source: rebase and amend the complete verified attempt-3 candidate a4e5aedbc02b25b772188a6a2faa242f2e458f7b; do not recreate any accepted functionality.
Superseded implementation focus: make MobSF shutdown and raw-state cleanup fail closed before publication, remove partial result/redaction output on cleanup failure, and add negative termination/deletion tests.
Superseded verification commands: make verify && git diff --check
Superseded base: 0512d4134ce4a54affccf24a4c5ee66daa6a2526
Superseded candidate: 955aee133b2f36c26056cca022306402de78fab2
Superseded reviewed candidate: 955aee133b2f36c26056cca022306402de78fab2
Superseded review verdict: PASS
Superseded verification result: PASS
Superseded integration commit: 955aee133b2f36c26056cca022306402de78fab2
Superseded Done state commit: 97ce01c61b8e8fe30d387bc88673f245b7687e57
Superseded canonical input-set digest: 546dc9476bee9f5054a11cdfe111b6f8ebd34ff77b39ca16d5c88193d1f8b301
Superseded canonical source base: 4c19af0ece16521cf13024162bb8da96723da9da
Superseded ADR-002 SHA-256: 3bcd9e39f4063896eb0b0b56cf74f8cc59dfa2e4648fafe14a2948e02e3e7086
Superseded final-summary narrative: Verified on the exact candidate with make verify and git diff --check. Independent review reconfirmed all four acceptance criteria, 38 component manifests with 29 active and 9 inactive rows, 53 fixed registrations and 3 native locks, exact pinned G1 schema bindings, MobSF fail-closed cleanup and 24-layer OCI closure, real polyglot workloads, deterministic evidence, and strengthened cold/warm/alternate/no-cache reproducibility.
Supersession reason: the accepted B10 result consumes stale G1 bindings after ADR-002 changed; the former candidate and verification remain immutable history but are no longer current acceptance.

Post-acceptance devcontainer repairs already on the campaign branch (preserve, do not revert): 7948b9cbd1c94dd3582cb6a4be226bad8fd1e9ed aligned the executable devcontainer mount contract with amended ADR-002 point 7, and 10b8875d687d95351e23b6b3adbdcf66a2c14d58 added a top-level property allowlist after an independent adversarial review found runArgs, workspaceMount and initializeCommand bypassed the mount contract. The reactivated attempt must keep both and must keep the two agent-state volumes, the read-only host SSH mount, the VS Code customizations and the seeded first-run defaults working.

Current canonical input-set digest: bc88a3f97c20083158240a909a8e53f570ceb11c7c91b381645d6444273e1078
Current ADR-002 SHA-256: 7287e5cb58bfebb7e0e28e77847cb8381baa718ad37ef4cd7bc4751185d885f4
Replan focus after canonical refresh: after refreshed G1 is Done, create attempt 5 from a fresh task-only checkpoint and rebuild and revalidate every exact G1 schema, digest and registry binding consumed by B10. Preserve prior implementation only where it is proven compatible with the regenerated G1 output; publish a fresh candidate and obtain a fresh review.
Verification commands after reactivation: make verify && git diff --check

Independent security finding carried over from the BGOW-001.01 attempt-12 review of candidate 1fa4a55dd415ee18f0688e5639deca457698fcba: scripts/build/component_registry.py does not prove exact component-to-native-lock attribution. validate_manifest and the global native-lock union accept a manifest whose native lock is valid but wrong for that component; the reviewer reassigned PKG-CONTRACTS from gradle/verification-metadata.xml to package-lock.json in memory and schema validation, manifest validation and the exact 38/29/9 global union all still passed. Carefully wrong manifest content therefore misattributes dependency provenance while satisfying every current registry check. Required fix in this task: bind each registry path and component to its exact expected native-lock set, or to a separately trusted per-component mapping digest, enforce that mapping in the registry, and add negative tests for a valid-but-misattributed lock. Registry attribution semantics are BGOW-001.02-owned; BGOW-001.01 owns only the manifest-schema digest pin at scripts/build/component_registry.py line 22.
Attempt: 5
Worker branch: codex/bgow-001-02-attempt-5
Verification commands: make verify && git diff --check

Pre-dispatch assessment at HEAD, established by reading the repository rather than by trusting the superseded notes: BGOW-001.02 has NO stale G1 bindings. The BGOW-001.01 refresh at db19d16 already rewrote every file in this task that carries a G1 digest, and each recorded digest re-verifies byte-exact. The replan note's "rebuild and revalidate every exact G1 schema, digest and registry binding" is therefore already discharged for the statically checkable set; what remains is re-running the Docker-dependent proofs. Acceptance criterion 3 is satisfied at HEAD: 38 tracked COMPONENT.yaml, all exact JCS, registry reports 38 manifests with 29 active and 9 inactive, 53 fixed rows and 3 native locks. Acceptance criteria 1 and 2 have complete pinned machinery; only their end-to-end execution is unproven. The genuinely outstanding work is acceptance criterion 5, whose security finding was reproduced by execution, and acceptance criterion 6, where none of the 29 compose.yaml files exists and no structural check exists.

Plan-review findings recorded, not applied, because the plan passed review and must not be edited after PASS. The acceptance criterion 5 gloss says the mapping must not be derived from "the manifest it validates"; a mapping derived collectively from all 38 manifests would satisfy that wording while still reproducing a swap, so the intended reading is not derived from ANY component manifest, and the executed misattribution fixture is what actually closes it. The BGOW-001.01 plan at its line 221 still says two component roots where the shipped generator says three; the statement is under-inclusive rather than false and the obligation it carries is root-count-agnostic and discharged for all three, so it is recorded rather than reopened. The rewritten plan sentence in this task splices its justification into the middle of an imperative list and is awkward to read while remaining individually unambiguous. The carried-over security finding in these Notes still uses the retired "separately trusted" wording; acceptance criterion 5 governs.

Forward risk recorded for BGOW-001.08 and BGOW-001.44: once this task installs an exact per-component expected native-lock mapping inside scripts/build/component_registry.py, a later task that introduces new native locks cannot register them without editing a file outside its declared scope. BGOW-001.08 will add Go module locks for the transparency and witness services and declares no scripts/build path. Widen that task's scope by that one path in its own plan commit before dispatch rather than discovering it as a red gate.

<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:FINAL_SUMMARY:BEGIN -->
Attempt: 5
Assigned base: 17308f691c5b42b9c2959e90cc9f0f6d3f753cb7
Candidate commit: e48dcb8483604c90f6c1e82dda04215f2ce7e5c3
Reviewed candidate: e48dcb8483604c90f6c1e82dda04215f2ce7e5c3
Review verdict: PASS
Verification result: PASS
Integration commit: e48dcb8483604c90f6c1e82dda04215f2ce7e5c3

Two independent reviews of the exact candidate returned PASS with zero blocking findings. Both ran the full declared chain in fully populated worktrees: make verify exit 0 across all eight targets, including a from-scratch MobSF image rebuild whose 24-layer closure and manifest matched the pin, the reproducibility target across cold bootstrap, warm cache, restart, a different checkout path and mtime and a no-cache rebuild, and git diff --check clean both in the worktree and across the range.

The carried-over security finding is closed by construction rather than by detection. The registry declaration is now the sole authority for which native lock belongs to which component, and because every manifest field is pinned against that declaration and the loader demands exact RFC 8785 octets, the only COMPONENT.yaml that validates for a component is the canonical rendering of its own declaration. Misattribution is not a state a manifest can express. A reviewer reproduced the original escape against the base and confirmed it is accepted there and rejected here, then proved uniqueness exhaustively: 38 components against all eight subsets of the three native locks, 304 manifests, exactly 38 accepted and zero wrong attributions. Ten further evasions were refused, including a smuggled field inside a lock row, a unicode-escaped path, a duplicate JSON member and unsorted keys. The negative fixture that matters rotates attribution across all 29 active components while leaving the global union unchanged, which is precisely what an authority derived collectively from the manifests would accept.

The worker wrote a whole-manifest byte-equality backstop and then removed it rather than ship it, because the preceding per-field checks make it unreachable and no test could kill it.

Twenty-nine scaffold compose profiles exist at the active component roots and none at the nine inactive ones, structurally verified by a repository-owned check wired into both local and CI verification. A reviewer confirmed Docker Compose itself accepts all 29, that swapping two profiles and that a malformed profile are both rejected, and that no Dockerfile or inner image is read. Cross-task consistency holds: foundation.py check still validates the same 540 files, the generator's deletion roots contain no component root, and its non-generated exemptions already cover the three profiles that sit inside its detection roots.

Tests went from 38 to 84 with none removed. Every changed test was verified to fail when its property is broken: the worker ran 66 mutation pairs and a reviewer ran a further 37 and 10, each with an unmutated control first, and every anchor was asserted unique before substitution so no mutation hit the wrong site.

Recorded non-blocking findings and forward risks. The compose population check demands exact set equality over every tracked path with a Compose basename, so a later task adding a profile outside the 29 component roots fails the gate: BGOW-001.05's infra/platform/local transport profile is the concrete case, and BGOW-001.10, .12 and .28 cannot extend the frozen seven-field service body either. The same shape applies to native locks for BGOW-001.08. Each needs one extra declared path in its own plan commit before dispatch. The declared attribution is proven unforgeable but not proven semantically correct: APP-IOS is declared with the Gradle lock while the technology stack makes iOS a Swift package component, the candidate froze the assignment the 38 manifests already carried rather than choosing a new one, and no current document maps components to native-lock files. Revisit when real per-component locks land. An untracked nested profile below a component root is not detected, which is outside the criterion. The golden attribution table in the tests restates the declaration, so it catches an unintended edit but cannot catch an originally wrong assignment.

Reviewer PASS is a procedural, unauthenticated assessment. This is engineering completion of the task, not certification, conformity or production approval. The SBOM, provenance and MobSF outputs are labelled diagnostic and are not release evidence.
<!-- SECTION:FINAL_SUMMARY:END -->
