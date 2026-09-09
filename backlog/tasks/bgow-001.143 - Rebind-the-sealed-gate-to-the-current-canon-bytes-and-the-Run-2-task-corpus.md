---
id: BGOW-001.143
title: Rebind the sealed gate to the current canon bytes and the Run 2 task corpus
status: To Do
assignee:
  - claude-opus-max
created_date: '2026-09-09 09:04'
updated_date: '2026-09-09 20:35'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.01
  - BGOW-001.02
  - BGOW-001.03
  - BGOW-001.22
  - BGOW-001.62
  - BGOW-001.80
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - baseline/versions.lock
  - docs/delivery/work-packages.md
  - docs/components/adp-reg.md
  - docs/requirements/services.md
  - docs/architecture/interfaces.md
  - docs/components/ops-obs.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/components/adp-rp-access-ca.md
  - docs/architecture/security-and-privacy.md
  - docs/integrations/ext-rp-access-ca.md
  - docs/components/ops-keys.md
modified_files:
  - scripts/build
  - integration/release
  - infra/key-management
  - infra/evidence
  - integration/control-plane
  - adapters/authentic-sources/condition-catalog.json
  - infra/observability/condition-ledger.tsv
  - scripts/release/SECURITY-EXIT.json
  - adapters/rp-access-ca/control-matrix.tsv
parent_task_id: BGOW-001
type: task
ordinal: 143000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the sealed gate is green again at the head of Run 2: every first-party site that froze a canon byte, a canon line anchor or a repository cardinality read from the working tree - the baseline versions-lock digest carried by the toolchains lock and its dependants, including the security-exit fixture identities that consume the derived MobSF manifest, the backlog task-file corpus oracle, the ADP-REG catalogue source-phrase snapshot, and the OPS-OBS ledger source-phrase snapshot - is re-derived from the bytes it claims to describe, so the first implementation candidate can pass its own declared verification within its own scope and no later task repairs an earlier candidate's mandatory gate.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates. This task adds no behaviour: it only re-derives frozen bindings that the accepted canon batch invalidated, so the first Run 2 candidate has a green gate to build on. The ADP-REG and OPS-OBS output exceptions refresh only canonical source phrases needed by their existing byte-identity gates; the ADP-RP-ACCESS-CA output exception re-resolves only the 22 existing canonical_anchor cells and otherwise preserves its matrix, consumer, executable tests and runtime behavior. Later component behavior stays with its component tasks, with protected audit/evidence reads exclusively owned by BGOW-001.132.
requirement_ids: SUP-001; GOV-003; GOV-004; SEC-001
acceptance_ids: ACC-014; ACC-041
contract_ids: CTR-021; CTR-037
component_ids: OPS-PLATFORM; OPS-KEYS; OPS-EVIDENCE; ADP-REG; OPS-OBS; ADP-RP-ACCESS-CA
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The toolchains lock's baseline binding equals the SHA-256 of the tracked baseline/versions.lock at the candidate, and every site that binds either that digest or the toolchains-lock digest moves with it in the same candidate: the lock itself, the foundation image entry point's expected lock digest, the offline mobile-assessment wrapper's baseline guard and the semantic-lab lock-digest fixture. Each stays an exact binding whose failure message names its source. The six toolchain entries and the upstream MobSF parent, version, policy, config, command, rule inventory and schema input bytes remain unchanged. The repository-owned assessment image is rebuilt from the changed wrapper, its exact container_manifest_sha256 is re-derived, and every consumer of that derived manifest and the resulting toolchains-lock digest is rebound in the same candidate. A deliberately wrong digest is demonstrated to fail the lock verifier. The scripts/release/SECURITY-EXIT.json allocation is limited to re-deriving negative_case_id for MOBSF_COORDINATED_LOCK_DRIFT, MOBSF_MALFORMED_FINDING, MOBSF_NONPASS_PUBLICATION and SECURITY_EXIT_MAPPING_OR_GATE_BYPASS from the exact current fixture bytes and unchanged expected rejections. Every other byte of that record, every abuse-case/criterion/test mapping, fixture builder, expected rejection, validator and deletion oracle remains unchanged; the existing mapping control/deletion test must pass for the entire record.
- [ ] #2 The release run-context oracle no longer carries the superseded baseline digest as a constant or as a test expectation: the constant and every fixture and oracle that asserted it are re-derived from the tracked baseline/versions.lock, and a test proves the oracle still fails when the file and the binding disagree
- [ ] #3 The backlog task-file corpus oracle is derived from the corpus it reads rather than retyped: it enumerates the tracked task files, asserts the properties it exists to assert (every file parses, every admitted differential field resolves, no duplicate or empty file) and reports the observed cardinality in its own output instead of freezing a number that a later ledger commit invalidates; a corrupted or unparsable task file still fails it, and that failure is demonstrated
- [ ] #4 The candidate enumerates every remaining first-party site that binds a canon byte, a canon line anchor or a repository cardinality read from the working tree, re-derives each one, and records that enumeration beside the sealed-gate output that proves it green. No such site is left for a later candidate: a site found outside this task's declared paths blocks this task with that exact path named rather than being deferred. The ADP-RP-ACCESS-CA output exception is exactly adapters/rp-access-ca/control-matrix.tsv: all 22 canonical_anchor cells are re-derived against the intended current docs/baseline control for their unchanged control_id and test_name, with exact resolved source text recorded beside the sealed-gate output and the path included in a functioning exhaustive anchor inventory. If every intended current anchor already equals the base, the file remains byte-identical and the evidence records that no-op re-derivation. Every control_id, test_name, consumer, executable refusal test and runtime behavior stays unchanged. The ADP-REG output, adapters/authentic-sources/condition-catalog.json, is regenerated by its unchanged authoritative generator over the current canonical source phrases; the candidate proves every field outside conditions[*].canon.phrase is identical to the base, every retained anchor still names its intended current source, and the existing byte-identity oracle passes on the refreshed output and rejects a deliberately corrupted copy after a passing control. The generator, condition classifications, predicates, owners, runtime behavior and test oracles are unchanged; functional FULL component changes remain with their later component tasks. The OPS-OBS exception is exactly infra/observability/condition-ledger.tsv: only the canon_phrase_utf8_base64 cells for R-CTR-001, R-CTR-002 and R-CTR-003 are re-derived from the current exact CTR-037 source bytes at their retained anchors. Every identifier, source, anchor, other row and column, deferrals.tsv, loader, classification, owner, predicate, runtime, test and oracle stays identical to the base. The candidate proves exact live-source byte identity for all 84 rows and demonstrates the unchanged compiled oracle rejects a deliberately corrupted copy after a passing control. Functional protected-read implementation remains exclusively with BGOW-001.132.
- [ ] #5 The sealed gate (run-target.sh verify, verify-build-foundation, git diff --check) is green on the candidate, the count of test names is not lower than at the base, and no test is deleted, skipped or weakened to reach green
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as every Run 2 demo flow, each of which is built on this green gate in the Tier A demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Start from the exact failures the accepted canon batch left: run the lock verifier, the build-foundation checks and the release and platform suites read-only and record every red check. Re-derive the baseline binding in the toolchains lock and move the entry-point, mobile-assessment and semantic-lab bindings with it. Rebuild the repository-owned MobSF assessment image after changing its wrapper, preserving its upstream parent/version and all policy/config/command/rule/schema inputs; bind the new exact derived manifest in the authoritative row and every verifier/release consumer, then close the resulting toolchains-lock digest bindings. Re-derive the three declared MobSF negative_case_id values and the dependent SECURITY_EXIT_MAPPING_OR_GATE_BYPASS negative_case_id in scripts/release/SECURITY-EXIT.json from the exact current fixtures and unchanged expected rejections, preserving every other record byte and all fixture builders, mappings, validators and deletion oracles. The existing bypass fixture removes its own last mapping and includes the three changed MobSF identities, so its dependency is finite and must close in the same candidate. Prove the existing whole-record control/deletion test passes. Re-derive the run-context baseline oracle and the backlog corpus oracle from the bytes they describe rather than from a retyped constant. Regenerate only the authentic-source condition catalogue output with its unchanged generator, preserving all non-phrase fields and validating the retained source anchors; demonstrate that the existing byte-identity oracle still rejects a corrupted output. Re-derive only the three declared OPS-OBS canon_phrase_utf8_base64 cells from the exact current CTR-037 bytes at their unchanged anchors, preserve every other byte and the existing loader/oracle, and prove all 84 live-source comparisons plus corrupt-copy rejection after a passing control. Do not implement the protected-read behavior owned by BGOW-001.132. Then sweep for every other working-tree canon binding, re-derive it, and prove the whole gate green with the enumeration attached. Contract regeneration and the FULL topology belong to the following tasks. Re-resolve all 22 ADP-RP-ACCESS-CA control-matrix path:line anchors to their intended current canonical controls, changing only canonical_anchor cells if an intended line differs and preserving the matrix consumer, control/test identities, executable refusals and runtime behavior; record every exact resolved source line and include the path in a corrected exhaustive digest/anchor/cardinality sweep that executes all three passes.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 4
Worker branch: codex/bgow-001-143-attempt-4
Verification commands: PATH=/workspaces/bg-open-wallet/.venv/bin:$PATH make verify (including scripts/build/run-target.sh verify and make verify-build-foundation); git diff --check; git diff --check HEAD^ HEAD; focused passing controls followed by exact-property mutations for every added or changed regression, in external home scratch copies; own-output automated smoke and base/candidate test-name comparison.

Attempt 1 returned BLOCKED without a candidate at fe92aacc364f5462949adb8fc78384f1798e6297: the required sealed gate reaches :adp-reg:conditionTest and its unchanged byte-identity oracle rejects adapters/authentic-sources/condition-catalog.json after the accepted canon changes. The worker was stopped and its 12-file in-scope diff preserved on codex/bgow-001-143-attempt-1. Evidence: /home/vscode/bgow-scratch/run2/evidence-bgow-143-a1/C1-run-target-verify.log and BLOCKER-adp-reg-condition-catalog.log. A bounded manager triage identified a missing early output-only rebinding allocation; this task returns to To Do for committed-plan validation and fresh semantic review before attempt 2. No mandatory gate was waived and no candidate was integrated.

Exact P5 a75ff22a2746737176b354cfdbf6feb071ba876a received planning REWORK with one BLOCKING F1 finding and zero NON-BLOCKING findings: infra/observability/condition-ledger.tsv has three stale CTR-037 source-phrase cells read by the registered OPS-OBS byte oracle. The completed review is /home/vscode/bgow-scratch/run2/p5-review-result.md. A bounded manager triage found a routine missing early source-binding allocation; P6 adds only this output path and its narrow three-cell constraint. ADP-REG source-phrase repair and all other prior planning areas remain fixed. The task stays To Do pending clean validation and fresh semantic PASS/preflight; the next activation remains attempt 2. No A2 or candidate exists, and no required gate is waived.

Attempt 2 activation: exact P6 5828d978bddc8821d7a75cc0a145cfd61e6f9a62 passed clean validation, fresh independent semantic review with zero findings and dispatch preflight. The reviewed task contract is unchanged. The preceding paragraphs record the stopped first attempt and planning history; this activation starts the next monotonic attempt. Prior planning area F1 is fixed at P6; no implementation candidate review has occurred. Reuse the verified preserved first-attempt patch only after independent inspection at the new assigned base, then complete both source-phrase refreshes and all outstanding candidate verification. Evidence: /home/vscode/bgow-scratch/run2/p6-review-result.md and preflight-P6-dispatch.json.

Attempt 2 returned BLOCKED without a candidate at 20a83c0d09b918e67b47a9680c4bc989dcc5d36d. Its mandatory verify-build-foundation run executed 335 tests and failed six subtests: three MobSF fixture identities in scripts/release/SECURITY-EXIT.json, each in control and deletion phases. The isolated exact-base control passed; this was caused by the required derived-image/lock rebinding, not a pre-existing failure. The worker is stopped and its 14-file patch is preserved on codex/bgow-001-143-attempt-2 and at /home/vscode/bgow-scratch/run2/143-a2-preserved.patch (SHA-256 20d191fca08be9ef8963560a90a53d2e859487dc7360393401212f02e287ac75). Evidence: /home/vscode/bgow-scratch/run2/143-a2-blocked-result.md and evidence-bgow-143-a2/C1-verify-build-foundation.log. The one bounded manager triage in /home/vscode/bgow-scratch/run2/p7-bounded-triage.md found an omitted indirect AC1 consumer allocation. P7 adds only the exact record path and three-field preservation constraint; requirements, canonical sources and all gates are retained. The task returns to To Do for clean validation and fresh semantic PASS/preflight before monotonic attempt 3. The repeated area is first-gate scope feasibility; no implementation candidate review or integration occurred. The prior source-phrase allocations remain fixed. The unconsumed IDP descriptive catalogue observation is recorded with existing owner BGOW-001.121 in /home/vscode/bgow-scratch/run2/143-a2-binding-classification.md; no actual live binding or mandatory gate is deferred.

Attempt 3 activation: exact P7 3ab15568c0a9f90114acb1f380b5e645548fe387 passed clean validation, fresh independent full-current-canon semantic review and dispatch preflight. The reviewed task contract is unchanged. The completed bounded triage after attempt 2 resolved the omitted indirect MobSF fixture-identity consumer allocation; first-gate feasibility remains the prior repeated review area, not a new requirement. Reuse the preserved 14-file A2 patch only after independently checking it against the new assigned base; complete the three recorded identity rebindings and every outstanding candidate gate and regression proof. No previous implementation candidate was accepted or reviewed. Evidence: /home/vscode/bgow-scratch/run2/p7-review-result.md, p7-bounded-triage.md and preflight-P7-dispatch.json. Any deferred descriptive IDP observation must remain explicitly routed to BGOW-001.121 in the final handoff.

Attempt 3 returned BLOCKED without C at bbc21b2adcf622dfdd0de485bfdf44effe1628ab. The three authorized MobSF identities are re-derived and their six prior failures are resolved; the unchanged entire-record mapping test now reports exactly two failures for SECURITY_EXIT_MAPPING_OR_GATE_BYPASS, control and deletion. That last mapping hashes the current record with its own row removed, so it depends finitely on the other 53 rows, including the three changed MobSF identities. Independent serialization reproduces the committed base identity and derives the changed fourth identity; evidence is /home/vscode/bgow-scratch/run2/evidence-bgow-143-a3/E4-bypass-case-id-derivation.log and E5-mapping-test-candidate.log. P7 semantic PASS missed this transitive fixture consumer; the repeated area remains first-gate derived-consumer closure. The worker is stopped; its 15-file patch is preserved at /home/vscode/bgow-scratch/run2/143-a3-preserved.patch, SHA-256 20b2a54bc2a6ea3dacc633d11b25c4e0c2043d18bb99418d7bf1c22ca5738d68, with full result /home/vscode/bgow-scratch/run2/143-a3-blocked-result.md. A3 independently rebuilt and verified the changed MobSF image; no candidate was accepted or integrated and all remaining final gates remain required. The single bounded triage before a fourth attempt is /home/vscode/bgow-scratch/run2/p8-bounded-triage.md. P8 adds only the fourth field to the same declared record allocation, retaining every oracle, every other record byte, canonical source and acceptance requirement. The task returns to To Do for clean validation and fresh full-current-canon semantic PASS/preflight before monotonic attempt 4; no new attempt has been activated.

Attempt 4 activation: exact P8 a9b486bd093453f3f726d67d9b54819ee05642bc passed clean validation, fresh independent full-current-canon semantic review and dispatch preflight. The reviewed task contract is unchanged. The completed bounded triage before attempt 4 resolved the omitted fourth aggregate fixture identity in the same declared security-exit record; first-gate derived-consumer closure remains the repeated review area. Reuse the preserved 15-file A3 patch only after independently checking it against the new assigned base. It already repairs the three direct MobSF identities and has successful unchanged-wrapper image rebuild evidence; complete the fourth recorded identity rebind and every outstanding candidate gate and regression proof. The manager external-input feasibility probe passed all 54 unchanged control/deletion cases and rejected deliberate corruption of only the fourth id in exactly its two comparisons; this is planning evidence, not final candidate acceptance. No previous implementation candidate was accepted or reviewed. Evidence: /home/vscode/bgow-scratch/run2/p8-review-result.md, p8-bounded-triage.md and preflight-P8-dispatch.json. Any deferred descriptive IDP observation must remain explicitly routed to BGOW-001.121 in the final handoff.

Attempt 4 produced exact candidate 4b5b3fcb8033d655af8a71adba6b418b77838fb9 on base af976f3ceeb0b5236b78c21ee5071c90bea9818c. All exact-C gates and representative mutation controls passed, but fresh independent exact-candidate review returned REWORK with one BLOCKING F1 and zero NON-BLOCKING findings: adapters/rp-access-ca/control-matrix.tsv contains 22 live working-tree canon-line anchors consumed by RpAccessCaTest, yet the path was outside the committed scope and omitted from the AC4 enumeration; the supporting evidence-only exhaustive sweep also failed in its anchor pass. The candidate remains unintegrated. Review result: /home/user/.codex/visualizations/2026/09/08/01a0831d-b680-7fb1-97b1-286d82bc980c/bgow-session-handoff/143-a4-review-result.md.

The required bounded manager triage found the requirement proportionate, the cause a narrow ownership/scope overlap plus an invalid evidence sweep, no canonical-document defect, and the property achievable without runtime or test behavior changes. P9 adds exactly the RP access control-matrix output path, its direct canonical references, ADP-RP-ACCESS-CA component allocation, and narrow AC4/Plan evidence constraints while preserving every current requirement and gate. All 22 current anchors independently resolve to semantically appropriate current controls; a next candidate may retain the file byte-identically if exact re-derivation confirms those same lines. Triage: /home/user/.codex/visualizations/2026/09/08/01a0831d-b680-7fb1-97b1-286d82bc980c/bgow-session-handoff/p9-bounded-triage.md. The task returns to To Do for clean validation, fresh full-current-canon semantic review and dispatch preflight before monotonic attempt 5; no A5 exists.
<!-- SECTION:NOTES:END -->
