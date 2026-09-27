---
id: BGOW-001.121
title: >-
  Implement synthetic cross-border identity matching with four outcomes and
  blocking
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-09-27 11:33'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.107
  - BGOW-001.145
  - BGOW-001.133
  - BGOW-001.13
  - BGOW-001.14
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/adp-match.md
  - docs/components/svc-pid.md
  - docs/governance/risks.md
modified_files:
  - adapters/identity-matching
  - services/pid-provider
  - adapters/identity-proofing
  - integration/onboarding
parent_task_id: BGOW-001
type: task
ordinal: 121000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: ADP-MATCH accepts only issuer- and transaction-bound minimum attributes from the allowlisted .test country-pair source, preserves the original values through normalisation and transliteration and returns the applied profile and version with MATCH, NO_MATCH, AMBIGUOUS or INSUFFICIENT; only exact MATCH permits issuance continuation and nothing offers a manual or silent merge.
requirement_ids: SRV-001; SRV-026; SRV-027; DAT-001; DAT-002; SEC-001
acceptance_ids: ACC-002; ACC-006; ACC-042; ACC-054; ACC-059
contract_ids: CTR-032; CTR-004; CTR-002; CTR-003
component_ids: ADP-MATCH; SVC-PID; ADP-IDPROOF; ADP-REG
integration_ids: EXT-AUTH-SOURCE; EXT-IDPROOF
journey_ids: J-19
risk_ids: R-20
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 All four outcomes - MATCH, NO_MATCH, AMBIGUOUS and INSUFFICIENT - are produced deterministically from the generated country-pair fixture with provenance, the applied profile and version and the transaction binding in every result; SVC-PID continues issuance only on exact MATCH and blocks on the other three with their typed reasons, and each of the four continuation rules has its own test
- [ ] #2 Normalisation and transliteration preserve the original values and their provenance, there is no fuzzy confidence threshold treated as exact identity, the identifier is a one-time transaction reference rather than a reusable subject hash, and no stable RP-visible identifier, person index, population cache or central dossier exists
- [ ] #3 Raw inputs are deleted at the terminal result or within 15 minutes and the opaque replay marker expires within 24 hours with no backup; a purge inspection after each outcome proves both TTLs
- [ ] #4 A wrong-purpose request, a stale result, a replayed or duplicate request and a source outage are each refused with their typed reason, and the remediation broker can only display the refusal and start a new independently authenticated proofing after a separate user action - there is no manual outcome, merge control or best-match shortcut anywhere
- [ ] #5 Egress goes only to the allowlisted synthetic source under the declared adapter identity, and the negative no-route gate is replaced by contract tests of the enabled path for the FULL profile while the E2E no-route gate stays asserted for an E2E-selected profile
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as the blocked issuance a holder sees for an ambiguous persona in the cross-border wallet task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #7 The deterministic country-pair fixture and matcher exercise diacritics and transliteration, multiple names, date and place variations, homonyms and missing fields as separate fixture classes across MATCH, NO_MATCH, AMBIGUOUS and INSUFFICIENT; no class is collapsed into a fuzzy best-match threshold and each expected outcome is asserted.
- [ ] #8 For exactly these selected FULL controls - SRV-026-C01, SRV-026-C02, SRV-026-C03, SRV-027-C02, SRV-027-C03 - this task materialises every required source slot from the candidate's real behaviour, uses selector task/BGOW-001.121/control/<lowercase-control-id>/oracle-v1, runs the accepted BGOW-001.144 FULL evaluator, proves the declared canonical mutation changes the accepted predicate to FAIL, and emits one immutable typed result per control with CANDIDATE_BUILD_SHA256, CANONICAL_INPUT_SET_DIGEST, CONTROL_ID, CONTROL_PLAN_SHA256, EVALUATOR_ANCHOR_SHA256, EXECUTION_ANCHOR_SHA256, EXECUTOR_MANIFEST_SHA256, PREDICATE_SPEC_SHA256, PRODUCER_MANIFEST_SHA256, PROFILE_SHA256 and RUN_ID bound to the exact accepted candidate. At Demo Pending, the worker hands the exact single-line JCS result bytes, selector, urn:sha256 digest and candidate to the manager, who records them verbatim in this task's append-only Demo Pending Final Summary as a staged engineering handoff, not human-demo PASS or final-index evidence; after the final walkthrough, the Done Final Summary preserves the same bytes. Missing slots, stale or cross-profile inputs, a digest mismatch, an unproven mutation or E2E evidence substitution fail the task.
- [ ] #9 Key custody: every signing, MAC, decryption and key-agreement operation of the deployed server-side components this task changes goes only through the typed OPS-KEYS broker of BGOW-001.151 over SPIFFE mTLS with the BGOW-001.152 workload identity, by opaque key ID; an image or process that holds key material, loads a PKCS#11 module or carries a static service credential fails startup, and a test proves that refusal. Execution unit: ADP-MATCH runs as a module profile of the canonical deduplicated issuer-service execution-unit image shared with SVC-PID and SVC-ATTEST under the BGOW-001.81 AC11 execution-unit rule, keeping its own Dockerfile and bounded Compose profile with its own process profile, identity, credentials and egress; a second image for the same unit or a per-component image row is refused. It joins the demo composition only through its bounded Compose profile in adapters/identity-matching, which the BGOW-001.86 bring-up starts; this task writes no infra/platform path.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the router, comparison engine and remediation broker over the generated CTR-032 contracts and the country-pair fixture source, wire SVC-PID as the continuation consumer, and prove all four outcomes, the original-value preservation, the applied profile and transaction binding, both TTLs and the four failure cases.

Enumerate the five required fixture classes in the generated source and matcher tests so the four outcomes are proved across the canonical variation and ambiguity cases.

Execute the accepted BGOW-001.144 FULL controls for SRV-026-C01, SRV-026-C02, SRV-026-C03, SRV-027-C02, SRV-027-C03 against this task's real candidate outputs. Capture every declared slot, run the predicate and mutation, and hand the exact JCS bytes plus selector, content digest and candidate to the manager for staged recording in the append-only Demo Pending Final Summary; preserve those exact bytes in the Done Final Summary after the final walkthrough.
<!-- SECTION:PLAN:END -->
