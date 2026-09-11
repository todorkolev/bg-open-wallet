---
id: BGOW-001.145
title: >-
  Implement the synthetic ASPSP, payment-RP and cross-border matching .test
  peers
status: To Do
assignee: []
created_date: '2026-09-09 09:04'
updated_date: '2026-09-11 09:55'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.131
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/pkg-testkit.md
  - docs/components/adp-sca.md
  - docs/integrations/ext-payment.md
modified_files:
  - packages/testkit
  - scripts/contracts/ownership_specs.py
  - scripts/contracts/test_foundation.py
parent_task_id: BGOW-001
type: task
ordinal: 145000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the separate synthetic ASPSP Attestation Provider and payment-RP identities issue the complete TS12 SCA attestation through CTR-039 with the metadata the rulebook requires, the four pinned TS12 schemas are served from one standards commit, and the generated country-pair foreign matching source returns deterministic results - all as isolated PKG-TESTKIT peers that give SVC-ATTEST and ADP-SCA no PSP issuer authority.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates. It follows the other PKG-TESTKIT producer because the ledger orders every shared-root writer.
requirement_ids: GOV-003; SRV-027; SRV-031; WAL-032; SEC-001; DAT-002
acceptance_ids: ACC-032; ACC-041; ACC-050; ACC-054
contract_ids: CTR-032; CTR-033; CTR-039
component_ids: PKG-TESTKIT
integration_ids: EXT-PAYMENT; EXT-AUTH-SOURCE
journey_ids: J-17; J-19
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The separate synthetic ASPSP Attestation Provider issues a holder-bound ES256 SD-JWT VC directly through CTR-039 with vct urn:bg-open-wallet:synthetic:sca:1 and the complete rulebook metadata: a synthetic payer reference, the SCA category, the TS12 type metadata and the embedded disclosure policy, with validity of at most 24 hours clipped to run teardown and to issuer-key expiry. A credential missing any of those members, or whose validity exceeds any of those three bounds, is refused at issuance and each refusal has its own test
- [ ] #2 The attestation's status is type-separated, signed in its own namespace and refreshed use-independently; an unknown or stale status refuses, and the payment-RP identity is a separate .test actor with its own endpoint and key from the attestation provider
- [ ] #3 The four pinned TS12 JSON schemas from the same standards commit (payment, login-risk transaction, account access and e-mandate) are served from the release-bound catalogue rather than fetched from a live URL, and a schema resolved by live fetch is refused
- [ ] #4 SVC-ATTEST and ADP-SCA acquire no PSP issuer authority from these peers: the ASPSP issuer identity, key and status namespace are separate, and a test proves neither component can issue an SCA attestation
- [ ] #5 The country-pair foreign matching source is generated, deterministic and isolated: it returns the fixture rows for each admitted country pair, routes to no real payment rail and no authoritative national registry, keeps egress deny-by-default to its own endpoint, and labels every response SYNTHETIC TEST / NOT CERTIFIED
- [ ] #6 This task delivers no surface of its own; its result becomes human-visible as the payment SCA and cross-border flows these peers serve in the Tier B demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
- [ ] #7 The accepted BGOW-001.144 selected-FULL control plan, schema, predicate specifications, evaluator anchors, vectors and execution/result contract remain byte-identical in this candidate. Any in-scope generator or package change that would alter those bytes fails and is returned for plan re-allocation before implementation; this task neither regenerates the plan nor invalidates already accepted owner evidence.
- [ ] #8 Every nongenerated file this task adds under packages/testkit gets an exact-path ownership claim naming BGOW-001.145 in scripts/contracts/ownership_specs.py, and scripts/contracts/test_foundation.py extends its exact expected declared-path set by exactly those claims, keeping every existing test name, within this candidate; python3 -B -m unittest scripts.contracts.test_foundation passes and an unclaimed file fails the foundation drift check.
- [ ] #9 The ASPSP, payment-RP and matching peers join the demo composition only through the PKG-TESTKIT bounded Compose profile in packages/testkit, which the BGOW-001.86 bring-up starts; this task writes no infra/platform path, and each peer's .test authority comes from the selected profile's exact authority list served by BGOW-001.86.
- [ ] #10 Authority ownership: this task is the sole owner of aspsp.bg-open-wallet.test, matching.source.bg-open-wallet.test and payment.rp.bg-open-wallet.test on the SYNTHETIC_FULL_V1 exact HTTPS DNS authority list. The PKG-TESTKIT peer unit, serving the ASPSP Attestation Provider, the foreign matching source and the payment-RP identity, declares them in its own bounded Compose profile, BGOW-001.86 routes them from that declaration, and this task's smoke drive resolves each by name, completes TLS 1.3 at the edge and receives a live response from that unit. No other task serves them; a later task adds behaviour only inside that unit.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the ASPSP attestation provider, the separate payment-RP identity and the country-pair matching source inside the PKG-TESTKIT shared root over their generated CTR-039, CTR-033 and CTR-032 contracts. Issue the complete rulebook metadata and clip validity to the tighter of 24 hours, teardown and issuer-key expiry. Pin the four TS12 schemas from one standards commit into the release-bound fixture. Prove the issuer-authority separation, the metadata refusals and the deterministic matching results with negatives.

Before freezing the candidate, compare every BGOW-001.144 selected-FULL control-plan and execution-contract byte with the assigned base and fail on drift. Keep task-owned implementation results outside the frozen plan and preserve their exact plan binding.
<!-- SECTION:PLAN:END -->
