---
id: BGOW-001.131
title: >-
  Implement the FULL synthetic .test peers for TS2, catalogue, issuer, PSP and
  matching
status: To Do
assignee: []
created_date: '2026-09-09 00:57'
updated_date: '2026-09-09 01:00'
labels:
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.129
  - BGOW-001.130
  - BGOW-001.86
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/pkg-testkit.md
  - docs/integrations/ext-ts2.md
  - docs/integrations/ext-ts11.md
  - docs/integrations/ext-payment.md
modified_files:
  - packages/testkit
  - packages/contracts
  - scripts/contracts
parent_task_id: BGOW-001
type: task
ordinal: 131000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: the isolated PKG-TESTKIT .test peers every FULL journey needs exist before their consumers build: the synthetic TS2 receiver, the catalogue fixture source, the generic demo-membership issuer source, the separate synthetic ASPSP Attestation Provider and payment-RP identities that issue through CTR-039, and the generated country-pair foreign matching source, each with its own identity and none routing to the Commission, a real provider or an authoritative national registry.
Ownership: Producer for the WP-00-owned shared roots, executed under WP-10 because the ledger admits WP-00 only for the G1/G2 gates.
requirement_ids: GOV-003; GOV-004; SRV-015; SRV-024; SRV-025; SRV-027; SRV-031; SEC-001; DAT-002
acceptance_ids: ACC-032; ACC-041; ACC-042; ACC-050; ACC-052; ACC-053; ACC-054
contract_ids: CTR-020; CTR-030; CTR-031; CTR-032; CTR-033; CTR-039
component_ids: PKG-TESTKIT
integration_ids: EXT-TS2; EXT-TS11; EXT-ATTEST-ISSUER; EXT-PAYMENT; EXT-AUTH-SOURCE
journey_ids: J-14; J-17; J-18; J-19
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Each peer runs under its own isolated .test identity and endpoint on the allowlist: the TS2 receiver accepts only the four admitted category records with ETag concurrency and idempotency, the catalogue fixture source serves immutable exact-JCS snapshots by digest, the generic issuer source is an isolated fixture rather than a national authentic source, the ASPSP Attestation Provider issues holder-bound ES256 SD-JWT VC with vct urn:bg-open-wallet:synthetic:sca:1 directly through CTR-039 with type-separated signed status, and the matching source returns deterministic country-pair results
- [ ] #2 No peer routes to the Commission, a real provider, a real payment rail or an authoritative national registry, egress stays deny-by-default to its own endpoint, and every response is labelled SYNTHETIC TEST / NOT CERTIFIED; an attempt to configure a non-.test endpoint is refused
- [ ] #3 The four pinned TS12 JSON schemas from the same standards commit (payment, login-risk transaction, account access and e-mandate) and the pinned TS2 schema wire values are served from the release-bound catalogue rather than fetched from a live URL, and a schema resolved by live fetch is refused
- [ ] #4 SVC-ATTEST and ADP-SCA acquire no PSP issuer authority from these peers: the ASPSP issuer identity, key and status namespace are separate, and a test proves neither component can issue an SCA attestation
- [ ] #5 This task delivers no surface of its own; its result becomes human-visible as the provider registration, generic attestation, payment SCA and cross-border flows these peers serve in the Tier B demo scenario task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the five isolated peers inside the PKG-TESTKIT shared root over their generated contracts, each with its own identity, endpoint allowlist and deny-by-default egress. Pin the four TS12 schemas and the TS2 wire values into the release-bound catalogue fixture. Prove the issuer-authority separation and the non-.test endpoint refusal with negatives.
<!-- SECTION:PLAN:END -->
