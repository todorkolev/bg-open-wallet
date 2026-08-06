---
id: BGOW-001.14
title: Implement dual-format PID issuance and atomic pair activation
status: To Do
assignee: []
created_date: '2026-07-22 09:01'
updated_date: '2026-07-30 20:33'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.10
  - BGOW-001.12
  - BGOW-001.13
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/svc-pid.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-005.md
  - docs/governance/decisions/DEC-006.md
  - docs/governance/decisions/DEC-007.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/pid-provider
parent_task_id: BGOW-001
type: task
ordinal: 15000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-40
Blocking decisions: none

Outcome: implement SVC-PID one-authorization dual-format OpenID4VCI issuance, exact DPoP/WIA/KA proof binding, partial compensation and atomic mdoc plus SD-JWT VC pair activation.
requirement_ids: WAL-003; WAL-017; SRV-001–SRV-004; SRV-020–SRV-021; SRV-025–SRV-027
control_ids: SRV-001-C01; SRV-021-C02–C03
acceptance_ids: ACC-001–ACC-003; ACC-011; ACC-013–ACC-014; ACC-016; ACC-019; ACC-033; ACC-039; ACC-041; ACC-046; ACC-053–ACC-055; ACC-059; ACC-063–ACC-064; ACC-066; ACC-070
contract_ids: CTR-002–CTR-004; CTR-010; CTR-026; CTR-029
capability_ids: CAP-006; CAP-008–CAP-009
component_ids: SVC-PID
journey_ids: J-02
risk_ids: R-04–R-05; R-17; R-19; R-21–R-26
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 One PAR/code/token authorization covers both exact PID configurations with distinct ordinary and PoA DPoP keys and ordered mdoc then SD-JWT single-format credential subflows
- [ ] #2 Each format uses fresh issuer nonce, fresh nonce-bound single-key KA and exact JOSE proof; wrong endpoint/key/JKT/time/ath/header/body, key reuse, mixed batch or replay rejects, as does a proof bound to another run
- [ ] #3 One authenticated invalid_nonce restarts only the affected three-leg subflow with the same unissued target key; second/other/ambiguous failure applies complete partial compensation
- [ ] #4 Exact two-key receipt atomically activates the pair and predecessor status; pending, cross-run, expired, conflicting or partial activation never exposes one usable credential; retrying the same fresh receipt lifts the gate exactly once and is idempotent, and a retry that lifts it twice or activates a second time fails
- [ ] #5 Issued mdoc credentials satisfy the exact issuerAuth contract: MSO 1.0 with SHA-256 and P-256, absent keyAuthorizations and keyInfo, 32-byte OS-CSPRNG item random, deterministic digest identifiers, tag-24 MSO in ES256 COSE_Sign1, one document-signer leaf directly under the synthetic IACA and a non-stale document-signer CRL with nextUpdate at most 24 hours; MSO signed and validFrom are the one authenticated document-signer key-version activation timestamp shared by every credential under that version, validUntil equals the minimum of validFrom plus 30 days, environment teardown, DS notAfter and IACA notAfter, expectedUpdate is absent, and in-run document-signer replacement rejects while compromise or expiry fails closed
- [ ] #6 Both PID configuration identifiers, scopes, docType and vct, claim names, types and clear-policy and status bindings round-trip from one canonical record
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Spring WebFlux/R2DBC PID provider with PAR/token/nonce/credential and activation endpoints, canonical claim/format encoders, DPoP and WIA/KA validators, durable idempotency/compensation and pair state. Add protocol vectors, crash/replay/nonce tests, dossiers, migrations and Docker verification.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Link recorded from the G2 semantic lab. The lab leaves exactly five semantic rule identities undecided, all on CTR-002 and all about mdoc MSO validity: CTR002.MDOC_MSO_SIGNED_VALID_FROM_EQUAL, CTR002.MDOC_MSO_VALID_UNTIL_EXACT_MINIMUM, CTR002.MDOC_MSO_EXPECTED_UPDATE_ABSENT, CTR002.MDOC_MSO_ACTIVATION_NOT_UTC_DAY and CTR002.MDOC_MSO_ACTIVATION_NOT_ISSUANCE_TIME. Their subject sits inside a CBOR credential and the lab carries no decoder, so each is emitted typed with its identifier and rationale and never as a pass, with the exact set pinned by a gate so a row entering or leaving it fails loudly.

The substance those five encode is this task's acceptance criterion on mdoc issuerAuth, and this is where it is proven: the property is verified at the producer that creates the bytes rather than at an oracle that would have to reparse them. None of the seven classes the G2 criterion names is semantic-layer, so the lab's coverage is not reduced by leaving them undecided - but the contract must hold, and nothing else in the profile establishes it.

Whoever implements this task should treat those five as the specific properties the mdoc criterion has to demonstrate, and should not assume the semantic lab covers them.
<!-- SECTION:NOTES:END -->
