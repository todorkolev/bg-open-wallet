---
id: BGOW-001.39
title: 'Prove disabled QES, seal, preservation and payment boundaries'
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-30 05:15'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.37
  - BGOW-001.38
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/capabilities.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/qes.md
  - docs/architecture/qtsp.md
  - docs/components/adp-qtsp.md
  - docs/components/adp-sca.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-payment.md
  - docs/integrations/ext-qtsp.md
  - docs/integrations/ext-ts2.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - integration/qes/disabled-capabilities
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 39000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-70
Blocking decisions: none

Outcome: provide executable absence/no-route evidence for every disabled external QES, qualified seal, timestamp/preservation, device-AdES/QC, payment-SCA and identity-transparency path.
requirement_ids: WAL-011; WAL-015; WAL-027; WAL-032; WAL-035; SRV-031; SRV-032
contract_ids: CTR-012; CTR-033; CTR-041
acceptance_ids: ACC-009; ACC-010; ACC-011; ACC-031; ACC-034; ACC-050; ACC-060; ACC-061
capability_ids: CAP-033; CAP-034; CAP-035; CAP-037; CAP-038; CAP-050
journey_ids: J-15–J-17; J-25
risk_ids: R-02; R-05; R-07; R-10; R-12–R-13; R-20
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Every attempted disabled capability rejects before external call, user authorization, signing, evidence transaction or durable state and cannot fall back to synthetic device signing
- [x] #2 No QTSP/payment provider credential, route, image, process, queue, database, cache, worker or external egress exists in the build/runtime topology
- [x] #3 Identity-transparency membership/proof requests make no call, queue, precomputation or proof claim; preservation cannot be simulated by validator or evidence storage
- [x] #4 Repository/runtime absence scans and negative protocol tests cover Android, iOS, verifier, validator and control-plane entry points without creating future adapter directories
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement negative conformance fixtures and topology/source/runtime absence assertions under integration/qes only. Exercise every future contract/capability entry point and prove fail-before-call/state, no credentials/egress and no semantic fallback.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-39-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
REOPENED (robustness defect found while integrating BGOW-001.41). Attempt 1 (integrated b5316370) passed review,
but DisabledCapabilitiesOracle over-implemented its absence proof by FREEZING full present-set membership —
`settingsProjects` (every settings.gradle.kts include), `adapterDirectories`, `integrationDirectories`,
`presentationDirectories`, `controlPlaneDirectories`, `qesDirectories` are asserted with `== <frozen set>`
(DisabledCapabilitiesOracle.kt inspectSettings:237-240, inspectDirectoryAllowlists:251-262). Any LEGITIMATE new
active module trips these in the sealed gate: .41 adding include(":adp-support") already fails
SETTINGS_PROJECT_ALLOWLIST_DRIFT, and .42/.52/.53/.56 (which add includes and integration/adapter dirs but CANNOT
edit .39) would each break the same way — a campaign-wide coupling defect the attempt-1 review missed (it verified
the freezes redden on DISABLED additions, not that they also falsely redden on legitimate ones). Attempt 2 makes
the absence proof ROBUST: assert the DISABLED set's ABSENCE (the disabled includes :adp-qtsp/:adp-sca absent;
qtsp/payment-sca adapter roots remain COMPONENT.yaml-stub-only via the existing inspectAdapterStubs; no future
identity-transparency/payment/qtsp-adapter directory via the existing walk) rather than freezing the FULL present
topology. Must stay LOAD-BEARING (adding a QTSP/payment include, a build.gradle/compose under adapters/qtsp|
payment-sca, or a disabled component to the registry/EXPECTED_COMPONENTS/ACTIVE_ROUTE_POLICIES still reddens) AND
tolerate legitimate additions (a new :adp-support / integration/accessibility / presentation/conformance module
does NOT redden). Keep the genuinely-disabled checks (inspectAdapterStubs, control-plane EXPECTED_COMPONENTS,
verifier route allowlist, SVC-VAL enum, transparency gate, evidence callables) unchanged. Only
integration/qes/disabled-capabilities changes.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: ece7c5fa319afd65a7093ef452a2e9574cbf0f0d
Candidate commit: 33bf457448ff595da3806a12ec4fd777c22f6672
Reviewed candidate: 33bf457448ff595da3806a12ec4fd777c22f6672
Review verdict: PASS
Verification result: PASS
Integration commit: 33bf457448ff595da3806a12ec4fd777c22f6672

Attempt 2 (integrated 33bf4574) fixed a topology-coupling defect found while integrating BGOW-001.41: attempt 1
(b5316370) froze the FULL settings-include set and adapter/integration/presentation/control-plane/qes directory
sets, so the sealed gate rejected any legitimate new active module (:adp-support and .42/.52/.53/.56). The fix
rewrites those brittle full-membership freezes to assert the DISABLED set's ABSENCE — independent re-review
confirmed it is BOTH load-bearing (adding :adp-qtsp → DISABLED_SETTINGS_PROJECT_PRESENT; a build.gradle/compose
under adapters/qtsp|payment-sca → ADAPTER_STUB_TOPOLOGY_DRIFT; QTSP/payment coordinate reddens) AND robust (adding
:adp-support + adapters/support-reporting/build.gradle.kts + integration/accessibility +
integration/presentation/conformance leaves AC1-AC4 green), with the genuinely-disabled guards (SVC-VAL enum,
verifier route, control-plane EXPECTED_COMPONENTS, transparency gate, evidence callables, adapter stubs)
byte-unchanged and still red under mutation. Full sealed gate green (BUILD SUCCESSFUL 32m2s, 331 build-foundation
tests, B10 passed, git diff --check clean).

--- Attempt 1 (superseded integration b531637037dbbca350d6b78d59547aa8605ac6b4) ---

Candidate == reviewed == integration commit. :disabled-capabilities-e2e (integration/qes/disabled-capabilities)
provides executable absence/no-route evidence for every disabled external capability, built as an ALLOWLIST/
absence proof (not a denylist) driving existing allowlist surfaces read-only. AC1: the real SVC-VAL over the exact
7-member DisabledCapability enum (QES/QSEAL/QUALIFIED_TIMESTAMP/QUALIFIED_PRESERVATION/ZKP/PAYMENT_SCA/
REPRESENTATION) → ValidationOutcome.UNSUPPORTED (preservation UNSUPPORTED, not INDETERMINATE); the real
VerifierFacade.start(disabled routeId) → UNSUPPORTED_ROUTE before builder/session/store; the real
KeyAdapterSelector rejects a missing physical bridge without invoking the synthetic adapter (no fallback). AC2:
registry ADP-QTSP/ADP-SCA inactive (empty overlay), the qtsp/payment-sca adapter roots contain only their
committed stub files (allowlisted), no settings include, no build.gradle/Dockerfile, gradle-metadata coordinate
allowlist, and the real ControlPlaneComposition has 7 allowlisted components with empty external processors/
production claims/admitted fallbacks. AC3: SVC-TLOG's sole allowlisted event is `release` with the gate before
prepare and retry re-entering the same gate (Go scan-backed), ZKP/representation/preservation → SVC-VAL
UNSUPPORTED, and OPS-EVIDENCE has no preservation submit/renew/export claim. AC4: Android/iOS/verifier/validator/
control-plane entry points covered via present-directory allowlists (iOS payload-free, Swift not compiled,
ios-wallet not in settings), and no future adapter directory is created. Every guard proven load-bearing by
mutation, and the reviewer independently confirmed the STRICT case (remapping an existing UNSUPPORTED_QES to VALID
reddens with "QES did not return UNSUPPORTED"). Note: the committed AC1_DISABLED_CAPABILITY_VALID_RED self-test's
red path is enum-allowlist drift (its body adds an 8th member) rather than a true existing-member remap — a
cosmetic name/body mismatch the reviewer ruled non-blocking because the normal test drives the real runtime
mapping and the independent remap fails correctly. Full sealed gate green (BUILD SUCCESSFUL 31m57s, B10 passed,
git diff --check clean); scope confined to integration/qes/disabled-capabilities + settings.gradle.kts.
Verification is the reviewer's independent full sealed gate on the exact integration commit.
<!-- SECTION:SUMMARY:END -->
