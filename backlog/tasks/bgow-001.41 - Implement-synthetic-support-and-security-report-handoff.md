---
id: BGOW-001.41
title: Implement synthetic support and security-report handoff
status: To Do
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-30 03:30'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.07
  - BGOW-001.09
  - BGOW-001.23
  - BGOW-001.40
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/adp-support.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-support.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - adapters/support-reporting
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 41000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: implement ADP-SUPPORT as a minimised deliberate synthetic handoff with one-time handles, exact lifecycle states and bounded payload/metadata retention.
requirement_ids: WAL-024; SRV-028; DAT-001
contract_ids: CTR-016; CTR-034; CTR-037; CTR-038; CTR-042
acceptance_ids: ACC-023; ACC-042; ACC-057
component_ids: ADP-SUPPORT
integration_ids: EXT-SUPPORT
journey_ids: J-13; J-20; J-27
risk_ids: R-11; R-18; R-21; R-22; R-27
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Require accessible deliberate preview and selected attachment authorization, then allowlist, malware-scan, redact and strip metadata before creating a one-time run-scoped handle
- [ ] #2 Represent the exact seven handoff states without collapsing RECEIVED into human action, authority acceptance or final resolution
- [ ] #3 Retain synthetic payload at most 24 hours and minimum metadata at most 30 days with purge within 24 hours and no backup, archive, credential, history or automatic diagnostics
- [ ] #4 Reject replay, oversize, prohibited content, hidden attachment, wrong profile/run, expired handle and any real provider endpoint while preserving typed receipts and payload-free audit
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the isolated .test support sink/adapter, content pipeline, one-time handles and seven-state receipt model. Add malware/redaction/metadata, expiry, replay, retention, no-backup, no-egress and forbidden-payload tests.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Paused: attempt-1 ADP-SUPPORT implementation is COMPLETE (all 4 ACs proven in the component oracle: seven-state
lifecycle with RECEIVED=TEST_SINK_PROTOCOL_ACCEPTED_ONLY, ordered content pipeline, unseeded 128-bit one-time
handles, clock-driven 24h/30d retention, typed refusal matrix, in-memory .test sink, payload-free audit; every
guard reddened under mutation). It is BLOCKED by an out-of-scope defect in the already-integrated BGOW-001.39
:disabled-capabilities-e2e module: its DisabledCapabilitiesOracle froze the FULL settings-include set
(settingsProjects) and full adapter/integration/presentation directory sets, so adding the required
include(":adp-support") trips SETTINGS_PROJECT_ALLOWLIST_DRIFT in the sealed gate (and the same brittleness
blocks .42/.52/.53/.56). Root fix belongs in .39 (make its absence proof assert disabled-set ABSENCE, not full
present-set membership). .41 code saved at /home/vscode/bgow-scratch/bgow-041/adapter-work.patch (branch
codex/bgow-001-41-attempt-1). Reverted to To Do to keep the serial ledger clean while .39 is fixed; resume after
the .39 robustness fix integrates.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
