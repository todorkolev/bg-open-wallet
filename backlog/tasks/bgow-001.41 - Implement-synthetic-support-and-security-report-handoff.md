---
id: BGOW-001.41
title: Implement synthetic support and security-report handoff
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-30 08:30'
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
- [x] #1 Require accessible deliberate preview and selected attachment authorization, then allowlist, malware-scan, redact and strip metadata before creating a one-time run-scoped handle
- [x] #2 Represent the exact seven handoff states without collapsing RECEIVED into human action, authority acceptance or final resolution
- [x] #3 Retain synthetic payload at most 24 hours and minimum metadata at most 30 days with purge within 24 hours and no backup, archive, credential, history or automatic diagnostics
- [x] #4 Reject replay, oversize, prohibited content, hidden attachment, wrong profile/run, expired handle and any real provider endpoint while preserving typed receipts and payload-free audit
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the isolated .test support sink/adapter, content pipeline, one-time handles and seven-state receipt model. Add malware/redaction/metadata, expiry, replay, retention, no-backup, no-egress and forbidden-payload tests.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-41-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 1 (candidate b554b69e) passed the full sealed gate and independent review confirmed AC2/AC3/AC4 and the
AC1 preview-auth/allowlist/malware-scan/metadata-strip/secret-reject/unseeded-128-bit-handle guards GENUINE +
load-bearing, scope/hygiene clean, real-provider absent by construction, and the now-robust .39 scan tolerant of
:adp-support. FAILED on ONE test-only defect: the AC1 REDACTION stage is genuine in production (redact() at
SupportReporting.kt:587 does redact) but its TEST is NOT load-bearing — replacing the redactor with a no-op that
keeps the stage marker left the AC1 test GREEN, because SupportReportingTest.kt:221 only observes the DOWNSTREAM
secret rejection, not the redactor output. A no-op redactor passes undetected (test-must-be-able-to-fail). Attempt
2 makes the redaction assertion load-bearing: observe the redactor OUTPUT directly (a description/field carrying a
pattern that ONLY redaction — not the secret check — removes, asserting the redacted content no longer contains it
AND the handoff proceeds), so a no-op redactor reddens. Production redaction and all other guards retained
unchanged. Only adapters/support-reporting (test) changes.

<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: 84facd126a3b03f8b7e748d8e9b57ea4897dc25e
Candidate commit: cbaf1e4dd150b22cf334ee48b1864674418e6122
Reviewed candidate: cbaf1e4dd150b22cf334ee48b1864674418e6122
Review verdict: PASS
Verification result: PASS
Integration commit: cbaf1e4dd150b22cf334ee48b1864674418e6122

Candidate == reviewed == integration commit. ADP-SUPPORT (adapters/support-reporting) is a minimised deliberate
synthetic support/security-report handoff, JDK-only, in-memory (mirrors the rp-access-ca template). AC1: the
ordered pipeline preview/authorization → allowlist → malware-scan → REDACT → strip-metadata → prohibited-secret
check → unseeded 128-bit run-scoped one-time handle. Attempt 2 corrected a redaction conformance defect surfaced
in review: redaction is now a genuine SANITIZE-AND-PROCEED stage (a redactable contact/PII pattern in the
description is masked to [REDACTED] and the handoff PROCEEDS through HANDED_OFF→RECEIVED), DISTINCT from
prohibited-content rejection (recovery secret / private key / full credential / device fingerprint / automatic
logs / presentation history → PROHIBITED_CONTENT before storage), per ext-support.md:31-33 and adp-support.md:58-61
— both proven independently load-bearing (a no-op redactor lets the pattern survive and reddens; removing the PEM
detector wrongly reaches HANDLE_CREATED and reddens). AC2: the exact seven states QUEUED/HANDED_OFF/RECEIVED/
FAILED_RETRYABLE/FAILED_FINAL/EXPIRED/DELETED with RECEIVED=TEST_SINK_PROTOCOL_ACCEPTED_ONLY (no human/authority/
resolution). AC3: clock-driven payload ≤24h / metadata ≤30d / purge → EXPIRED→DELETED, no backup/archive/
credential/history/auto-diagnostics. AC4: typed SupportRefusal rejection matrix (replay incl. changed-body dup /
oversize / prohibited / hidden-attachment / wrong-profile-run / expired-handle / real-provider-endpoint), typed
receipts, payload-free AuditRecord (ids/digests/state only, no report text), real-provider absent BY CONSTRUCTION
(no HTTP client; in-memory .test sink; REAL_PROVIDER_ROUTE_ABSENT stub). Runtime handles use unseeded SecureRandom
(SEC-001-C02). NOTE: this task also drove the BGOW-001.39 attempt-2 robustness fix (the .39 absence scan had frozen
the full settings-include allowlist, blocking :adp-support); .39 was reopened, made topology-robust, and
re-integrated (33bf4574) so the sealed gate now tolerates new active modules. Full sealed gate green (BUILD
SUCCESSFUL 32m2s, 331 build-foundation tests, B10 passed, git diff --check clean); scope confined to
adapters/support-reporting + settings.gradle.kts (COMPONENT.yaml/compose.yaml/registry/verification-metadata
untouched, no Dockerfile, no new library). Verification is the reviewer's independent full sealed gate on the
exact integration commit.
<!-- SECTION:SUMMARY:END -->
