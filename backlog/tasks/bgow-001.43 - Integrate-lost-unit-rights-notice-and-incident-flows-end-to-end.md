---
id: BGOW-001.43
title: 'Integrate lost-unit, rights, notice and incident flows end to end'
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-30 15:30'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.11
  - BGOW-001.18
  - BGOW-001.20
  - BGOW-001.25
  - BGOW-001.30
  - BGOW-001.33
  - BGOW-001.40
  - BGOW-001.41
  - BGOW-001.42
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/adp-incident-notif.md
  - docs/components/adp-notif.md
  - docs/components/adp-support.md
  - docs/components/app-and.md
  - docs/components/app-ios.md
  - docs/components/app-selfcare.md
  - docs/components/pkg-testkit.md
  - docs/components/svc-incident.md
  - docs/components/svc-rpreg.md
  - docs/components/svc-status.md
  - docs/components/svc-wp.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-ciras-spoc.md
  - docs/integrations/ext-dpa.md
  - docs/integrations/ext-notify.md
  - docs/integrations/ext-rp.md
  - docs/integrations/ext-support.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - integration/recovery-migration-incidents
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 43000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: integrate independent lost-unit recovery through hold, terminal cascade and fresh successor, plus separated notice, support, rights, DPA and incident handoffs.
requirement_ids: WAL-010; WAL-020; WAL-023–WAL-024; WAL-028; WAL-036; SRV-005; SRV-017; SRV-020; SRV-029; SRV-033
contract_ids: CTR-010; CTR-015–CTR-017; CTR-022–CTR-024; CTR-034; CTR-042
acceptance_ids: ACC-008; ACC-019; ACC-022; ACC-023; ACC-044; ACC-045; ACC-055; ACC-057; ACC-066; ACC-068; ACC-069
journey_ids: J-07–J-08; J-12–J-13; J-20–J-22; J-27
risk_ids: R-01; R-06; R-09; R-11; R-14; R-16; R-18; R-21–R-23; R-27; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Execute independent authentication, hold, terminal predecessor, complete WIA/KA/PoA status cascade and fresh successor/reissuance without restoring or transferring any private key
- [ ] #2 Notification retries and synthetic handoff ambiguity never roll back or fabricate lifecycle results; payload and metadata follow exact 24-hour/30-day/no-backup bounds
- [ ] #3 Keep TS7 RP, DPA, support, controller-rights and incident recipients, purposes, handles and dispositions separate, including partial, retained and processor-pending outcomes
- [ ] #4 Prove migration, simultaneous multi-unit behavior, real notification/provider routes, central rights/history stores and authority claims remain absent/no-route under success and failure matrices
- [ ] #5 The rights flow selects an RP and claim identifiers from a prior presentation record, resolves pinned TS7 contact data, opens the external browser, e-mail or phone application, and marks erasure complete only from bound RP evidence; completion asserted without that evidence, or contact data not resolved from the pinned source, fails
- [ ] #6 The rights flow requires an explicit controller, record-family and right selection, sends only the minimum scope for that selection, and accepts a separately authenticated disposition or receipt from each controller; a partial action or a retention exception presented as completed deletion, or a disposition accepted without its own authentication, fails
- [ ] #7 After committed terminal revocation, exercise exact UNIT_REVOKED_BG_EN_V1 enqueue, acknowledgement, retry and expiry timing, the run-bound one-time destination challenge and its replay negatives, the exact accessible Bulgarian and English allowlisted payload with its one-time reference, every prohibited identifier and channel, and independence of lifecycle success from delivery; a lifecycle outcome that depends on delivery, a replayed challenge, a prohibited identifier, or a payload outside the allowlist fails
- [ ] #8 Exercise account-independent bounded rights intake with proportionate verification, local inspection, export and deletion, source-correction and optional-contact handoffs, account closure, complete store, queue and cache propagation, restore and rebuild non-resurrection, and expiry-bounded non-identity tombstones; intake that requires an account, propagation that misses a store, queue or cache, data resurrected by restore or rebuild, or a tombstone carrying identity or outliving its expiry fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the recovery/rights/incident E2E harness over real synthetic services and both wallet cores. Inject process/network/database/time faults across hold, cascade, reissuance and handoffs; assert exact receipts, retention, separation and disabled routes.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-43-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 1 (candidate 3ab68474) passed the full sealed gate but FAILED independent review on SIX findings. AC1 and
AC4 PASS and their labels are truthful (the reviewer independently varied EVERY overlap dimension — key handle,
JWK, attestation ref, recovery credential id, recovery public key, WIA, KA — and each real invocation returned
REPLACEMENT_NOT_FRESH; 34 authenticated downstream receipts, 5 crash cuts with partial_visible=false, real
PostgreSQL cascade/restart; AC4 is a targeted forbidden-set oracle, NOT a topology snapshot). The defects are
over-claiming (module-owned logic labeled DRIVEN-REAL) and partial coverage reported as PASS:
(1) AC5 binding is NOT bound — RightsCompletionGate (RecoveryMigrationIncidents.kt:115) checks only accepted +
nonblank RP + 64-char digest and never compares them to the SELECTED presentation record or the actual handoff
request; the selector carries no record digest, so an unrelated well-formed RP+digest is ACCEPTED.
(2) AC6 authentication is disconnected from the real transition — the production policy and the module
authenticator run independently (real-policy-without-auth=COMPLETED; independent-auth-without-policy-binding=
ACCEPTED), so the separately authenticated controller receipt is not load-bearing; no explicit record-family or
right-selection value exists (only fixed field names action/controller_reference).
(3) AC7 DRIVEN-REAL is materially over-claimed — the real sink interface is only deliver(destination, template,
oneTimeReference) (Lifecycle.kt:288): there is no run id, one-time challenge, binding digest, acknowledgement
time, enqueue deadline or challenge-replay input, and deliverNotification NEVER assigns EXPIRED (after 5 forced
failures + 25h the reviewer observed FAILED_FINAL, lifecycle COMPLETE). Only ONE prohibited field is tested, not
every identifier/channel. The "exact-bytes" BG+EN digest oracle derives BOTH the payload and the expected hash
from the same fixture (self-referential).
(4) AC8 omits required paths entirely — source correction, optional-contact handoff, account closure,
proportionate verification and rebuild behaviour have no implementation or probe.
(5) AC2 proves storage constants only — no EXPIRED transition probe and no synthetic-handoff-ambiguity probe.
(6) AC3 is incomplete and misclassified — LaneSeparation is module-owned but labeled DRIVEN-REAL, and retained /
processor-pending outcomes are absent from the separation proof.
Attempt 2 fixes all six: bind AC5 completion to the selected record (RP id AND digest equality), make the AC6
authenticated per-controller receipt a PRECONDITION of the real transition with explicit record-family/right
selection, honestly reclassify AC7 (drive what is real; represent challenge/ack/enqueue/expiry as module-owned
and investigate whether EXPIRED is reachable at all — if not, say so precisely) plus cover EVERY prohibited
identifier/channel and make the BG+EN oracle independent, implement the missing AC8 paths, add the AC2
expiry/ambiguity probes, and correct the AC3 label + add retained/processor-pending. AC1 and AC4 are retained
unchanged.

<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
