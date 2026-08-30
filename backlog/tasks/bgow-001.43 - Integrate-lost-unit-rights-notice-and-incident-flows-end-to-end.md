---
id: BGOW-001.43
title: 'Integrate lost-unit, rights, notice and incident flows end to end'
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-30 20:30'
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
- [x] #1 Execute independent authentication, hold, terminal predecessor, complete WIA/KA/PoA status cascade and fresh successor/reissuance without restoring or transferring any private key
- [x] #2 Notification retries and synthetic handoff ambiguity never roll back or fabricate lifecycle results; payload and metadata follow exact 24-hour/30-day/no-backup bounds
- [x] #3 Keep TS7 RP, DPA, support, controller-rights and incident recipients, purposes, handles and dispositions separate, including partial, retained and processor-pending outcomes
- [x] #4 Prove migration, simultaneous multi-unit behavior, real notification/provider routes, central rights/history stores and authority claims remain absent/no-route under success and failure matrices
- [x] #5 The rights flow selects an RP and claim identifiers from a prior presentation record, resolves pinned TS7 contact data, opens the external browser, e-mail or phone application, and marks erasure complete only from bound RP evidence; completion asserted without that evidence, or contact data not resolved from the pinned source, fails
- [x] #6 The rights flow requires an explicit controller, record-family and right selection, sends only the minimum scope for that selection, and accepts a separately authenticated disposition or receipt from each controller; a partial action or a retention exception presented as completed deletion, or a disposition accepted without its own authentication, fails
- [x] #7 After committed terminal revocation, exercise exact UNIT_REVOKED_BG_EN_V1 enqueue, acknowledgement, retry and expiry timing, the run-bound one-time destination challenge and its replay negatives, the exact accessible Bulgarian and English allowlisted payload with its one-time reference, every prohibited identifier and channel, and independence of lifecycle success from delivery; a lifecycle outcome that depends on delivery, a replayed challenge, a prohibited identifier, or a payload outside the allowlist fails
- [x] #8 Exercise account-independent bounded rights intake with proportionate verification, local inspection, export and deletion, source-correction and optional-contact handoffs, account closure, complete store, queue and cache propagation, restore and rebuild non-resurrection, and expiry-bounded non-identity tombstones; intake that requires an account, propagation that misses a store, queue or cache, data resurrected by restore or rebuild, or a tombstone carrying identity or outliving its expiry fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the recovery/rights/incident E2E harness over real synthetic services and both wallet cores. Inject process/network/database/time faults across hold, cascade, reissuance and handoffs; assert exact receipts, retention, separation and disabled routes.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-43-attempt-3
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 2 (candidate 26727768) passed the sealed gate and fixed all six attempt-1 findings — the reviewer
independently confirmed each is load-bearing (removing AC2 expiry boundary / AC3 RETAINED / AC5 RP equality /
AC6 auth precondition / AC7 committed body byte / AC8 rebuild check each reddens; AC4 stays targeted). AC1-AC6
labels are now TRUTHFUL IN BOTH DIRECTIONS and PASS. THREE blocking findings remain, all in AC7/AC8:
(1) AC7 canon TIMING is not enforced — adp-notif.md:86 fixes enqueue <=60s after committed revocation and
acknowledgement <=30s, but the passing test acknowledges at +60s and the module neither claims nor probes the
30s ack / 60s enqueue deadlines.
(2) AC8 rebuild is FALSELY DRIVEN-REAL — apps/android-wallet MobileBoundary.kt:15 exposes restoredContents but
has NO rebuild input; the test calls the same real restore policy twice and labels the second call "rebuild".
The actual rebuild non-resurrection is the module-owned RestoreRebuildNonResurrection
(RecoveryMigrationIncidents.kt:391), yet the composition omits it from built_in_module and claims
MobileBoundaryPolicy_RESTORE_REBUILD_INPUTS as driven_real — untruthful in BOTH directions.
(3) AC8 non-identity tombstone has a LIVE ESCAPE — the guard checks only identityFields, so a tombstone with
statusKind="account=alice" is ACCEPTED (reviewer probe: identity smuggled in statusKind).
EXPIRED question RESOLVED (no charter needed): the reviewer judges the unreachable real
NotificationDelivery.EXPIRED an unused enum/state-path issue, not a production/canon gap — the real service
never carries or persists the BG/EN body, successful delivery marks deletion immediately, and failures
terminate well inside 24h. A module-owned EXPIRED model is reasonable for canonical state coverage but must
never be presented as a real transition.
Attempt 3 fixes exactly these three: enforce and probe the 60s enqueue / 30s ack canon deadlines (module-owned
timing, labeled as such); reclassify rebuild honestly (drop the false driven_real, list
RestoreRebuildNonResurrection under built_in_module, and stop calling a second restore invocation a "rebuild");
and close the tombstone escape so NO persisted string (statusKind included) can carry identity. AC1-AC6 are
retained unchanged.

<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 3
Assigned base: 08b0540124ca6b8f70e4d6e04c344be64055bd7b
Candidate commit: 29110ca1008cc57b32d71a39c4e760f46afeb111
Reviewed candidate: 29110ca1008cc57b32d71a39c4e760f46afeb111
Review verdict: PASS
Verification result: PASS
Integration commit: 29110ca1008cc57b32d71a39c4e760f46afeb111

Candidate == reviewed == integration commit. :recovery-migration-incidents-e2e integrates lost-unit recovery +
notice + support + rights + DPA + incident flows end to end across the real svc-wp, svc-rpreg, app-and, svc-status
and the .41/.42 adapters. Converged over three review rounds; the recurring defect class was OVER-CLAIMING, so the
final state carries a per-AC honesty label that the reviewer verified in BOTH directions (a DRIVEN-REAL claim must
really drive the cited production class with data flowing; a BUILT-IN-MODULE fixture must be genuinely un-emitted
by any JVM class; a HONEST-REPRESENTATION must match a real absent-by-design canon boundary).
AC1 DRIVEN-REAL — the real WalletLifecycleService cascade: run-bound one-time challenge (replay REPLAYED),
independent WebAuthn auth, user/risk holds, atomic terminalization, 34 authenticated downstream receipts
(invalidated=30 outbox=1), five crash cuts with partial_visible=false, real PostgreSQL status cascade + restart,
successor admission. The reviewer independently varied EVERY overlap dimension (key handle, JWK, attestation ref,
recovery credential id, recovery public key, WIA, KA) and each real invocation returned REPLACEMENT_NOT_FRESH —
the no-private-key-restored-or-transferred proof; private-key-restore-surface=absent.
AC2 retention 24h/30d/no-backup on the three real StoragePolicy objects + module-owned EXPIRED transition and
synthetic-handoff-ambiguity proofs (no rollback, no fabricated lifecycle result).
AC3 five-lane separation (TS7-RP / DPA / support / controller-rights / incident) over real lane inputs with
module-owned non-join enforcement; covers PARTIAL, RETAINED and PROCESSOR_PENDING.
AC4 BUILT-IN-MODULE forbidden-set-absence oracle — targeted, not a topology snapshot (an unrelated legitimate
file passes; adding route('/api/migration') reddens it), proving migration / multi-unit / real routes / central
stores / authority claims absent under success and failure.
AC5 completion bound to the SELECTED presentation record's RP id AND record digest and to the actual handoff
request (unrelated well-formed evidence now REJECTED); pinned TS7 contact via the real svc-rpreg lookup →
CONTACT_RESOLVED_NOT_DELIVERED; external browser/e-mail/phone dispatch honestly represented as absent by design.
AC6 the authenticated, value-bound per-controller receipt is a PRECONDITION of the real advanceRights transition
(policy-without-auth and auth-not-bound both refuse), with explicit controller/record-family/right values and the
real exact-minimum-scope guard.
AC7 real boundary (endpoint/template UNIT_REVOKED_BG_EN_V1/one-time destination+reference/retry
0/60/300/900/3600/five attempts/lifecycle independence) DRIVEN-REAL; canon timing enforced as BUILT-IN-MODULE
(+31s ack → "acknowledgement is later than 30s after enqueue"; +61s enqueue → "later than 60s after committed
revocation"), every prohibited identifier and channel rejected, and the BG+EN exact-bytes oracle made INDEPENDENT
(a one-byte body change reddens it). NOTE: the real NotificationDelivery.EXPIRED is genuinely UNREACHABLE —
deliverNotification assigns only DELIVERED/FAILED_RETRYABLE/FAILED_FINAL and five failures + 25h stays
FAILED_FINAL. The reviewer judged this an unused enum/state path, NOT a production/canon gap needing a charter
(the real service never carries or persists the BG/EN body, successful delivery marks deletion immediately, and
failures terminate well inside 24h); the module-owned EXPIRED model is labeled as such and never presented as a
real transition.
AC8 real SyntheticHistoryExport inspection/export/deletion and real MobileBoundaryPolicy restore
non-resurrection; source correction, optional-contact handoff, account closure, proportionate verification and
module-owned rebuild non-resurrection each implemented and probed; tombstones restricted by an ALLOWLIST over
every persisted string (exact status values, lowercase SHA-256 references, no extra strings) closing the
identity-smuggling escape via statusKind/referenceDigest.
Full sealed gate green (BUILD SUCCESSFUL, 118 tasks, B10 structural/registry/compose-profile/lock/security/
OCI-closure passed, git diff --check clean); scope confined to integration/recovery-migration-incidents +
settings.gradle.kts. Verification is the reviewer's independent full sealed gate on the exact integration commit.
<!-- SECTION:SUMMARY:END -->
