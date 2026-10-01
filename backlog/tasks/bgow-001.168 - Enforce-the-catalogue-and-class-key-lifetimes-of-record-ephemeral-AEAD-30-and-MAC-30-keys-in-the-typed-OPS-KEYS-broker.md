---
id: BGOW-001.168
title: >-
  Enforce the catalogue and class key lifetimes of record, ephemeral, AEAD-30
  and MAC-30 keys in the typed OPS-KEYS broker
status: In Progress
assignee:
  - '@bgow-168-implementation-opus55-a1'
created_date: '2026-10-01 16:42'
updated_date: '2026-10-01 19:41'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.151
references:
  - docs/components/ops-keys.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/implementation-technology-stack.md
  - docs/delivery/work-packages.md
modified_files:
  - infra/key-management
parent_task_id: BGOW-001
type: task
ordinal: 167000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: every RECORD-AEAD key and every EPHEMERAL-P256 response key that the typed OPS-KEYS broker instantiates from a SYMMETRIC_AND_EPHEMERAL_CATALOG pattern row (twelve rows) is bound at instantiation to the lifetime its catalogue row or class already states, is refused for every operation from the exact expiry instant, and its token object is destroyed by the broker at that expiry without a later caller request; expiry and destruction survive a broker restart. Explicit destroy and the caller terminal events stay as built; AEAD-30 and MAC-30 keys get their successor at seven days remaining and the superseded key is refused after the canon overlap; no TTL value, approval or policy is added beyond the canon.
requirement_ids: SEC-001; SRV-030
acceptance_ids: ACC-058
contract_ids: CTR-036
component_ids: OPS-KEYS
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 **Lifetime binding, twelve rows.** The expiry of an instantiated key version is `created_at` plus exactly its stated lifetime and is its runtime-assigned `expires_at` (`ops-keys.md:383`): for the eleven RECORD-AEAD rows the row's own `lifetime_minutes`/`lifetime_hours`/`lifetime_days` (four 15-minute, five 24-hour hand-off, two 180-day); for `syn-verifier-response-ecdh-{transaction}` the class `ephemeral_p256.lifetime_minutes: 15` (baseline `onboarding-synthetic-v1.yaml:7697`, canon "maximum 15 min", `ops-keys.md:358`). As a catalogue-integrity check derived from the catalogue data (not a new policy), a `per_record_aead_aes256` row without exactly one positive lifetime field is refused at catalogue admission before any cryptographic operation. The values come only from the catalogue and baseline.
- [ ] #2 **Exact-instant refusal; clock.** From `expires_at` (the instant itself is already expired, the boundary the broker applies to its 15-minute ECDH lease) every encrypt, decrypt, wrap, unwrap, agreement or key-status-for-use of that version is refused with an expired/destroyed refusal; strictly before it the same operations succeed. The lifetime clock is the broker's platform clock seam (the one the ECDH lease and the AEAD-30 overlap already use), NOT the signed time anchor; the run-horizon refusal still applies first, so the 180-day rows (longer than any run) matter for restart and post-teardown sweeps, not for in-run refusal.
- [ ] #3 **Broker-side destruction, all twelve rows.** The broker destroys the token object of an expired version at expiry through the same destruction path and record as an explicit `destroy`, without any later request: an unused EPHEMERAL-P256 agreement key is destroyed at its 15-minute expiry even if no decrypt or finish call ever arrives (canon "destroy on final compare-and-swap or expiry", `ops-keys.md:358`). Absence is shown by listing the real token. A destroy, committed consume, logout, delivery deletion, final compare-and-swap or failure cleanup before expiry still works and expiry then does nothing further.
- [ ] #4 **Restart and no reuse (minimum canon-supported behaviour).** Instantiation time, original expiry and the destroyed/expired id set are durable. A restart never resets or extends a lifetime; a destroyed or expired logical id can never be re-instantiated nor adopted from the token (single instantiation, `ops-keys.md:143-145` "no rotation or reuse"); a restart after expiry destroys any expired object before the broker serves a request, and an unexpired object is destroyed at its ORIGINAL expiry. Whether an unexpired key stays usable across a restart is not required by canon (loss terminates only the exact transaction, `ops-keys.md:356-362`) and is neither required nor forbidden here; the existing refusal for an unknown key stays.
- [ ] #5 **Unchanged semantics.** Fresh key and nonce per record, 96-bit nonce, 128-bit tag, AES-GCM nonce-reuse refusal, the AEAD-30/MAC-30 maximum lifetimes and overlap windows, ECDH-ES content-key sizes, the atomic ciphertext-digest binding and final compare-and-swap, every .151/.22/.63/.70 broker refusal and no plaintext/private export are unchanged; no new caller API, approval, policy or TTL value.
- [ ] #6 **Causal tests.** Over the real running broker and a real SoftHSM2 token, with the broker's existing constructor clock seam (`private val clock: () -> Instant`, `Pkcs11KeyBroker.kt:105`, `Broker.kt:53` at the accepted .151 candidate C14 `bfadd839`), each of AC #1-#4 has a positive and its own causal negative after an unmutated control: use at `expires_at - 1 s` succeeds and at `expires_at` is refused; the token object is listed before and absent after (including the never-called EPHEMERAL-P256 key); re-instantiation after expiry and after explicit destroy is refused; restart before expiry neither resets nor extends the lifetime and destroys at the original expiry; restart after expiry leaves no expired object; one row per lifetime unit (15 minutes, 24 hours, 180 days) plus the EPHEMERAL-P256 row is exercised; each refusal is mutation-proven in an out-of-tree copy.
- [ ] #7 **One broker image; re-emitted producer registry.** The task rebuilds the broker image. Before acceptance it re-runs the nine synthetic-key-provider-v1 runtime tests and the 26 live provider rows of the .151 matrix on the rebuilt image, and re-emits the content-addressed producer registry (registry manifest, config and layer digests, the seven PENDING_PRODUCER records, the pull receipts) bound to its own candidate, naming the .151 manifest digest it supersedes. From acceptance this re-emitted set is the CURRENT accepted upstream producer set and is immutable for its consumers: BGOW-001.85 (which depends on this task), BGOW-001.86, BGOW-001.134 (live rows #05/#08/#18/#20/#28/#29) and BGOW-001.45 (the 33-row closure) bind that set, never repair, rebuild or relock it and mix no past pin with it; the .151 candidate's own registry stays historical evidence of .151 (its provider lock pins OpenBao, SoftHSM2, the PKCS#11 module and the plugin, not the broker image, `ProviderLock.kt:8-11`). The Final Summary records old and new image digests and this handover.
- [ ] #8 **Boundary.** Only `infra/key-management` changes. `infra/key-management/compose.yaml` (pinned at `6ee74f27…` in `Composition.kt:87` at the accepted .151 candidate C14 `bfadd839`), `Composition.kt`, `control-plane-composition-v1.jcs.json`, the provider/transport locks, the unresolved-qualification ledgers, `docs/` and `baseline/` stay byte-identical; if a compose byte must change the task stops for scope review. The .151 boundary guard and focused lanes stay green and are re-run on the rebuilt broker.
- [ ] #9 **AEAD-30/MAC-30 replacement.** Per ops-keys.md (AEAD-30 and MAC-30 lines): a key of class AEAD-30 or MAC-30 has a maximum life of 30 days; its successor version is instantiated at seven days remaining; the superseded AEAD-30 key stays decrypt-only for the class-default overlap of at most 15 minutes (an explicit catalogue-row value replaces, never adds to, that default and never exceeds 24 hours) and the superseded MAC-30 key stays verify-only for at most 24 hours, after which each is refused for every operation and destroyed through the same path as AC 3; the replacement schedule is durable across a restart like AC 4 and uses the platform clock seam of AC 2. Where the broker already enforces a rule here the task proves it instead of re-implementing it. With the injectable clock and the real SoftHSM2 token, the tests cover T-7d minus 1 s (no successor), T-7d (successor exists), overlap end minus 1 s (old key still decrypt-only or verify-only) and overlap end (refused), including the `pid-provider-abca-mac` MAC-30 row (30 d / rotate at 7 d / verify-only 24 h), each with a causal negative after an unmutated control.
- [ ] #10 **Human demo and automated drive (FULL every-task rule, no waiver).** The automated smoke drive is this task's AC 6 real-broker and real-SoftHSM2 positive and causal tests (including the AC 9 clock-seam boundary tests) run on the rebuilt broker image, recorded with exact candidate inputs, command and result. The human AC is deferred honestly to the single final campaign walkthrough: this task has no surface of its own, so in that walkthrough a human, in the declared run environment, observes its effects only through the live flows of BGOW-001.151, BGOW-001.85, BGOW-001.86 and BGOW-001.134 (the broker image and re-emitted producer registry they bind, and the key-expiry, destruction and replacement refusals those flows exercise), and an independent reviewer repeats the bounded procedure; this is the only deferred human AC. After the exact-C PASS and fast-forward this task is Demo Pending until that one final owner walkthrough, and consumer engineering follows the accepted Demo Pending rules. No fabricated human PASS and no intermediate human block.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Admit the twelve rows' lifetimes from the catalogue/baseline, persist `created_at`, original `expires_at` and the destroyed set in durable broker state (the author identifies the existing store; at the accepted .151 candidate C14 `bfadd839` `destroyed` is memory-only (`Pkcs11KeyBroker.kt:116`, `Broker.kt:56`), per .151 security review S1 and the independent clarification §3.5), refuse from the exact instant on the platform clock seam, destroy the token object by the existing destruction path at expiry (an expiry trigger, plus a sweep before serving after a restart), and re-arm unexpired keys at their original expiry. Schedule the AEAD-30/MAC-30 successor at seven days remaining and refuse the old key after its canon overlap (AC 9). Prove each transition with the real token and the injectable clock, then re-run the .151 focused lanes and the provider runtime tests on the rebuilt broker and re-emit the producer registry (AC 7). Verification commands (the exact argv is recorded in the activation Notes): `automation/bin/swarm preflight --phase pre-work --task <NEW_ID> --base A --evidence DIR`; the `:ops-keys` Gradle `opsKeysTest` and boundary-guard tasks through the existing run-target path; `git diff --check A..C`; `automation/bin/swarm preflight --phase pre-candidate ...`; `automation/bin/swarm verify-candidate <NEW_ID> --base A --candidate C`; `make verify` only when ROOT admits it. Ordering: this task depends only on BGOW-001.151 and precedes its consumers: BGOW-001.85 depends on it, so .86, .152, .134 and the BGOW-001.45 release candidate follow transitively (.134 and .45 also list it directly). After the exact-C PASS and fast-forward the task is Demo Pending until the single final owner walkthrough of AC 10; its AC 6 tests are the designated automated drive.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker identity: bgow-168-implementation-opus55-a1 (Claude Opus 5.5 xhigh, first implementation attempt; native registered worktree; host-authenticated local profile)
Worker branch: codex/bgow-001-168-attempt-1
Expected worker worktree: REUSED carrier /workspaces/bg-open-wallet/.worktrees/bgow-001.151-attempt-12 (container Git cwd; host alias /home/user/work/bg-open-wallet/.worktrees/bgow-001.151-attempt-12); the directory name is historical (BGOW-001.151 attempt 12; its closure branch codex/bgow-001-167-closure stays at the integrated R); the checked-out branch is codex/bgow-001-168-attempt-1 created from A1
Verification commands: automation/bin/swarm preflight --phase pre-work --task BGOW-001.168 --base A1 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.168/1/bgow-168-implementation-opus55-a1; run_gradle :ops-keys:opsKeysTest :ops-keys:opsKeysCompiledBoundary = gradle --console=plain --dependency-verification=strict --no-daemon --offline --project-cache-dir /work/gradle-project :ops-keys:opsKeysTest :ops-keys:opsKeysCompiledBoundary inside the sealed scripts/build/run-target.sh lane via an out-of-tree focused-opskeys target (derivation /home/vscode/bgow-scratch/evidence/BGOW-001.151/12/bgow-151-implementation-sonnet55-a7/pk/make-focused-lane-v4.py sha256 60eec0dc43dc08561eb5e0270ba0178604c5bbc0238cd846bf4a788a02a560f5 --preset opskeys, no repository edit, run-target.sh has no such target at R) and the authoritative superset scripts/build/run-target.sh verify (gradle check) only when ROOT admits it; git diff --check A1..C1; automation/bin/swarm preflight --phase pre-candidate --task BGOW-001.168 --base A1 --evidence /home/vscode/bgow-scratch/evidence/BGOW-001.168/1/bgow-168-implementation-opus55-a1; automation/bin/swarm verify-candidate BGOW-001.168 --base A1 --candidate C1; make verify only when ROOT admits it
Task identity: every <NEW_ID> in the committed Plan means BGOW-001.168; the frozen Plan, ACs and scope are not rewritten.
CRCP Phase A: TRIGGERED
CRCP Phase A locator: /home/vscode/bgow-scratch/evidence/BGOW-001.168/1/phase-a-sonnet55-a1/PHASE-A.md
CRCP Phase A SHA-256: 79275d5383e6641301ba9edb6a6828fcb00fdc9fac091d24c7801f61535ace0c
Accepted Demo Pending dependency BGOW-001.151 (C14 bfadd839) permits ordinary engineering; BGOW-001.167 AC 6 human walkthrough stays pending and is not touched by this task.
Plan provenance (committed at P2 12db2060c4724d8ed1c679bdf6e6bf463fd81a0e, preserved verbatim; not dispatch fields):
Plan provenance (external evidence; not an attempt, not a review and not a dispatch): contract text from the external draft TASK-CONTRACT-DRAFT-v2.md sha256 d6188d1f57ba67d6d2f4fe3ed2fee9ec34e02a34f3f93d8e8c7fd44bc267fdca (basis BGOW-001.151 Final Summary D9; independent scope clarification REPORT.md sha256 f0c7b72662ca5b601c2e2b3eae0c1a343f6b12f12912067fdfd0a3d7100da665, decision DEFERRABLE, five tightenings), re-read against main 89335cd97fd45684de21bef4c250096f30059a5d where docs/ and baseline/ are byte-identical to A12 1c1a9862 and the cited lines hold at the accepted .151 candidate C14 bfadd839.
Scheduling: no TTL value, approval or policy is added. The BGOW-001.134 dependency list was extended with this task in the same plan commit so that the producer precedes its consumer; the BGOW-001.45 dependency list was extended in the same commit.
P1 review round 1 (report sha256 5120b3578eb0b01489f16544b23f77f6321214706c3026b5a3b56754cab205e6) findings B1 and U7 are closed by this task's AC 7 (producer-set lineage) and AC 9 (AEAD-30/MAC-30).
<!-- SECTION:NOTES:END -->
