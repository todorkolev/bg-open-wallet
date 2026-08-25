---
id: BGOW-001.27
title: Implement reference verifier application and verifier-local integration
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-24 23:19'
labels:
  - feature
  - implementation
  - integration
milestone: m-0
dependencies:
  - BGOW-001.24
  - BGOW-001.25
  - BGOW-001.26
  - BGOW-001.74
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/components/app-verifier.md
  - docs/components/pkg-rp-sdk.md
  - docs/components/svc-verifier.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - apps/verifier
  - integration/verifier
  - package.json
  - package-lock.json
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 27000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: implement APP-VERIFIER and verifier-local integration for both registered use cases, mandatory ReaderAuth and an accessible assisted-web alternative.
requirement_ids: WAL-004–WAL-006; WAL-008; WAL-014; WAL-016; WAL-026; SRV-022
contract_ids: CTR-008; CTR-027; CTR-028; CTR-042; CTR-043
acceptance_ids: ACC-003–ACC-007; ACC-024; ACC-025; ACC-029; ACC-036; ACC-047; ACC-063; ACC-064; ACC-067
component_ids: APP-VERIFIER
journey_ids: J-03–J-05; J-15–J-17; J-23–J-24
risk_ids: R-03; R-04; R-14; R-17; R-19
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Render registered request, disclosure purpose and typed result states accessibly for both exact RP fixtures without persisting raw response/result or a stable cross-session identifier
- [x] #2 The Android verifier fork always supplies a non-exportable ES256 ReaderAuth signer instead of null/unset and the iOS adapter accepts only validated ReaderAuth
- [x] #3 synthetic-assisted-web-v1 provides an accessible decline-capable route for both fixtures with equivalent purpose and disclosure information
- [x] #4 Before the first browser accessibility execution, package.json declares and package-lock.json resolves the exact axe-core version and integrity selected for the active profile; runtime selection or floating install rejects. All disabled channels reject before request/state and local Docker browser/API integration tests cover accessibility, expiry, cancellation, replay, malformed input and privacy leakage
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Attempt 1 returned BLOCKED, correctly — AC #4 needs infrastructure that does not exist

Attempt 1 wrote no code. It probed the **exact sealed image** before editing anything and
established by execution that AC #4's browser obligation cannot be met in this task's scope:

- no Chromium, Chrome or Firefox executable present;
- runner npm cache empty — `npm view axe-core version --offline` returns `ENOTCACHED`, rc `1`;
- the runner enforces `NPM_CONFIG_OFFLINE=true` and Docker `--network none`;
- the build-foundation oracle expects component Dockerfiles to remain absent.

It left the worktree clean, removed the temporary probe volume, and reported rather than
fabricating browser evidence or weakening a control. **The report is correct and I verified the
same facts independently.**

### Manager triage — chartered BGOW-001.74 rather than widening this task

The obligation is real: canon mandates the web accessibility gate at
`docs/requirements/wallet.md:33` (WAL-014) and `docs/requirements/acceptance-criteria.md:51`
(ACC-029). And it is **not this task's alone** — three tasks need the same infrastructure:

- **BGOW-001.27** (this task) AC #4 — Docker browser/API integration tests;
- **BGOW-001.40** (independent WebAuthn self-care portal) AC #4 — accessible bilingual browser and
  API tests consuming the axe-core entry accepted here;
- **BGOW-001.53** (bilingual critical-flow accessibility suite) AC #3 — the web gate using that
  same pinned entry.

**BGOW-001.58** (verified offline JVM dependency provisioning) already solved exactly this shape
for the JVM and is `Done`. Rather than bloat this task with build-image work, the same pattern is
chartered as **BGOW-001.74** (verified offline browser and npm provisioning), now a declared
dependency of `.27`, `.40` and `.53`.

**What remains this task's own work is unchanged**: the task-local axe-core pin with exact version
and integrity, rejection of runtime selection and floating installs, APP-VERIFIER itself, ReaderAuth,
the assisted-web route, and the disabled-channel rejections. Only the browser *execution* moved.

## Attempt 2 returned BLOCKED — and the cause was my dispatch, not the task

Attempt 2 implemented AC #1, AC #3 and the AC #4 enforcement logic, and wrote AC #2's adapters, then
stopped at a registry preflight it could not pass without editing an out-of-scope control. **It was
right to stop.** The failures were:

```text
untracked recognized native lock: apps/verifier/package-lock.json
native-lock registration drift; missing=['apps/verifier/package-lock.json'], unknown=[]
```

### The misreading was mine

I told the worker the axe-core pin belonged in a **new per-component file**,
`apps/verifier/package-lock.json`, on the strength of canon's phrase *"task-local
`package-lock.json`"*. That reading is wrong, and the repository says so in three places:

- `scripts/build/component_registry.py:40` defines `NPM_LOCK` as the **root** `package-lock.json`,
  and `:79` assigns exactly that to **APP-VERIFIER** — described in its own comment as "an explicit
  repository-owned decision". `:78` assigns the same root lock to **APP-SELFCARE**.
- The registry actively refuses any unregistered per-component lock, which is precisely the error
  above.
- **BGOW-001.53's own plan settles the intent**: the web gate uses the axe-core version and
  integrity *"already accepted by the verifier task's task-local lock rather than a newly chosen
  one, **so the two lanes cannot drift apart**, and it **adds nothing to any locked dependency
  closure beyond that entry**."* One entry, one closure — not a file per component.

So **"task-local" means pinned in the repository's lock rather than fetched, floating or
runtime-selected.** It is the *entry* this task accepts, and BGOW-001.40 and BGOW-001.53 consume
that same entry — which is exactly why `.40` phrases it as "the already accepted exact axe-core
package-lock entry from BGOW-001.27".

### What this task actually owns

**BGOW-001.74 already placed the entry** in the root lock: `axe-core@4.10.3`, integrity
`sha512-Xm7bpRXnDSX2YE2YFfBk2FnF0ep6tmG7xPh8iHee8MIcrgq762Nkce856dYtJYLkuIoYZvGfTs/PbZhideTcEg==`,
resolved from `file:/dependencies/web/npm/axe-core-4.10.3.tgz`, with the closure oracles asserting
that entry exactly.

This task's AC #4 obligation is therefore **acceptance and enforcement, not authorship**: consume
that pinned entry, and make a floating specification, a runtime selection, or drift from the pinned
integrity **reject**. No new lock file, no closure change, no registry change.

Attempt 2's AC #1–#3 work and its rejection tests are sound and should be carried forward; only the
pin's location changes.

## Attempt 2 BLOCKED on a duplicate lock — the axe-core pin is the ROOT lock, not a new file

Attempt 2 implemented AC #1–#4 but returned BLOCKED because it created a **separate**
`apps/verifier/package-lock.json`, which the component registry rejects: `NATIVE_BASENAMES`
recognises any `package-lock.json` as a native lock, and `component_registry.py:79` attributes
APP-VERIFIER the **root** `NPM_LOCK`, so an unregistered second lock is drift. The worker was right
not to change the registry (out of scope) and right to stop.

**The block dissolves on the correct reading of canon.** WAL-014 and ACC-029 say the gate uses the
axe-core entry from "a task-local `package-lock.json` **accepted by** BGOW-001.27". I verified what
that resolves to:

- BGOW-001.74 already pinned `axe-core@4.10.3` in the **root** `package-lock.json`
  (`node_modules/axe-core`, integrity `sha512-Xm7…TcEg==`, `resolved:
  file:/dependencies/web/npm/axe-core-4.10.3.tgz`) and in root `devDependencies`.
- BGOW-001.27 **declares the root `package.json` and `package-lock.json`** in its own
  `modified_files`, and APP-VERIFIER is attributed that root lock by the registry — the same
  attribution PKG-RP-SDK and the other npm components share.
- The worker's task-local file carried the **identical** integrity — a pure duplicate.

So "task-local package-lock.json accepted by BGOW-001.27" is the **repository lock this task owns**,
which BGOW-001.74 populated. "Task-local" means owned/accepted by the task, not a file in the
component directory. A second copy also **forks** the pin, which the attempt-2 dispatch explicitly
forbade.

### Attempt 3: consume the root pin, do not create a lock file

- **Delete any `apps/verifier/package-lock.json`.** There is exactly one axe-core pin, in the root
  lock, owned by this task and provisioned by BGOW-001.74.
- Re-anchor AC #4's enforcement — floating spec rejects, runtime selection rejects, altered
  integrity rejects — to the **root** lock's `node_modules/axe-core` entry. The logic already
  written is reusable; only its target changes.
- Do not touch `scripts/build`, the registry, the root closure oracles, or root `workspaces`.
- AC #1–#3 were implemented and are stashed on the worktree; keep them.

## Attempt 4 FAILED review — the axe reconciliation is accepted; three real defects remain

**The axe-core reconciliation is fully confirmed and must be preserved.** The reviewer verified by
execution: no `apps/verifier/package-lock.json` (`3 native locks`, preflight clean); the sole pin is
the root lock; `verify_lock.py` and `node-check.mjs` are unchanged and a root `4.10.3 → ^4.10.3`
mutation still refuses; `make provision-web-dependencies` verified BGOW-001.74's store and the
browser/API suite ran against it; disabled channels reject **before** entropy allocation
(`application.ts:103`); AC #3 assisted-web is decline-capable with equivalent info and no
wallet/credential/identity state; `:verifier-local` registers with a plain relative `projectDir`
and its six tests run under `check`; zero external Gradle coordinates; scope and commit hygiene
clean. Keep all of it.

Three blocking defects — all in the verifier logic and its oracle, all in this task's scope.

### Finding A (BLOCKING) — AC #1 renders only English
`server.ts:79` always calls `renderTypedResult(result.state, "en")`. A valid request to
`/api/presentation-results?lang=bg` returned `contains_bg=false, contains_en=true`
(`<h2>Typed result: VALID</h2>`). AC #1 requires **all** typed result states rendered accessibly in
**both** Bulgarian and English. Thread the requested locale through the typed-result API, and cover
every typed state in both locales.

### Finding B (BLOCKING) — AC #2 accepts P-384 as ES256
`ReaderAuth.kt:78` checks only `publicKey.algorithm == "EC"`, not the curve. A P-384 signer
self-labelled ES256 was **accepted** (`P-384 signer self-labelled ES256 was accepted`). ES256 is
ECDSA over **P-256 specifically** — require the P-256 curve (and SHA-256), and reject any other
curve. The existing null-provider and empty-signature rejections are correct; keep them.

### Finding C (BLOCKING) — the purpose/disclosure oracle derives from production
`verifier.unit.test.ts:69` takes its expected purpose/disclosure text from production
`REGISTERED_USE_CASES`, so changing the registered English purpose to
`MUTATED PURPOSE THAT IS NOT THE REGISTERED FIXTURE` left both AC #1 and AC #3 tests green
(`# pass 2 # fail 0`). This is the campaign's completeness-from-implementation defect, and it is
**why Finding A slipped through**. Anchor the expected purpose/disclosure text to an **independent
literal** (from the canonical fixtures `RP-SYN-EGOV-LOGIN` / `RP-SYN-AGE-CHECK`), plus an equality
assertion that production equals it — a literal alone catches a wrong value but not a wrong locale,
so pair it with a per-locale rendering assertion that a mutated purpose OR an English-only render
reddens.

**Sweep for the sibling pattern**: any test drawing an expected value from production is the same
defect. Report each and what you did.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the TypeScript verifier UI/BFF integration, exact two RP journeys, accessible assisted-web flow and platform ReaderAuth adapters. Add axe-core once to the task-native root package.json and resolve its exact version/integrity into package-lock.json before browser execution; fail closed on absent, floating or mismatched declaration/lock and do not treat G1 or baseline/versions.lock as the executable tool pin. Register the shared native lock in the active component manifest. Add unit, browser accessibility, API contract and disabled-route tests using only generated synthetic fixtures.
<!-- SECTION:PLAN:END -->





## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 5
Worker branch: codex/bgow-001-27-attempt-5
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 5
Assigned base: c665b7af1089ef91575319229cdf0abe944390a0
Candidate commit: df0c2139c8f8452f0657f168030982faa4ecdfaf
Reviewed candidate: df0c2139c8f8452f0657f168030982faa4ecdfaf
Review verdict: PASS
Verification result: PASS
Integration commit: df0c2139c8f8452f0657f168030982faa4ecdfaf
<!-- SECTION:SUMMARY:END -->
