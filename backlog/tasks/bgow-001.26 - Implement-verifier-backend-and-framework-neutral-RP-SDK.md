---
id: BGOW-001.26
title: Implement verifier backend and framework-neutral RP SDK
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-23 04:40'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
  - BGOW-001.22
  - BGOW-001.24
  - BGOW-001.25
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/pkg-rp-sdk.md
  - docs/components/svc-verifier.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
  - docs/requirements/wallet.md
modified_files:
  - services/verifier
  - packages/rp-sdk
  - package-lock.json
  - settings.gradle.kts
  - package.json
parent_task_id: BGOW-001
type: task
ordinal: 26000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: implement SVC-VERIFIER and PKG-RP-SDK for exact remote OpenID4VP and proximity request/result semantics with bounded one-time state and typed outcomes.
requirement_ids: WAL-004–WAL-008; WAL-029–WAL-033; SRV-022; SRV-031; DAT-001; DAT-002
contract_ids: CTR-008; CTR-027; CTR-028; CTR-031; CTR-033
acceptance_ids: ACC-003–ACC-007; ACC-020; ACC-027; ACC-030; ACC-032; ACC-036; ACC-047–ACC-051; ACC-053; ACC-063; ACC-064; ACC-067
component_ids: SVC-VERIFIER; PKG-RP-SDK
journey_ids: J-03–J-05; J-15–J-17; J-23–J-24
risk_ids: R-03; R-04; R-14; R-17; R-19; R-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Generate exact 300-second byte-idempotent signed request objects and fixed post-terminal GONE behavior with ES256/x5c/client-ID and fresh response-encryption binding
- [x] #2 Enforce request five-minute, raw response fifteen-minute one-time, typed result fifteen-minute one-time and replay-cache twenty-four-hour limits with no backup or raw-result retention
- [x] #3 Return distinct typed invalid, indeterminate and unsupported outcomes; the TypeScript SDK has no React runtime dependency and never coerces non-success to valid
- [x] #4 Browser/DC API, combined, intermediary, ZKP, representation and payment-SCA routes have no entry point, resolver, call or state and fail before request creation
- [x] #5 RP-pseudonym generation, storage, selection and presentation are absent: no entry point, resolver, call or state exists, a request for a pseudonym rejects before any disclosure, and no PID, account or unit key and no protocol metadata is accepted as a substitute for one
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Attempt 1 returned BLOCKED, correctly — and the block corrected a manager error

Attempt 1 wrote no production code. It probed by execution, found a structural conflict, restored
the worktree clean, and stopped rather than weakening an oracle. **Its report is correct**; I
verified both claims.

The npm lockfile closure is pinned to **exactly three entries**, asserted independently in two
places, both under `scripts/build/` and outside this task's declared paths:

`scripts/build/verify_lock.py:86`

```python
require(set(packages) == {"", "build-logic/node-foundation",
                          "node_modules/@bg-open-wallet/build-foundation"},
        "npm dependency closure drift")
```

`scripts/build/node-check.mjs:60`

```js
assert.deepEqual(Object.keys(lock.packages).sort(), [
  "", "build-logic/node-foundation", "node_modules/@bg-open-wallet/build-foundation",
]);
```

So adding `packages/rp-sdk` to `workspaces` cannot pass the gates from within this task.

### The error was mine, and the fix is smaller than widening

**My dispatch instructed the worker to register the SDK as an npm workspace. That was wrong.**
The generalisation "npm components register in `package.json` workspaces" is true elsewhere in
this repository but false here, because the lock closure is pinned by exact set equality.

**The RP SDK does not need to be a workspace at all.** It ships **zero dependencies**, so there is
nothing for `npm ci` to install or link. Node 24 runs TypeScript directly. What it needs is simply
to be *executed* by a declared command.

Root `package.json` `scripts` is **unconstrained** by both oracles — I grepped both for any
`scripts` assertion and there is none — and `container-entrypoint.sh` runs `run_npm_script
test:unit` in the `unit-test` and `verify` lanes. `package.json` is already in this task's declared
paths.

I verified the mechanism by execution rather than reasoning about it:

```
node --test build-logic/node-foundation/test/*.test.mjs packages/rp-sdk/test/*.test.ts
  → # pass 2  # fail 0
node --test "packages/rp-sdk/**/*.test.ts"
  → # pass 2  # fail 0   (Node's own ** expansion, found a nested test too)
```

A bare directory argument does **not** work — Node treats it as a module to load — so the glob
form the existing script already uses is the correct one.

**Therefore: extend `test:unit` to cover the SDK's tests, and do not touch `workspaces` or the
lockfile.** `services/verifier` still registers normally in `settings.gradle.kts`, which is
declared and unaffected.

Note one consequence to accept rather than work around: `node-check.mjs format-check` walks a
fixed path list that does not include `packages/rp-sdk`, so the SDK is not format-checked. That
file is outside this task's declared paths and must not be modified here.

## Attempt 2 FAILED review — two implementation defects and five oracles that cannot fail

Accepted and to be preserved: AC #3's typed outcomes in **both** components (mutating
`STALE`/`WARNING` to valid reddens both), the SDK's **zero dependencies** and erasable-syntax
discipline (adding a dependency reddens the manifest test; a runtime `enum` fails under Node 24
with `ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX`), the **route** allowlists in both components, Gradle
registration with a plain relative `projectDir`, zero external coordinates, and the untouched
`workspaces` / `package-lock.json` / `scripts/build`.

The reviewer ran fourteen mutations. Six behaved correctly. Eight did not.

### Implementation defects — these are real, not test gaps

**A (BLOCKING) — AC #1 response-encryption binding is absent.**
`OnlineRequestBuilder.kt:36` creates a response key, but `EphemeralVerifierStore.kt:46` accepts
**any caller-supplied "decryption key"**, and terminalization destroys the advertised private key
without ever using it. The reviewer supplied `"not-a-jwe"` and `"unrelated-key"` and the public
pipeline returned **`VALID`**. AC #1 requires a *fresh response-encryption binding*; there is
currently no binding at all.

**B (BLOCKING) — AC #2 expired request identifiers are retained indefinitely.**
`purgeExpired()` terminalizes expired sessions but never removes them, so request IDs stay in
`sessions` forever. That contradicts the five-minute request bound and the no-retention rule.

### Oracle defects — tests that cannot fail for the reason their names claim

**C (BLOCKING) — the SDK lane executes exactly one named file.** The zero-test hazard is closed
(`expected=4 actual=1` reddens), but the reviewer added a **second SDK file containing an
unconditional failing test** and `npm run test:unit` still exited 0 with `SDK_TEST_COUNT=4`,
because `package.json:18` runs only `rp-sdk.test.ts`. This is the same cannot-fail class one level
out. **The lane must execute every SDK test file and fail if any is added but unrun.**

**D (BLOCKING) — the SDK lane bypasses npm package resolution.** It imports `../src/index.ts`
directly, so package export integrity is never exercised: mutating `exports["."]` to
`./src/missing.ts` left all four tests and the root lane **green**. `npm pack --dry-run` passes but
is not a declared gate.

**E (BLOCKING) — the GONE body is not proven safe.** `VerifierTest.kt:168` checks only equality
and status, so mutating the `410` body to contain `session` and `presentation` leakage left
`ac1-signed-request-idempotent-gone` green. AC #1 requires the fixed post-terminal response to
carry **no session or presentation information**.

**F (BLOCKING) — the no-backup proof checks names, not behaviour.** `VerifierTest.kt:282` inspects
public method names and filesystem-typed fields only, so adding a **private in-memory raw-response
backup** left `ac2-one-time-retention-replay` green. AC #2's "no backup and no raw-result
retention" is therefore unproven.

**G (BLOCKING) — the claim allowlists are denylists in disguise, and pass for the wrong reason.**
Adding `pseudonym` to the SDK production claim set left all four SDK tests green; adding it to both
Kotlin production claim collections left `ac4-ac5-route-and-pseudonym-absence` green.

The mechanism matters: the tests submit forbidden claims **individually**, while production
requires exact whole-set equality — so the forbidden request still rejects, but **for a size
mismatch rather than for the claim**. The test passes for the wrong reason, which is why an added
forbidden claim is invisible. There is no independent literal claim-map equality.

Route inventories were done correctly and are the model to copy: independent literal plus
production-set equality, verified by **addition**.

### The pattern across C, D, F and G

Each proves something adjacent to the claim rather than the claim itself — one file instead of all
files, a source path instead of the package contract, method names instead of stored bytes, a size
mismatch instead of a claim rejection. **Ask of every assertion what would still pass if the
property were false.**

## Attempt 3 FAILED review on one finding — and the fix must be an inversion, not more recursion

**15 of 17 items PASS.** Both implementation defects are genuinely closed, verified in the sealed
environment with probes beyond the ones I named:

- Response-encryption binding: `not-a-jwe` rejects; a JWE encrypted to an unrelated EC key rejects;
  **a JWE encrypted for request B and submitted to request A rejects**; unencrypted plaintext
  rejects; a fresh JWE for its own request returns `VALID`. The binding is genuinely per-request.
- Expired-identifier retention, one-time raw/result consumption and all four TTLs pass.
- SDK discovery, package resolution through `@bg-open-wallet/rp-sdk` (a broken `exports` map now
  fails with `ERR_MODULE_NOT_FOUND`), the GONE fixed-body assertion, and the claim allowlists with
  **typed `CLAIM_NOT_ALLOWED` rejection reasons** all pass.
- The reviewer accepted the `test/`-rooted discovery boundary as reasonable convention.

### The one finding — and why the obvious fix is wrong

`VerifierTest.kt:550` walks the store looking for retained response bytes, but recognises only
`ByteArray`, `Map`, `Iterable` and `Pair`, and stops recursing at `AtomicReference`, `String`,
arrays and non-`bg.openwallet.verifier` containers (`:571`). Two planted backups stayed green:

- `AtomicReference<ByteArray?>` holding an exact encrypted-response copy
- a reversible Base64 `String` holding the encrypted response

The implementation contains no such backup — this is purely an oracle defect. But AC #2's
"no backup and no raw-result retention" is currently unproven.

**Do not fix this by recognising more container types.** That is a **denylist over
representations**, and it cannot converge: bytes can be held in any wrapper, any encoding, any
reversible transform. Enumerating hiding places is the same trap that cost BGOW-001.28 two attempts
on its Trust Mark check and this task two attempts on its claim sets.

**Invert it.** Assert that the store's **complete declared state is exactly a known literal
inventory**, then assert the post-erasure condition of each member of that inventory. A new field
of *any* type — `AtomicReference`, `String`, array, third-party wrapper — then fails on the
inventory equality without the oracle needing to understand what it contains.

That is the same shape that already works in this candidate for routes, claims, outcomes and
states: an independent literal plus production-set equality. It is the only form of absence proof
this campaign has seen converge.

## Attempt 4 FAILED on one finding — 18 of 19 PASS, and the closing step is bounded

The inversion worked. `VerifierTest.kt:558` compares a literal seven-name set against
`EphemeralVerifierStore::class.java.declaredFields` — the **real** JVM declared-field list, not a
hand-maintained duplicate — with no representation-type branching. All three named escapes
(`AtomicReference<ByteArray?>`, reversible Base64 `String`, `BigInteger`) reddened identically on
inventory drift, and normal-entry poisoning of `sessions`, `rawResponses` and `results` each
reddened on its own named assertion.

Everything else passed: the per-request response binding, all four TTLs with one-time semantics and
expired-session removal, SDK nested discovery and zero-test detection, package self-resolution
through `@bg-open-wallet/rp-sdk`, GONE privacy, claim allowlists with typed `CLAIM_NOT_ALLOWED`,
typed outcomes in both components, the zero-dependency erasable SDK, route allowlists, Gradle
integration with zero external coordinates, and untouched protected paths.

### The finding — member *content* is pinned, member *representation* is not

Two escapes stayed green by replacing an expected member with a **container subclass** carrying a
hidden field:

- `rawResponses` as a `LinkedHashMap` subclass with a `concealedResponse` field: normal entries
  erased, **309 encrypted-response bytes retained**, and the oracle printed
  `RAW_RESPONSE_ERASURE_PROVED … PASS ac2-one-time-retention-replay`, exit 0.
- `replayDigests` as a map subclass exposing exactly the expected digest/expiry entries while
  holding the same hidden backup: likewise green.

`.isEmpty()` at `:584` and logical map equality at `:590` constrain what a member *contains*, not
what it *is*. No additional store field is involved, so the inventory equality never fires.

### The fix, and why it terminates

**Assert each member's exact runtime class alongside its content.** A subclass then fails on the
type comparison without the oracle needing to inspect what it conceals — the same inversion shape,
applied one level in.

That completes the store's declared state on all three axes:

- **which fields exist** — set equality over `declaredFields` (already done)
- **what each field is** — exact runtime class per member (this attempt)
- **what each field holds** — the existing per-member content assertions

Once all three hold, concealment inside the store requires production to *declare* a different
type, which the class assertion catches. Anything further would live outside the store entirely and
is a different object's obligation, not this oracle's. **This is the last hardening step for AC #2;
do not extend the pattern further.**

Note the implementation has been correct since attempt 3 — attempts 4 and 5 harden the proof, not
the behaviour.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Kotlin verifier request/state/result APIs and framework-neutral TypeScript SDK, exact JAR/encryption/state machines and profile validators. Exercise one-time delivery, expiry, replay, malformed, wrong-key/purpose, privacy, no-backup and disabled-channel tests in Docker.
<!-- SECTION:PLAN:END -->





## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 5
Worker branch: codex/bgow-001-26-attempt-5
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 5
Assigned base: c6f377c300ab26ef65d8e253fd11b9f47de7ae1b
Candidate commit: a0b2d9e4721e87a01cae10fbfe4ea7f356033789
Reviewed candidate: a0b2d9e4721e87a01cae10fbfe4ea7f356033789
Review verdict: PASS
Verification result: PASS
Integration commit: a0b2d9e4721e87a01cae10fbfe4ea7f356033789
<!-- SECTION:SUMMARY:END -->
