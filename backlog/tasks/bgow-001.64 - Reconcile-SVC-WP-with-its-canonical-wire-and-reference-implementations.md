---
id: BGOW-001.64
title: Reconcile SVC-WP with its canonical wire and reference implementations
status: Done
assignee: []
created_date: '2026-08-15 12:16'
updated_date: '2026-08-23 14:21'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.10
  - BGOW-001.11
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/components/svc-wp.md
  - docs/architecture/implementation-technology-stack.md
  - docs/requirements/services.md
modified_files:
  - services/wallet-provider
parent_task_id: BGOW-001
type: task
ordinal: 64000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: bring the accepted Wallet Provider issuance and lifecycle surface into conformance with the canonical run-scoped WIA/KA wire and close the binding, atomicity and validation gaps a reference audit found against the EUDI and Swedish implementations.
requirement_ids: SRV-001; SRV-020-SRV-021
acceptance_ids: ACC-011
component_ids: SVC-WP
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The issuance surface is the canonical run-scoped route and request shape fixed by the profile, and a conforming client is served rather than refused
- [x] #2 WIA and KA are signed by distinct current signers, each bound to its own verified certificate chain, with low-S ES256 enforced
- [x] #3 Activation, issuance and lifecycle registration commit atomically, KA material is persisted, and an exact same-body retry recovers the prior result
- [x] #4 One process cannot mint more than one key attestation per ordered format, proved without relying on single-instance locking
- [x] #5 Target keys cannot be reused across proof-of-age epochs, and fresh keys can be enrolled after the activation set is exhausted
- [x] #6 Public keys supplied for recovery are validated as points on the declared curve before any state reaches an operational status
- [x] #7 A replacement approval binds the approved public-key bytes and attestation-to-key mapping, not only their names
- [x] #8 Public error outcomes are the stable contract codes rather than an invented catch-all
- [x] #9 No new attestation is committed at or after the planned teardown instant
<!-- AC:END -->

## Attempt 1 FAILED review on one independently discovered defect

Attempt 1 closed nine of the ten findings and both structural obligations. The reviewer confirmed
the decisive ones by execution rather than reading.

**The cross-process proof now runs under the ordinary gate.** `:svc-wp:walletProviderPostgresTest`
executed automatically **before** `walletProviderTest`, started PostgreSQL 18.4, and reported:

```text
replicas=2 … committed-ka=1 database-unique-before-sign=true
```

**The uniqueness claim is a genuine database guarantee.** `Repository.kt:326` performs a real
primary-key insert on `(process_id, issuance_kind)` **before** the signing callback at `:362`, and
`issue` carries no `@Synchronized`. That is what AC #4 requires and what it forbids, respectively.

Also accepted: the canonical run-scoped vendor-media route replacing the invented `/v1/issuance`
bearer surface; distinct WIA/KA signers with leaf-to-root verified chains and low-S ES256 checked
against the advertised leaf; atomic activation/issuance/lifecycle commit with persisted KA material
and byte-identical exact-body retry; cross-epoch target-key freshness with request-time enrolment;
curve validation before operational state; replacement approval bound to public-key bytes with
`observedAt` staleness checked; stable `WUA_*` codes consumed from the contract model; and the
teardown-instant boundary. Set equality is used rather than containment, and the oracles do not
derive completeness from the implementation. The full `make verify` also passed, including
reproducibility.

### The finding (BLOCKING) — cleanup does not bind the issuance it claims to invalidate

The cleanup route exists at `Api.kt:445` and invalidates the WIA plus all KAs, but **it never binds
the supplied `issuance_id` to those artifacts**.

The reviewer devised this probe itself: alter `issuance_id`, recompute the command digest, and
retain a *different* issuance's WIA/KA digests. **The candidate accepted it.** So a committed
cleanup receipt can falsely attest *which* issuance was invalidated — the caller cannot verify that
the evidence corresponds to the command it sent.

That matters because BGOW-001.15 is the consumer: its `CAP-SVC-PID-004` obligation requires a
committed SVC-WP-owned cleanup before a false or unknown proof-of-age result is released. A receipt
that cannot be tied to its own issuance does not discharge that obligation.

**The oracle gap that allowed it:** the existing cleanup test uses a *matching* issuance ID, so it
survives removal of the binding property entirely. A test that only ever supplies the correct value
cannot detect that the value is ignored.

## Attempt 2 FAILED review — the binding is fixed; two probes never reach what they test

**The issuance-binding defect is genuinely closed in both repositories.** Removing either
repository's issuance predicate independently reddens its own test. Four of the five swept cleanup
fields are proven load-bearing: `command_sha256`, `issuance_id`, `wia_sha256`, `ka_sha256`.

Both structural obligations re-confirmed by execution, in order:

```text
> Task :svc-wp:walletProviderPostgresTest
PROOF embedded-postgres version=postgres (PostgreSQL) 18.4 ...
PROOF cross-process-format-claim ... database-unique-before-sign=true
> Task :svc-wp:walletProviderTest
PROOF cleanup-route ... issuance-bound=true every-command-field=negative-probed
```

The schema primary key is `(process_id, issuance_kind)`
(`V1__wallet_provider.sql:68`), the insert at `Repository.kt:327` precedes the signing callback at
`:363`, `issue` has no `@Synchronized`, and PostgreSQL proved only one cross-process signer won.
The canonical wire is present and the old route absent. Scope is clean.

### Finding A (BLOCKING) — the `run_id` probe is rejected before it reaches the run comparison

Both cleanup tests use `"BBBBBBBBBBBBBBBBBBBBBB"` (`WalletProviderTest.kt:1302`,
`WalletProviderPostgresTest.kt:142`). That value fails **canonical-base64 validation** at
`Crypto.kt:27` — *before* the run comparison at `WalletProviderService.kt:297` is ever evaluated.

So the probe never exercises run binding. **Removing the production run comparison left both suites
green.**

The reviewer established the fix: with the canonical alternate `AQEBAQEBAQEBAQEBAQEBAQ`, the intact
implementation rejects correctly, and removing the run comparison then reddens at test line 1302 —
`expected HTTP 401, got 200`.

**This is a distinct and instructive variant of "passes for the wrong reason": the probe is
intercepted by an earlier validation layer.** A negative input must be *valid in every respect
except the property under test*, or it proves only that some earlier guard exists.

### Finding B (BLOCKING) — five canonical wire inputs are supplied only correctly

`WalletProviderTest.kt:729` supplies these with correct values only, so their guards at
`Api.kt:122` cannot be shown to be consulted:

- path `run_id`
- request media type
- `Content-Encoding`
- `Cache-Control`
- body `profile_id`

The generic content-type matrix does not cover the wallet-attestation route. Independent mutations
confirmed the gap: removing only `requireProfile(...)` left the whole suite green, and removing the
path-run, exact media-type, content-encoding and cache-control guards **together** also left it
green.

**Production implements all five correctly — the oracle simply cannot detect their removal.**

### The common rule

A negative probe must (a) reach the check it targets, and (b) differ from the valid case in exactly
one respect. Finding A fails (a); finding B never supplies a wrong value at all. Both are the
campaign's recurring shape — an assertion that would still pass if the property were false.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Read the EUDI and Swedish references before writing, then replace the invented issuance surface with the canonical run-scoped route, request shape, vendor media types and authorization fixed by the profile, keeping a conforming client served end to end. Give WIA and KA distinct current signers, each bound to its own verified leaf-to-root chain with low-S ES256. Make activation, issuance and lifecycle registration one commit, persist KA material, and recover the prior result byte-identically on an exact same-body retry. Replace single-instance locking with a database guarantee that one process yields at most one key attestation per ordered format. Enforce target-key freshness across proof-of-age epochs and provide a request-time enrolment path. Validate supplied public keys as points on the declared curve before any operational state. Bind replacement approvals to the approved key bytes and attestation-to-key mapping and reject stale observations. Emit the stable contract error codes. Refuse any new commit at or after the planned teardown instant. Prove each with a negative control that fails when the guard is removed.
<!-- SECTION:PLAN:END -->

## Why this task exists

`docs/architecture/implementation-technology-stack.md` calls SVC-WP a **fork of
the EUDI Wallet Provider**. It was in fact written from scratch, because the
`upstream/` submodules are populated in the main tree but empty inside worker
worktrees, so no worker implementing BGOW-001.10 or BGOW-001.11 ever saw them.

A read-only completeness review of the accepted component against
`upstream/eu-digital-identity-wallet/eudi-srv-wallet-provider` and
`upstream/member-states/sweden/{wallet-provider,wallet-account,wallet-client-gateway}`
found nine divergences, six of them defects. BGOW-001.10 and BGOW-001.11 are
Done and their planning sections are immutable, so the remediation is owned here
rather than by reopening them.

Every finding below was confirmed by source reading. None was confirmed by
execution: the audit worktree had no JDK, so the concurrency and crash-window
properties are unverified by execution and must be established by this task.

## Findings to remediate

**1. The implemented issuance wire is neither upstream's nor canon's.**
`baseline/test-profiles/onboarding-synthetic-v1.yaml:1034` fixes `SVC_WP_WIA_KA`
at authority `wallet-provider.bg-open-wallet.test`, path template
`/proof-of-age/v1/{run_id}/wallet-attestations`, with `wallet-unit-authorization`,
a vendor request type and padded encoding at `:1062` and a vendor response type
at `:1129`. `Api.kt:112` instead exposes `POST /v1/issuance` with `Authorization:
Bearer` at `:118` and invented JSON members `kind`, `nonce_receipt_id`,
`process_id`, `target_key_handles` at `:122`. The canonical path string appears
nowhere in the component. A conforming client receives 404, and the canonical
vendor media type and unit-bound request proof cannot be supplied at all. The
bearer additionally expires 15 minutes after activation
(`WalletProviderService.kt:142`) with no refresh or reauthentication route, so
later daily proof-of-age issuance cannot proceed. This is the invented-surface
class that cost BGOW-001.14 three attempts.

**2. Signatures are not bound to the chains they advertise, and the two signers
are not distinct.** One unparsed `BGOW_WP_SIGNING_X5C` list configures both
tokens (`Main.kt:146`) and both logical keys embed that same list
(`WalletProviderService.kt:381`); the returned signature is checked only for
64-byte length (`:391`). Canon requires distinct current `wp-wia-signer` and
`wp-ka-signer` rows, leaf-to-root verified chains, low-S ES256 and typed mTLS
OPS-KEYS (`baseline/conformance-profile.md:120`,
`implementation-technology-stack.md:1711`). With one shared `x5c` and two
distinct signer keys, at least one advertised leaf cannot match its signer. This
is the same shape found in the PID provider: signing with a key never checked
against the material presented beside it.

**3. Activation, issuance and lifecycle registration are separate commits, and
KA is never persisted.** Activation commits the unit before registering it in the
lifecycle store (`WalletProviderService.kt:144`) and a retry of a committed
activation returns before lifecycle registration is attempted (`:107`). Each
repository operation opens its own transaction (`Repository.kt:291`, `:310`). The
issuance table stores WIA but no KA bytes, digest or status reference
(`V1__wallet_provider.sql:50`). Canon requires exact same-body WIA/KA recovery
(`onboarding-synthetic-v1.yaml:1176`) and retention of every historical WIA/KA
status association (`docs/requirements/services.md:41`). A lost successful
response cannot be replayed, because the retry meets the consumed nonce before
recovering the existing result, and terminalisation can omit an unexpired KA it
never learned about while appearing complete.

**4. Concurrent second-format issuance can mint more than one KA per process.**
The second leg reads the process (`WalletProviderService.kt:243`), consults an
in-memory completed set, signs, then performs an unconditional upsert
(`Repository.kt:310`); `@Synchronized` at `:206` protects one instance only. Two
replicas with two valid SD-JWT nonces can both observe the leg incomplete, both
sign, and overwrite each other. This violates the one-process WIA and one-KA-per-
ordered-format rule.

**5. Target-key freshness holds only within one process.** Reuse consults only
`existing?.usedKeyHandles` (`WalletProviderService.kt:243`), and proof-of-age
requests may not supply a process id, so each epoch starts with an empty reuse
set; canon requires 30 fresh keys per epoch with no reuse across epochs
(`onboarding-synthetic-v1.yaml:879`). Conversely all keys must be pre-enrolled in
one activation payload capped at 64 (`Crypto.kt:154`), so once genuinely fresh
keys are exhausted there is no request-time path to enrol the next epoch's.

**6. Recovery public keys are stored without curve validation.** Recovery COSE
coordinates are checked only for 32-byte length and stored (`Crypto.kt:121`),
while device keys correctly go through `toPublicKey()` (`:166`). An off-curve
pair reaches `OPERATIONAL` and fails only later when lifecycle assertion
verification constructs the EC key (`Lifecycle.kt:1014`), leaving the account
with an unusable recovery factor.

**7. Replacement approval binds names, not key material.** The authenticated
receipt covers only sets of key handles and attestation-reference strings
(`Lifecycle.kt:237`), while the public request independently supplies arbitrary
`key_public_jwks`, recovery coordinates and attestation-to-key mappings
(`Api.kt:199`), and admission compares only the handle and reference sets
(`Lifecycle.kt:757`). An authenticated predecessor can substitute a different JWK
under an approved handle, remap an approved reference, or install an unproved
recovery key, and the successor is admitted with material the signed approval
never authorised. `observedAt` is authenticated but never checked for staleness
(`:714`).

**8. Public error outcomes are an invented catch-all.** Every
`WalletProviderException` becomes HTTP 400 `WUA_REQUEST_REJECTED` (`Api.kt:596`)
and internal failures `WUA_INTERNAL_REQUEST_REJECTED` (`:631`). Neither is in the
stable set in `packages/contracts/wallet-provider/v1/contract-model.json`, which
fixes `WUA_REPLAY`, `WUA_BINDING_FAILED`, `WUA_NONCE_BINDING_MISMATCH`,
`WUA_KEY_BINDING_MISMATCH`, `WUA_ATTESTATION_EXPIRED` and others. Callers cannot
distinguish a terminal binding or expiry outcome from a correctable malformed
request.

**9. Issuance is permitted at the exact teardown instant.** Status expiry is
`plannedTeardown + 31 days` and the guard rejects only when that is *before*
`now + 31 days` (`WalletProviderService.kt:247`), so at `now == plannedTeardown`
equality passes and fresh 15-minute attestations are minted. Canon forbids a new
commit at or after teardown (`onboarding-synthetic-v1.yaml:964`).

## Where the reference implementations disagree with each other

These mark genuinely open readings of the specification. Canon settles all four,
and its choice governs; they are recorded so the settlement is deliberate.

- **Token model.** EUDI issues separate WIA and KA objects on separate routes;
  Sweden issues one combined WUA object typed `key-attestation+jwt` carrying
  `attested_keys`. Canon selects the EUDI split.
- **Request shape and trust evidence.** EUDI accepts challenge-bound platform
  attestations or a direct JWK set; Sweden accepts a stringified single JWK with
  authentication handled by its gateway. Canon requires its synthetic adapter
  contract with later fresh target-issuer nonce binding.
- **Algorithms, lifetime, status.** EUDI admits its full EC set with KA ≥31 days
  and WIA <24 hours and allocates status dynamically; Sweden hardcodes ES256, 24
  hours and a static status index. Canon selects ES256, 15 minutes and run-scoped
  fresh indices.
- **Errors.** EUDI returns enumerated attestation-specific JSON errors; Sweden
  returns RFC Problem Details. Canon settles on the stable project `WUA_*` codes.

## Method note for the implementer

Read the references before writing. They are populated in the MAIN tree only:
`/workspaces/bg-open-wallet/upstream/eu-digital-identity-wallet/eudi-srv-wallet-provider/`
and `/workspaces/bg-open-wallet/upstream/member-states/sweden/`. Do not copy them
and do not add a dependency on them; they are not in the pinned offline closure.
Canon always wins where it and a reference disagree.


## Finding added from BGOW-001.15, 2026-08-16

**10. SVC-WP exposes no WIA/KA cleanup command route, so a canon-required
cross-component obligation cannot be discharged.** `docs/components/svc-pid.md:113`
names the "WIA/KA cleanup command" and states that SVC-WP, not SVC-PID, owns
`CTR-010`. `CAP-SVC-PID-004` requires that a false or unknown proof-of-age
predicate trigger "committed SVC-WP-owned WIA/KA cleanup" before the no-grant
result is released.

BGOW-001.15 implemented the commanding side and, correctly, refused to invent the
counterpart protocol: its deployed composition remains fail-closed at `Main.kt:72`
because no canonical narrow cleanup-command and receipt route exists on SVC-WP.
Its component logic is proved against a signed canonical test peer — both
outcomes complete once with byte-identical replay — but the deployed path cannot
complete a false or unknown cleanup until this route exists.

Implement the route on SVC-WP so that a commanded cleanup invalidates the WIA and
every KA and returns committed evidence the caller can verify. Until then
BGOW-001.15's AC #3 is satisfiable only in component tests, which is recorded in
that task rather than treated as a defect there.

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->



## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-64-attempt-3
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 3
Assigned base: 7f487ea586e49b0570089533bf76d0448fc4fe9e
Candidate commit: b10360be700fbfb4a78e9beca9f4fc7d7eb899c2
Reviewed candidate: b10360be700fbfb4a78e9beca9f4fc7d7eb899c2
Review verdict: PASS
Verification result: PASS
Integration commit: b10360be700fbfb4a78e9beca9f4fc7d7eb899c2
<!-- SECTION:SUMMARY:END -->
