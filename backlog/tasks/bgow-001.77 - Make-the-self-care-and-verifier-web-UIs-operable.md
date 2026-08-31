---
id: BGOW-001.77
title: >-
  Make the self-care and verifier web UIs operable rather than static
  placeholders
status: Done
assignee: []
created_date: '2026-08-30 20:45'
updated_date: '2026-08-31 04:00'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.27
  - BGOW-001.40
references:
  - baseline/conformance-profile.md
  - docs/components/app-selfcare.md
  - docs/components/app-verifier.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/wallet.md
modified_files:
  - apps/selfcare-portal
  - apps/verifier
  - infra/key-management
parent_task_id: BGOW-001
type: task
ordinal: 77000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: make the two web surfaces actually operable by a person. The self-care
portal already implements nine real authenticated endpoints but renders pages with no
controls at all, so none of them can be reached from a browser; the verifier renders a
typed result server-side that its client never displays. Give each surface the
controls its own canon element list requires, and narrow the over-broad test assertion
that currently makes the receipt viewer unimplementable, without weakening any real
privacy or anti-enumeration property.
component_ids: APP-SELFCARE; APP-VERIFIER
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Every self-care endpoint that canon exposes to a person is reachable from the rendered page by keyboard alone: authentication challenge/assertion/cancellation, unit list, lifecycle action (hold and revoke), recovery, notices, support and rights each have a real control that issues the request and renders the typed outcome, with no endpoint left unreachable
- [x] #2 The verifier displays the typed result the server already returns rather than a hardcoded status string, so the outcome screen a person sees is the one the server rendered and the tests assert
- [x] #3 The self-care assertion that currently forbids any script, unit reference or receipt in the HTML is narrowed to the property actually required by BGOW-001.40 and ACC-055 — no credential or presentation-history leakage, no analytics or referrer state, and preserved anti-enumeration — and a probe proves the narrowed assertion still rejects each of those leaks
- [x] #4 The receipt and unit-status surfaces that canon requires of APP-SELFCARE are rendered from authenticated responses, and remain unreachable without a valid session so an unauthenticated or expired request renders no unit, receipt or status value
- [x] #5 Each surface serves its own client script under a Content-Security-Policy that names the exact script source it needs and admits no inline or remote script beyond it, and no page introduces storage, analytics, third-party origin or external network call
- [x] #6 Both locales stay complete: every added control, label, error and status has Bulgarian and English text, and the added markup keeps a programmatic name, role and state for assistive technology
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Why this task exists

The owner opened the running portals and reported that the self-care portal "just has
basic pages - no functionality". That is accurate, and it is a real gap rather than a
presentational preference.

`apps/selfcare-portal/src/server.ts` implements nine genuine endpoints — the
WebAuthn challenge, assertion and cancellation routes, the unit list, lifecycle
actions, recovery, notices, support and rights — with real ES256 assertion
verification, RP-ID and origin binding, a 256-bit single-use five-minute challenge, a
fifteen-minute session, a five-failure lockout, CSRF protection and per-controller
one-time receipt namespaces. The logic is sound. But
`apps/selfcare-portal/src/render.ts` is forty-six lines that emit a heading, a static
paragraph, a nav bar and a fixed status line: no form, input, button, or script, and
the Content-Security-Policy declares no script source at all. Nine working endpoints,
six pages, and nothing connecting them.

The gap is held in place by a passing test.
`apps/selfcare-portal/test/selfcare.unit.test.ts:343` asserts the rendered HTML never
matches `/<script|localStorage|sessionStorage|analytics|accountReference|unitReference|receipt/`.
The property that BGOW-001.40 AC#2/#3 and ACC-055 actually require is narrower: no
credential or history leakage, no hidden analytics or referrer state, and
anti-enumeration. By also forbidding the strings `unitReference` and `receipt` and any
script, the assertion forbids `ELM-APP-SELFCARE-003` (the receipt viewer) by
construction and makes `CAP-APP-SELFCARE-002`'s authoritative unit status unreachable.
A control that makes its own feature unimplementable, asserted as though it were the
security property, is the campaign's recurring defect class; the fix is to narrow the
assertion to the required property, not to delete it.

The verifier has the milder form of the same class. It is operable — the inline client
script wires real controls — but `apps/verifier/src/server.ts:79` returns
`rendered: renderTypedResult(...)`, `apps/verifier/src/render.ts:95` builds that
screen, and the unit and browser-API tests assert its content, while the client sets a
hardcoded `REQUEST_READY` string and never inserts the rendered result. The outcome
screen is produced, tested and never shown. Stated as a property rather than two
instances: **a rendered outcome surface must have a browser path that displays it.**

### Why this blocks open work

BGOW-001.53 (ACC-029) requires all eight critical flows — including self-care recovery
and rights/support hand-off — to complete in Bulgarian and English under keyboard-only
operation and screen readers. A page with no controls cannot complete a flow and gives
a screen reader nothing to operate, and `.53`'s `modified_files` is only
`integration/accessibility`, so as scoped it cannot build what it must test. This task
supplies the operable surface `.53` depends on. (`.53` AC#4's native Android and iOS
accessibility gates are a separate problem, not addressed here.)

### Why a new task rather than reopening BGOW-001.40

`.40` is `Done` and foundational with dependents; reopening it would set a foundational
task active and leave `Done` dependents with an unfinished dependency, which
`automation/validate.py` rejects, and the serial runtime permits one active task. None
of `.40`'s accepted criteria are wrong — they are silent about operability. A dedicated
leaf task is the pattern already used by `.65`–`.76`.

### Scope boundary

This task covers the two web surfaces only. Functional UI for the remaining
UI-bearing components, and any emulator lane for the Android and iOS wallets, are
deliberately out of scope here and belong to the separate UI work set the owner
chartered with looser acceptance criteria.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Wire each self-care endpoint to a real control in render.ts with a task-local client script and an exact script-source CSP, render the typed outcome and the authenticated receipt and unit-status surfaces, and make the verifier display the server-rendered typed result instead of the hardcoded status. Narrow the selfcare HTML assertion to the leakage, analytics/referrer and anti-enumeration properties it is meant to enforce, and keep probes that reject each of those leaks. Keep Bulgarian and English complete for every added string, and update the exact backlog task-count literal in the ops-keys differential corpus.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 4
Worker branch: codex/bgow-001-77-attempt-4
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 3 (candidate 02dc250c) met bars (i), (ii) and (iv): the NORMALIZATION is genuine and load-bearing —
the attempt-2 adjacent-attribute split and an element-boundary split now both fail, and removing normalization
makes them pass. All prior value/encoding/location probes, the honest bilingual pages and the 15-test suite
pass; no regression anywhere; the sealed gate is green. FAILED bar (iii): the positive sentinel allowlist is
DISCONNECTED FROM THE RENDERER. The sentinels are constructed BESIDE the real application values and injected
into ALREADY-RENDERED HTML rather than passed through the real render boundary, so the inventory is
hand-listed, not derived. The reviewer proved it decisively: adding a NEW renderer input carrying the unlisted
server value reviewer-unlisted-server-value-1234567890 and emitting it in five fragments (raw attribute,
URL-encoded comment, element text, decimal entities, encoded footer attribute) left the guard GREEN. So a
newly introduced dynamic value is never inventoried or rejected — the allowlist is load-bearing only inside its
own synthetic fixture. This is the campaign's recurring disconnection class: a real-looking control whose
evidence never crosses the real boundary.
Attempt 4 fixes ONLY bar (iii) by DERIVING the inventory from the renderer instead of hand-listing it: render
the SAME page twice through the REAL renderer with every server-supplied value replaced by a distinct sentinel
set (set A, then set B), diff the two outputs, and assert that every differing span — i.e. every value the
renderer actually interpolates — belongs to the allowlisted opaque field set. A newly introduced dynamic value
then produces a differing span that is not allowlisted and fails automatically, regardless of fragmentation or
encoding, without anyone having to remember to list it. The normalization, the value-based checks and every
accepted AC remain unchanged.

<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 4
Assigned base: ea9e54f702d5921f537d65240dd2d3813bb1fa29
Candidate commit: e08cd39c905fbd81044209c2391254931d50b4f3
Reviewed candidate: e08cd39c905fbd81044209c2391254931d50b4f3
Review verdict: PASS
Verification result: PASS
Integration commit: e08cd39c905fbd81044209c2391254931d50b4f3

Candidate == reviewed == integration commit. The self-care portal and the verifier are now OPERABLE. Reviewers
drove both applications hands-on in the sealed browser environment: a person can authenticate or cancel, view
unit status, hold or revoke a unit, request recovery, queue a notice, create a support hand-off and submit a
controller-rights request; the verifier starts either registered presentation and displays the server-rendered
typed result, with decline still available. NO endpoint remains unreachable. The self-care CSP now names
script-src 'self' and connect-src 'self' while retaining default-src 'none', style-src 'unsafe-inline',
base-uri 'none', form-action 'self' and frame-ancestors 'none'; the client script is served same-origin from
/app.js (no inline, nonce, hash or remote source), the session id and CSRF token are held in a JS closure and
never in storage, both locales are complete, and axe-core reports zero WCAG 2.2 AA violations across all six
paths in both languages. The verifier now chains to /api/presentation-results?lang=<locale> with the exact
allowlisted claim set and inserts the server-rendered result, leaving renderTypedResult and the {result,
rendered} response shape unchanged.

AC#3 converged over four review rounds, and the path is the point. The original assertion forbade any script,
unitReference or receipt in the HTML, which made ELM-APP-SELFCARE-003 (receipt viewer) and CAP-APP-SELFCARE-002
(authoritative unit status) unimplementable by construction, while BGOW-001.40 AC#2 mandates exposing OPAQUE
status/action receipts and ACC-055 requires listing only opaque unit records — the property is opacity, not
absence. Attempt 1 narrowed it but anchored on field NAMES followed by [=:], so every VALUE escaped (a real
credential id rendered into the page passed). Attempt 2 made it value-based and caught every contiguous and
encoded form, but a value split across two adjacent attributes escaped. Attempt 3 added a normalization pass
that resolves adjacent-attribute and element-boundary splits — proven load-bearing, since removing it makes
both splits pass — plus a positive sentinel allowlist; but that allowlist was DISCONNECTED FROM THE RENDERER
(sentinels were built beside the real values and injected into already-rendered HTML), so a NEW renderer input
carrying an unlisted value, emitted in five fragments, still passed. Attempt 4 replaced the hand-listed
inventory with a RENDERER-DERIVED DIFFERENTIAL one: the same page is rendered twice through the real renderer
under two differing sentinel value sets and the outputs are diffed, so every span the renderer actually
interpolates must be an allowlisted opaque field. The reviewer confirmed it is genuinely renderer-bound — the
exact five-fragment defeat and its contiguous form both fail at assertOnlyAllowlistedRendererInputDiffs naming
reviewerUnlistedServerValue, and four independently invented probes (a value present in only ONE locale, on only
ONE path, used as an attribute NAME, and derived as a substring of a real secret) all fail there too; removing
only that assertion makes all six mutated cases pass, establishing non-vacuity. Honest rendering passes in both
locales across all six paths with no false positives from locale differences or output ordering. The residual
limit is documented honestly: the differential guard cannot detect a value whose two sentinel executions produce
identical output or that bypasses the proxied renderer input, and the older contiguous scanner cannot detect
fragmentation across distant positions.

Every previously-caught class still rejects (the four attempt-1 escapes, the actual credential id / session id /
CSRF token / unit reference, encoded and location variants, anti-enumeration signals, both normalized split
cases), the FORBIDDEN_RECEIPT_SUBSTRINGS JSON probes and surrounding assertions are untouched, and the
out-of-scope oracles hold (the BGOW-001.43 /api/rights source slice remains byte-identical, the
forbidden-capability scan passes, the npm closure is unchanged and exact, and the OpsKeys backlog corpus literal
is 78 — this task also repaired that literal, which the .77 charter commit had left red at 77). Full sealed gate
green (BUILD SUCCESSFUL, 118/118 tasks, 331 build-foundation tests, B10 OCI closure passed, git diff --check
clean); scope confined to apps/selfcare-portal, apps/verifier and infra/key-management. Verification is the
reviewer's independent full sealed gate on the exact integration commit.
<!-- SECTION:SUMMARY:END -->
