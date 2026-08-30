---
id: BGOW-001.77
title: >-
  Make the self-care and verifier web UIs operable rather than static
  placeholders
status: In Progress
assignee: []
created_date: '2026-08-30 20:45'
updated_date: '2026-08-30 22:40'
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
- [ ] #1 Every self-care endpoint that canon exposes to a person is reachable from the rendered page by keyboard alone: authentication challenge/assertion/cancellation, unit list, lifecycle action (hold and revoke), recovery, notices, support and rights each have a real control that issues the request and renders the typed outcome, with no endpoint left unreachable
- [ ] #2 The verifier displays the typed result the server already returns rather than a hardcoded status string, so the outcome screen a person sees is the one the server rendered and the tests assert
- [ ] #3 The self-care assertion that currently forbids any script, unit reference or receipt in the HTML is narrowed to the property actually required by BGOW-001.40 and ACC-055 — no credential or presentation-history leakage, no analytics or referrer state, and preserved anti-enumeration — and a probe proves the narrowed assertion still rejects each of those leaks
- [ ] #4 The receipt and unit-status surfaces that canon requires of APP-SELFCARE are rendered from authenticated responses, and remain unreachable without a valid session so an unauthenticated or expired request renders no unit, receipt or status value
- [ ] #5 Each surface serves its own client script under a Content-Security-Policy that names the exact script source it needs and admits no inline or remote script beyond it, and no page introduces storage, analytics, third-party origin or external network call
- [ ] #6 Both locales stay complete: every added control, label, error and status has Bulgarian and English text, and the added markup keeps a programmatic name, role and state for assistive technology
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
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
Attempt: 2
Worker branch: codex/bgow-001-77-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 1 (candidate 48beb310) passed the full sealed gate and independent review confirmed AC#1, AC#2, AC#4,
AC#5 and AC#6: the software is genuinely OPERABLE (the reviewer drove it hands-on — authenticate/cancel, view
unit status, hold/revoke, recovery, notice, support handoff, controller-rights request; the verifier starts
either registered presentation and displays the server-rendered typed result; NO endpoint remains unreachable),
the CSP/script-serving, closure-held session, both locales and axe zero-violations all hold, and the
out-of-scope oracles (the .43 /api/rights source slice, the forbidden-capability scan, the npm closure, the
OpsKeysTest 78 literal) are intact. FAILED on AC#3 ONLY: the narrowed leak assertion in
apps/selfcare-portal/test/selfcare.unit.test.ts:343 is a SECURITY WEAKENING, not a re-scoping. Its regex is
anchored to field NAMES followed by [=:], so every VALUE escapes. The reviewer's four independent probes were
all MISSED — hyphenated credential/private-key fields, an echoed accountReference, and another controller's
real receipt — and the decisive mutation is fatal: inserting the ACTUAL virtual-authenticator credential ID
into the rendered HTML left the narrowed test GREEN. The old assertion caught the accountReference and
cross-controller receipt cases; the new one accepts them.
Attempt 2 fixes ONLY AC#3, by inverting the formulation: stop enumerating forbidden name patterns (a denylist
over an open value space never converges) and assert instead that no ACTUAL sensitive VALUE in play appears in
the rendered HTML — the real credential id, account reference, session id, CSRF token, another controller's
receipt/handle, private-key material and history/raw-payload bytes taken from the test's own fixtures — while
keeping the structural name-based checks that are legitimately name-shaped (localStorage, sessionStorage,
analytics, document.referrer) and the anti-enumeration signals. AC#1/#2/#4/#5/#6 and all operability are
retained unchanged.

<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
<!-- SECTION:SUMMARY:END -->
