# Bilingual critical-flow accessibility suite

This module is the executable `synthetic-accessibility-v1` acceptance suite for
WAL-014 and ACC-029. It evaluates the shipped Android and iOS shell cores in
Bulgarian and English, and drives the operable self-care and verifier web
surfaces through Chrome DevTools Protocol without a pointer.

The web lane verifies the root lock entry and the read-only
`/dependencies/web/npm/axe-core-4.10.3.tgz` bytes before streaming
`package/axe.min.js` from that archive. It never installs a package, creates a
lock, or expands the dependency closure. This removes dependency drift by
construction. It then enforces axe WCAG tags, keyboard focus and operation,
the full accessibility tree, 320 CSS pixel reflow, 200 percent zoom, computed
contrast, dynamic status/error text, timeout behavior, and non-colour state
cues as pass/fail checks.

The Android SDK/device and Apple Xcode/device assistive-technology surfaces
cannot be created inside this Linux module or its declared paths. The module
therefore guards their recorded deferrals in `accessibility-deferrals.tsv`.
Every row is non-pass evidence, names a missing input and an existing producing
task, and self-invalidates as soon as its named executable becomes available.

The coverage matrix is evidence of execution scope, not a topology freeze:
every canonical flow and locale must have every required lane result, while
additional future rows or lanes remain permitted. Native-only flows are marked
not applicable only on web lanes. An assistive lane is never inferred to pass
from an automated core or browser result.

The recorded result is an engineering test result. It is not a legal-conformance claim,
is not a human-subject result, and is not a pilot result.
No external audit or certification result is incorporated.

Run the module with `./gradlew :accessibility-e2e:check`. The root `check` task
also depends on this module, which is the sealed-gate execution path.
