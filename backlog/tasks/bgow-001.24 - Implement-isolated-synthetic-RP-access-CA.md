---
id: BGOW-001.24
title: Implement isolated synthetic RP access CA
status: In Progress
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-12 18:07'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
  - BGOW-001.22
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/security-and-privacy.md
  - docs/components/adp-rp-access-ca.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-rp-access-ca.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
modified_files:
  - adapters/rp-access-ca
  - settings.gradle.kts
  - gradle/libs.versions.toml
  - gradle/verification-metadata.xml
parent_task_id: BGOW-001
type: task
ordinal: 24000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: implement ADP-RP-ACCESS-CA with exact run-scoped P-256 access leaves, ReaderAuth bindings and CRL publication behind typed key custody.
requirement_ids: SRV-007; SRV-022
contract_ids: CTR-006; CTR-035; CTR-036; CTR-037
acceptance_ids: ACC-003; ACC-004; ACC-005; ACC-020; ACC-040; ACC-047
component_ids: ADP-RP-ACCESS-CA
integration_ids: EXT-RP-ACCESS-CA
risk_ids: R-04; R-08; R-14; R-17
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Issue only exact P-256/SHA-256 run- and RP-bound leaves of at most 30 days with required digitalSignature, EKU, AKI, SKI, CN and distinct online/ReaderAuth key bindings
- [ ] #2 Publish signed CRL v2 changes within 15 minutes with nextUpdate at most 24 hours; wrong chain, key, RP, purpose, status or expiry fails closed without per-presentation calls
- [ ] #3 The CA private key remains behind the typed key broker, is never delivered to verifier/mobile code and the synthetic root is rejected outside the exact profile/run
- [ ] #4 Docker contract tests cover issuance, idempotency, revocation, stale CRL, replay, cross-profile/run and absence of any real CA route or fallback
<!-- AC:END -->

## Authorities and scope, settled before dispatch

**Scope widened by three paths.** `adapters/rp-access-ca` is registered in
`scripts/build/component_registry.py:72` as active with a `GRADLE_LOCK`
expectation, but no first-party module is registered in `settings.gradle.kts`, so
the component cannot build without it. Canon also names Bouncy Castle for this
component's X.509 handling, and BGOW-001.58 made adding a dependency legitimate
through `gradle/libs.versions.toml` and `gradle/verification-metadata.xml`. All
three are declared now rather than discovered mid-attempt, which is the remedy
BGOW-001.02 recorded and which four earlier tasks each had to learn.

**The authorities that determine the answers**, so the implementation conforms
rather than invents:

- `docs/architecture/implementation-technology-stack.md:1733` — ADP-RP-ACCESS-CA
  is a Kotlin EST/CMP/ACME/REST adapter with **Bouncy Castle/EU DSS X.509
  handling**. Whether canon pins a version is a separate question the attempt
  must answer by citation rather than assumption.
- `docs/components/ops-keys.md:228` — the `rp-access-ca` domain and token, key
  `CA-31`, **one non-rotating run root** whose template-specific validity runs
  through maximum leaf and CRL verification expiry and never later than
  teardown+31 days or a maximum of 61 days, with every RP leaf and all issuance
  capped by teardown and root. Revocation revokes leaf or CA and publishes a CRL;
  loss recreates RP fixtures and leaves under a reseeded new-run domain.
- `docs/components/ops-keys.md:229` — proximity ReaderAuth uses a **distinct
  device-local leaf key outside OPS-KEYS**, which is what criterion 1's "distinct
  online/ReaderAuth key bindings" refers to.
- `docs/components/ops-keys.md:300` — `ROOT_RP_ACCESS_CA_CERTIFICATE` and
  `STATUS_RP_ACCESS_CRL` are the named artefacts.
- X.509 and CRL v2 structure is fixed by RFC 5280, not by this task. Field
  presence, encoding and validation follow that grammar; a string check over a
  certificate is not a parser.

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-24-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the run-scoped CA API, typed-key operations, leaf/CRL profiles and immutable publication state. Add deterministic fixtures and positive, revocation, wrong-binding, stale, replay, no-phone-home and production-rejection tests under the isolated Docker profile.
<!-- SECTION:PLAN:END -->
