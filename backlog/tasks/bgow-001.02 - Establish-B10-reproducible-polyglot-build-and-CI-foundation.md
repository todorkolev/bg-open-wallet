---
id: BGOW-001.02
title: Establish B10 reproducible polyglot build and CI foundation
status: Rework
assignee:
  - '@codex-b10-worker'
created_date: '2026-07-22 08:57'
updated_date: '2026-07-24 13:24'
labels:
  - foundation
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.01
references:
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/adr/ADR-001.md
  - docs/architecture/adr/ADR-002.md
  - docs/delivery/work-packages.md
  - docs/delivery/quality-gates.md
  - docs/drafts/development-environment-and-agent-isolation.md
  - baseline/versions.lock
modified_files:
  - Makefile
  - settings.gradle.kts
  - build.gradle.kts
  - gradle.properties
  - gradlew
  - gradlew.bat
  - gradle
  - build-logic
  - package.json
  - package-lock.json
  - go.work
  - go.work.sum
  - .devcontainer
  - .github/workflows/implementation.yml
  - scripts/build
  - scripts/check-docs
  - adapters/identity-proofing/COMPONENT.yaml
  - adapters/incident-notifications/COMPONENT.yaml
  - adapters/identity-matching/COMPONENT.yaml
  - adapters/notifications/COMPONENT.yaml
  - adapters/provider-notifications/COMPONENT.yaml
  - adapters/qtsp/COMPONENT.yaml
  - adapters/authentic-sources/COMPONENT.yaml
  - adapters/rp-access-ca/COMPONENT.yaml
  - adapters/rp-registration-ca/COMPONENT.yaml
  - adapters/payment-sca/COMPONENT.yaml
  - adapters/support-reporting/COMPONENT.yaml
  - apps/android-wallet/COMPONENT.yaml
  - apps/ios-wallet/COMPONENT.yaml
  - apps/selfcare-portal/COMPONENT.yaml
  - apps/verifier/COMPONENT.yaml
  - infra/evidence/COMPONENT.yaml
  - infra/iam/COMPONENT.yaml
  - infra/key-management/COMPONENT.yaml
  - infra/observability/COMPONENT.yaml
  - infra/platform/COMPONENT.yaml
  - packages/contracts/COMPONENT.yaml
  - packages/policy-model/COMPONENT.yaml
  - packages/rp-sdk/COMPONENT.yaml
  - packages/testkit/COMPONENT.yaml
  - services/attestation-provider/COMPONENT.yaml
  - services/catalogue/COMPONENT.yaml
  - services/incident-orchestration/COMPONENT.yaml
  - services/pid-provider/COMPONENT.yaml
  - services/provider-registry/COMPONENT.yaml
  - services/rp-registry/COMPONENT.yaml
  - services/status-service/COMPONENT.yaml
  - services/transparency-service/COMPONENT.yaml
  - services/trust-publication/COMPONENT.yaml
  - services/validation-service/COMPONENT.yaml
  - services/verifier/COMPONENT.yaml
  - services/witness-service/COMPONENT.yaml
  - services/wallet-provider/COMPONENT.yaml
  - services/wallet-unit-services/COMPONENT.yaml
parent_task_id: BGOW-001
type: task
ordinal: 3000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Foundation gate: B10
Blocking decisions: none

Outcome: provide pinned Gradle, npm and Go workspaces, deterministic root verification targets, the canonical Docker-in-Docker development entry point and minimal CI over an empty implementation skeleton.
requirement_ids: GOV-001; GOV-003; GOV-004; SEC-001; SUP-001
acceptance_ids: ACC-026; ACC-035; ACC-036; ACC-041
delivery_gate_ids: DOR-009; DOR-011; DOD-001; DOD-002; DOD-004–DOD-006
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Pinned JDK/Gradle/npm/Node/Go toolchains build and test from a clean checkout through repository-owned Docker entry points
- [ ] #2 GitHub Actions verifies or provisions its locked manager runtime, executes the same locked root commands, and keeps the existing Backlog, automation and generated-agent drift checks green
- [ ] #3 Materialize exactly one tracked regular RFC-8785-JCS/YAML-1.2-JSON-subset COMPONENT.yaml at every one of the 38 machine-registry paths within this task's declared scope. Exactly 29 active rows carry SYNTHETIC_E2E_V1 and at least one normalized native-lock row; 9 inactive rows carry empty overlay/lock arrays. Discovery, common-schema validation and five-kind/53-fixed-row fixture checks reject missing, unknown, duplicate, wrong ID/path/activation, symlink, untracked, non-JCS, shared-kind or native-registration drift.
- [ ] #4 scripts/build/toolchains.lock.json validates against its indexed schema/common owner header and records the sole authoritative MobSF row. The row binds the complete image closure, four .02-owned policy/config/command/rule files, and exact path/digests of both G1-owned mobile-static-assessment-request-v1.schema.json and mobile-static-assessment-result-v1.schema.json. The no-shell offline command mounts exact artifact, request, accepted qualification/toolchains locks and trusted-time proof; wrapper validates all digests and copies only an allowlisted .apk/.ipa filename into tmpfs. Config covers exactly two Android APKs and the physical iOS IPA, allowlist is empty, Critical/High/Medium/Unknown fails, raw output is deleted, and unresolved closure/schema/request/rule/config/redaction/count drift, floating input or runtime network rejects.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Create minimal polyglot workspaces and consume current G1 contracts. Materialize all 38 registry COMPONENT.yaml files in their exact paths, then discover root-direct/exact-prefix Git-index native locks with exclusions and classification precedence and fixture-test the five kinds/53 fixed rows. Materialize toolchains.lock.json and exactly one authoritative MobSF row; produce four digest-bound policy/config/no-shell-command/rule-inventory files, reference both G1 request/result schemas, and wire the exact request/artifact/qualification/toolchains/time-proof command dataflow with zero allowlist and complete offline OCI closure. Pin devcontainer and CI/security tools, then execute SBOM/licence/provenance and clean rebuild tests. B10 emits no Trivy verdict: the optional non-reusable FOUNDATION_DIAGNOSTIC is omitted here because .04 owns the locked Trivy input and .44 owns activation of final release inputs. Never edit baseline or claim release trust; .04 validates publication, .48/.49 consume the row, .44 activates final release inputs.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Superseded attempt: 1
Superseded base: 8f26355d6bfaa62c2deaafa755cb139e968631f4
Superseded branch: codex/bgow-001-02-attempt-1
Superseded review verdict: STALE_TASK_NO_CANDIDATE
Supersession reason: canonical Trivy trust staging changed before B10 dispatch.

Superseded attempt: 2
Assigned base: 571f1f65b2494db0c69d1ad52ed3ab0cc2b4fd2c
Preserved candidate: 303e4ac6dfb322778eee7db1ecbb5f0e67882958
Supersession reason: full make verify exposed the pre-existing final-LF gate contradiction for exact RFC-8785 JCS bytes; candidate implementation was preserved unchanged and was not independently reviewed.

Plan refresh P: ef014963e89348883a333e044256b9be4ff147dd
Fresh semantic plan review: PASS bound to ef014963e89348883a333e044256b9be4ff147dd

Attempt: 3
Worker branch: codex/bgow-001-02-attempt-3
Reuse source: rebase the complete preserved attempt-2 candidate 303e4ac6dfb322778eee7db1ecbb5f0e67882958; do not recreate implemented functionality.
Implementation focus: add the narrow scripts/check-docs RFC-8785 no-trailing-LF policy and regression coverage, then run the complete B10 verification. No canonical docs, baseline, automation or upstream changes.
Verification commands: make verify && git diff --check
<!-- SECTION:NOTES:END -->
