---
id: BGOW-001.100
title: Create the operator portal behind Keycloak with the audit viewer module
status: To Do
assignee: []
created_date: '2026-09-08 15:04'
updated_date: '2026-10-01 16:42'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.81
  - BGOW-001.132
  - BGOW-001.86
  - BGOW-001.07
  - BGOW-001.56
  - BGOW-001.77
  - BGOW-001.53
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/app-operator.md
  - docs/components/ops-obs.md
  - docs/components/ops-iam.md
  - docs/components/ops-evidence.md
modified_files:
  - apps/operator-portal
  - infra/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 100000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-80
Blocking decisions: none

Outcome: APP-OPERATOR runs as a bilingual, accessible web application at the demo domain that authenticates operators through Keycloak, isolates every module by origin, cookie, audience and store permission, and ships its first module: the AUDITOR audit viewer over the payload-free read model.
requirement_ids: GOV-002; GOV-003; SRV-013; SRV-030; DAT-001; WAL-014
acceptance_ids: ACC-029; ACC-033; ACC-040; ACC-042; ACC-058
contract_ids: CTR-035; CTR-037; CTR-038
component_ids: APP-OPERATOR; OPS-IAM; OPS-OBS; OPS-EVIDENCE
journey_ids: J-22
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 A human logs in at the operator host with each synthetic role and sees only the modules that role owns; an AUDITOR browses the audit read model with hop-local identifiers only and no business payload, and an AUDITOR write to any backend route is denied by the backend
- [ ] #2 Module isolation is enforced and tested per module: separate origin or path namespace, separate cookie and audience, separate store permission, no shared business object, no cross-module navigation state and no cross-module subject, incident or provider join; a token or cookie replayed across modules is refused
- [ ] #3 Module session TTL is at most 15 minutes, logout, expiry and teardown purge transient view data, and localStorage, analytics, browser cache and backup are absent; each absence is asserted by inspection
- [ ] #4 CSRF, strict origin and CSP, anti-enumeration and least-privilege controls apply per module, and a backend outage or a stale approval shows pending or failed separately from committed rather than failing open
- [ ] #5 The delivered APP-OPERATOR component carries its active-component dossier, its kind-specific interface artefact, its threat-model and data-disposition entries and its verification evidence, and the component gate is green with APP-OPERATOR active
- [ ] #6 The pinned axe accessibility gate runs over the operator portal shell and the audit viewer module in Bulgarian and English across its representative states (empty, populated, error, expired and refused) and is part of the declared verification; a violation fails the gate and no state is excluded from the run
- [ ] #7 A human executes logging in as each of the five roles and running one audit query as AUDITOR in the demo environment following the runbook; the reviewer confirms it, and one automated smoke drive performs the same steps and is part of the declared verification
- [ ] #8 Every FULL operator module verifies fresh phishing-resistant MFA evidence bound to that module's audience and scope before loading data or invoking a backend route. Missing, failed, expired, stale or cross-module-replayed MFA evidence is refused with a typed result, and each refusal is exercised through the portal and backend.
- [ ] #9 Key custody: every signing, MAC, decryption and key-agreement operation of the deployed server-side components this task changes goes only through the typed OPS-KEYS broker of BGOW-001.151 over SPIFFE mTLS with the BGOW-001.152 workload identity, by opaque key ID; an image or process that holds key material, loads a PKCS#11 module or carries a static service credential fails startup, and a test proves that refusal.
- [ ] #10 Authority ownership: this task is the sole owner of audit.operator.bg-open-wallet.test on the SYNTHETIC_FULL_V1 exact HTTPS DNS authority list. The operator-portal unit, serving the shell and the audit viewer module, declares it in its own bounded Compose profile, BGOW-001.86 routes it from that declaration, and this task's smoke drive resolves each by name, completes TLS 1.3 at the edge and receives a live response from that unit. No other task serves it; a later task adds behaviour only inside that unit.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Build the portal shell with role-scoped module loading over Keycloak and per-module origin, cookie, audience and store isolation, then implement the audit viewer as the first module over the protected read model. Deliver the component dossier and interface artefact, and prove isolation, TTL, purge, AUDITOR write denial and the axe gate.

Consume the realm's fresh phishing-resistant MFA result per isolated module and enforce it at both the portal and backend boundary, including the missing, failed, expired, stale and cross-module-replay negatives.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.
<!-- SECTION:PLAN:END -->
