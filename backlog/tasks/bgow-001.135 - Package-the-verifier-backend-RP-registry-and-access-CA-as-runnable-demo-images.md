---
id: BGOW-001.135
title: >-
  Package the verifier backend, RP registry and access CA as runnable demo
  images
status: To Do
assignee: []
created_date: '2026-09-09 00:58'
updated_date: '2026-10-04 22:58'
labels:
  - feature
  - implementation
milestone: m-0
dependencies:
  - BGOW-001.134
  - BGOW-001.24
  - BGOW-001.25
  - BGOW-001.26
references:
  - docs/governance/decisions/DEC-030.md
  - docs/architecture/synthetic-full-v1.md
  - baseline/test-profiles/synthetic-full-v1.yaml
  - docs/architecture/release-profiles.md
  - docs/architecture/journeys.md
  - docs/requirements/acceptance-criteria.md
  - docs/delivery/quality-gates.md
  - docs/components/svc-verifier.md
  - docs/components/svc-rpreg.md
  - docs/components/adp-rp-access-ca.md
  - docs/components/pkg-rp-sdk.md
modified_files:
  - services/verifier
  - services/rp-registry
  - adapters/rp-access-ca
  - packages/rp-sdk
  - infra/platform
  - >-
    integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt
  - >-
    integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json
parent_task_id: BGOW-001
type: task
ordinal: 135000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: SVC-VERIFIER, SVC-RPREG and ADP-RP-ACCESS-CA each run from a built image with an entry point, a health endpoint and a routed host, so the verifier portal and the wallets exchange real requests, responses and admission decisions instead of locally fabricated ones.
requirement_ids: SRV-007; SRV-008; SRV-015; SRV-022; SRV-030; DAT-001; DAT-002
acceptance_ids: ACC-003; ACC-005; ACC-020; ACC-032; ACC-047
contract_ids: CTR-005; CTR-006; CTR-027; CTR-028; CTR-021
component_ids: SVC-VERIFIER; SVC-RPREG; ADP-RP-ACCESS-CA; PKG-RP-SDK
integration_ids: EXT-RP; EXT-RP-ACCESS-CA
journey_ids: J-03; J-16
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 The verifier backend exposes its request, response and result contracts as a running service with a health endpoint and a routed host; the RP registry and the access CA run the same way and serve their signed projection, admission and certificate lifecycle routes at their .test names. SVC-VERIFIER runs in the verifier-service image with the APP-VERIFIER SPA, SVC-RPREG as a registry-service profile and ADP-RP-ACCESS-CA as an adapter-worker profile; each keeps its own Dockerfile and bounded Compose profile with its own process profile, identity, credentials and egress, and the images follow the BGOW-001.81 AC11 execution-unit rule. Key custody: every signing, MAC, decryption and key-agreement operation of the deployed server-side components this task changes goes only through the typed OPS-KEYS broker of BGOW-001.151 over SPIFFE mTLS with the BGOW-001.152 workload identity, by opaque key ID; an image or process that holds key material, loads a PKCS#11 module or carries a static service credential fails startup, and a test proves that refusal. Migration: the SVC-RPREG and ADP-RP-ACCESS-CA main sources that reference the in-process key-material implementation at c1cf4ea9 - services/rp-registry Crypto.kt and adapters/rp-access-ca RpAccessCa.kt - switch to the BGOW-001.151 opaque interface and typed remote client, the images carry only the BGOW-001.151 client closure, and a test proves that no main source or compiled main class of these two components references the in-process implementation; their test source sets may keep using it. A routed host or .test name here means an authority, or an authority/path mapping, on the selected profile's exact HTTPS DNS authority list that BGOW-001.86 serves; a component with no public surface on that list is reached only over SPIFFE mTLS inside the composition and is never given an invented authority.
- [ ] #2 The active channel and result-state sets stay exactly the frozen ones and the routes that remain absent stay absent; the no-route oracle is narrowed to the routes that stay absent rather than being deleted, and that narrowing is proved by a negative for each still-absent route
- [ ] #3 A smoke drive creates one presentation request through the running backend, submits one recorded response and reads the typed result and one admission decision; it is part of the declared verification
- [ ] #4 This task delivers no surface of its own; its result becomes human-visible as the presentation request and typed result rendered at the verifier host in the verifier portal live task, where a human executes it in the demo environment following the runbook and the reviewer confirms it. One automated smoke drive over this task's own outputs is part of the declared verification
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Give the verifier backend, RP registry and access CA runnable entry points, containers and routed hosts, keep the frozen channel and state sets intact, and narrow the no-route oracles only to the routes that remain absent. Prove the running boundaries with a request, response, result and admission smoke drive.

Compose-pin rule (BGOW-001.151 NB-13): if this task changes the bytes of any of the seven control-plane-bound compose files (infra/platform, infra/iam, infra/key-management, infra/observability, infra/evidence, services/transparency-service, services/witness-service compose.yaml), the same candidate also rebinds the matching SHA-256 literal in integration/control-plane/synthetic-control-plane/src/main/kotlin/bg/openwallet/integration/controlplane/Composition.kt and in integration/control-plane/synthetic-control-plane/control-plane-composition-v1.jcs.json, both declared in this task's modified files; if it changes none of those bytes, the worker records the blob equality of the seven files at A and C. Any change beyond the sole literal per pin file stops for scope review and is never a bypass.

Bootstrap-root rule (BGOW-001.169): the access CA of a signed run never mints its own run root. Its root is the exact ROOT_RP_ACCESS_CA_CERTIFICATE issued before the signed horizon by the BGOW-001.169 pre-run signing operation and bound by the verified bootstrap (root_der_sha256); the adapter accepts that DER in place of its own root creation, after verifying the root binding profile, notBefore equal to the run start, notAfter equal to teardown + 31 days and an SPKI equal to the broker's rp-access-ca key, issues every later leaf and CRL under it through ordinary typed CA signing from the run start, and RpAccessValidator pins the bootstrap DER; a second root, a foreign root or a root whose digest differs from the bootstrap is refused. The online RP-SYN-EGOV-LOGIN leaf is the BGOW-001.169 pre-run verifier-request-signer certificate and is presented, not re-issued. This rule adds no new source scope beyond the adapters/rp-access-ca path already declared.

Oracle-route rule (BGOW-001.169 AC 7): the BGOW-001.169 canonical certificate oracle guards exact verifier literals of RpAccessCa.kt (validRootProfile, the leaf validity, EKU, AKI, SKI, CRL-distribution-point, common-name and serial rules and the extension-OID, EKU-OID and distribution-point-prefix constants), never createRoot or other builder code, so the root replacement above cannot trip it. If an edit in this task legitimately changes one of those verifier literals, the manager's plan commit for this task declares infra/key-management/src/test/kotlin/bg/openwallet/infra/keys/CanonCertificateOracle.kt among its modified_files for the literal re-pointing with independent review; the oracle is test-only and not in the broker image, so no consumer rebuild of the broker image or registry occurs, and a drifted guard is never a permanent technical BLOCKED.

Prepared-genesis consumer (BGOW-001.171): consume its exact root/remote leaf/ReaderAuth leaf/initial CRL and signed registry-genesis import seam, plus its current broker registry. Root reuse/preparation is already implemented by that prerequisite; this task packages and wires the actual runtime, preserves ordinary issuance/CRL refresh and authenticated lifecycle audit/recovery, and does not regenerate sequence0 or demand this runtime before .86 preparation. The bootstrap-root and independent-oracle rules above remain.
<!-- SECTION:PLAN:END -->
