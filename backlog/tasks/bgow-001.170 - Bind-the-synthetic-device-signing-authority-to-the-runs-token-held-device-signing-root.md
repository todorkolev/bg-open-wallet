---
id: BGOW-001.170
title: >-
  Host the synthetic device-signing CA under the bootstrap device-signing root
  and prove live issuance, CRL publication and SVC-VAL acceptance
status: To Do
assignee: []
created_date: '2026-10-04 15:25'
updated_date: '2026-10-04 15:53'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.169
  - BGOW-001.38
  - BGOW-001.88
  - BGOW-001.134
references:
  - docs/components/ops-keys.md
  - docs/components/pkg-testkit.md
  - docs/architecture/deployment.md
  - docs/architecture/interfaces.md
  - docs/architecture/qes.md
  - docs/components/svc-val.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/delivery/work-packages.md
modified_files:
  - integration/qes/device-signing
  - packages/testkit
  - services/trust-publication
parent_task_id: BGOW-001
type: task
ordinal: 92500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-70
Blocking decisions: none

Outcome: the PKG-TESTKIT synthetic-signing-ca-v1 authority runs in the demo composition under the run's device-signing root, the exact certificate issued before the signed horizon by BGOW-001.169 and bound by the verified bootstrap and the signed trust projection, signs only through a typed OPS-KEYS broker handle for the PKG-TESTKIT identity, publishes its CRL at the canonical trust-host path, and one live issuance under that root is accepted, and after revocation refused, by the running SVC-VAL.
requirement_ids: WAL-012
contract_ids: CTR-044
acceptance_ids: ACC-038
journey_ids: J-06
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 **Root and typed broker handle, no fixture.** The authority is constructed only from the exact device-signing root DER issued by BGOW-001.169 and bound by the bootstrap trust_roots row and the signed trust projection, and a typed OPS-KEYS handle for key device-signing-ca (caller identity spiffe://bg-open-wallet.test/pkg-testkit, domain device-signing, purpose SYNTHETIC_NON_QUALIFIED_DEVICE_CERTIFICATE_ISSUANCE). It refuses a root that is not self-signed with subject CN=synthetic-signing-ca-v1, CA:true pathlen 0, KeyUsage keyCertSign and cRLSign only, notBefore the run start and notAfter teardown + 31 d, whose SPKI differs from the broker key or whose DER digest differs from the bound digest. No in-process root key and no fixture root remains in the authority; the in-module root of SyntheticSigningAuthority and any in-app test authority are not a run root and not a fallback, and a chain under any other root is refused before issuance and by validation (the existing SIGNING_CA_TEST_ROOT_ESCAPE contract error).
- [ ] #2 **Hosting inside the existing PKG-TESTKIT runtime, nothing invented.** The CTR-044 authority is a PKG-TESTKIT runtime fixture (ELM-PKG-TESTKIT-002, isolated .test container) inside the pkg-testkit service of packages/testkit/compose.yaml, the bounded profile BGOW-001.88 first makes runtime. Its CTR-044 surface is reachable only by composition-internal workloads over exact SPIFFE mTLS with no plaintext or static-credential fallback, it holds no key material, and it adds no service, host, port, network, secret or volume outside that profile and no DNS authority (the exact HTTPS authority list is unchanged). Emulator-direct CTR-044 traffic is not claimed: the exact authority list has no name for it and BGOW-001.86 AC 7 forbids a task to invent one.
- [ ] #3 **Leaf issuance exactly as the accepted validator and canon require.** The CTR-044 challenge, CSR, proof-of-possession, replay and idempotency behaviour is unchanged. Each leaf has subject CN=Synthetic Test Signer No Identity, issuer name equal to the root subject, ecdsa-with-SHA256 over a P-256 key, KeyUsage digitalSignature only, no QCStatements, no CA flag, a positive serial of at most 128 bits from the OS CSPRNG (the SPKI-derived serial of the fixture is removed), validity at most 30 d and at most min(teardown, root notAfter), the canonical CRL distribution point `https://trust.bg-open-wallet.test/device-signing/<run_id>/crl.crl`, and is issued only at or after the run start and before teardown, through ordinary typed CA signing under the PKG-TESTKIT identity (services/validation-service PadesEngine.validateSyntheticChain is the verifier of this profile).
- [ ] #4 **CRL publication at the canonical host.** The authority signs an X.509 CRL v2 with a CRL number through the same broker key, publishes it within 15 minutes of every revocation and of start, and it is fetchable at https://trust.bg-open-wallet.test/device-signing/<run_id>/crl.crl through the trust host (services/trust-publication adds only that route, accepting the CRL only from the authenticated PKG-TESTKIT identity, immutable per CRL number, no other CRL path); the CRL's nextUpdate is at most 60 minutes after its thisUpdate (the window SVC-VAL enforces, Primitives.kt validateCrl as called by PadesEngine) and it revokes exactly the revoked serials.
- [ ] #5 **One live issuance accepted by the running SVC-VAL, with causal negatives.** In one signed disposable run on the BGOW-001.169 broker image and the BGOW-001.134 and BGOW-001.88 runtime, the CTR-044 wallet-side client of integration/qes/device-signing stages a key, CSR and challenge proof, receives a leaf from the hosted authority, produces a PAdES Baseline B-B signature, and the running SVC-VAL returns typed VALID using the bootstrap root DER and the CRL fetched from the canonical path; after revocation and a fresh CRL the same untimestamped signature returns INVALID_REVOKED. Each of a foreign or fixture root, wrong SPKI, wrong subject, issuance before the run start or after teardown, a stale CRL and a missing CRL has its own refusal after an unmutated control, and an independent JDK chain oracle sharing nothing with the authority confirms the issued chain. Controlled-key unit cases are labelled NON_LIVE_CONTRACT_ONLY and never replace the live result.
- [ ] #6 **Boundary.** Only integration/qes/device-signing, packages/testkit (the signing-CA fixture and its bounded compose profile entry) and services/trust-publication (the one CRL route) change. The CTR-044 state machine and the authority's public API change only by the root and handle binding; compose pins, locks, catalogue, docs and baseline stay byte-identical; if adding the fixture changes a contract-ownership or foundation expectation outside these paths the task stops for scope review and is never widened silently. BGOW-001.93 and the Android app are untouched.
- [ ] #7 **Human demo and automated drive (FULL every-task rule, no waiver).** The automated drive is AC 5. The human AC is deferred honestly to the single final campaign walkthrough: this task has no surface of its own, so the human observes its effect only through the PDF signing validation result of BGOW-001.93 and an independent reviewer repeats the bounded procedure; this is the only deferred human AC. After the exact-C PASS and fast-forward this task is Demo Pending.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Why this task exists and what the current truth is. Canon: the authority is PKG-TESTKIT's synthetic-signing-ca-v1 (ELM-PKG-TESTKIT-002, a signing-CA state machine in an isolated .test container; deployment.md:180), its key device-signing-ca lives in the OPS-KEYS device-signing token owned by PKG-TESTKIT and signs under the identity spiffe://bg-open-wallet.test/pkg-testkit (ops-keys.md:236, catalogue.json, authorisedSpiffeId), its root is one of the nine bootstrap roots, the channel is CTR-044 (interfaces.md:193; app-and.md:71; svc-wp.md:66 revocation outbound; svc-val.md:61 read), and the CRL distribution point is https://trust.bg-open-wallet.test/device-signing/{run_id}/crl.crl with a PKG-TESTKIT CRL outbox within 15 minutes (baseline 5076-5092). SVC-VAL's PadesEngine.validateSyntheticChain takes the root and CRL as request inputs and demands root CN=synthetic-signing-ca-v1 and leaf CN=Synthetic Test Signer No Identity. Present state: SyntheticSigningAuthority (integration/qes/device-signing, harness :device-signing-e2e) and the app test authority (apps/android-wallet CryptoStructures.kt) mint their own roots; packages/testkit/compose.yaml is a scaffold with no runtime; no code or task serves /device-signing/{run_id}/crl.crl; BGOW-001.88, .131 and .145 build PKG-TESTKIT runtime peers (mailbox, TS2, PSP) but not the signing CA; BGOW-001.134 packages SVC-VAL and SVC-TRUST without a device CRL route; BGOW-001.93 only consumes the signing lane and its scope (apps/android-wallet, integration/mobile/android-qualification) has no host, identity or CRL path. BGOW-001.169 issues the root only. This task is therefore the single owner of the missing runtime binding and states only coverage that exists in its own ACs.

Constraints. Outcomes only: the root DER and the broker handle are inputs; hosting is the existing pkg-testkit service of packages/testkit, whose bounded profile BGOW-001.88 first brings up, reached only by composition-internal workloads over SPIFFE mTLS; no host, compose service, DNS authority or canonical value is invented; no silent fixture fallback. The exact external constraint, recorded rather than worked around: the exact HTTPS authority list has no authority for emulator-direct CTR-044 traffic and BGOW-001.86 AC 7 forbids inventing one, so this task serves CTR-044 only to composition-internal workloads and does not claim emulator-direct issuance. Oracle route: this task edits builder-side code only and cannot trip the BGOW-001.169 verifier-literal guard; if it ever legitimately changes a guarded verifier literal, its plan commit declares the oracle test path for literal re-pointing with independent review, as written in BGOW-001.169 AC 7. Order: depends on BGOW-001.169 (root), BGOW-001.38 (authority and wallet-side client), BGOW-001.88 (PKG-TESTKIT runtime) and BGOW-001.134 (SVC-VAL and trust host). Verification: the module and fixture tests with the independent oracle, the one live drive of AC 5 inside the sealed capacity rules, git diff --check and the swarm preflight and verify-candidate commands recorded at activation; make verify only when ROOT admits it.
<!-- SECTION:PLAN:END -->
