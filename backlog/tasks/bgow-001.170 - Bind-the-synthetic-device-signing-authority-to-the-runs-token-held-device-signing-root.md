---
id: BGOW-001.170
title: >-
  Host the synthetic device-signing CA under the bootstrap root with a
  wallet-reachable CTR-044 route, CRL publication and SVC-VAL acceptance
status: To Do
assignee: []
created_date: '2026-10-04 15:25'
updated_date: '2026-10-04 22:58'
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
  - docs/components/ops-platform.md
  - docs/architecture/interfaces.md
  - docs/architecture/qes.md
  - docs/components/svc-val.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/delivery/work-packages.md
modified_files:
  - integration/qes/device-signing
  - packages/testkit
  - scripts/contracts/ownership_specs.py
  - scripts/contracts/test_foundation.py
  - scripts/contracts/foundation.py
  - scripts/build/component_registry.py
  - scripts/build/test_component_registry.py
parent_task_id: BGOW-001
type: task
ordinal: 92500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-70
Blocking decisions: none

Outcome: the PKG-TESTKIT synthetic-signing-ca-v1 authority runs in the demo composition under the run's device-signing root, the exact certificate issued before the signed horizon by BGOW-001.169 and bound by the verified bootstrap and the signed trust projection; it signs only through a typed OPS-KEYS broker handle for the PKG-TESTKIT identity; its CTR-044 surface and its CRL are reachable from the wallet and the emulator through the authority/path mapping https://trust.bg-open-wallet.test/device-signing/{run_id}/ that the BGOW-001.86 edge serves over exact SPIFFE mTLS; and one live issuance requested by the wallet-side client through that route is accepted, and after revocation refused, by the running SVC-VAL.
requirement_ids: WAL-012
contract_ids: CTR-044
acceptance_ids: ACC-038
journey_ids: J-06
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 **Root and typed broker handle, no fixture.** The authority is constructed only from the exact device-signing root DER issued by BGOW-001.169 and bound by the bootstrap trust_roots row and the signed trust projection, and a typed OPS-KEYS handle for key device-signing-ca (caller identity spiffe://bg-open-wallet.test/pkg-testkit, domain device-signing, purpose SYNTHETIC_NON_QUALIFIED_DEVICE_CERTIFICATE_ISSUANCE). It refuses to start with a root that is not self-signed with subject CN=synthetic-signing-ca-v1, CA:true pathlen 0, KeyUsage keyCertSign and cRLSign only, notBefore the run start and notAfter teardown + 31 d, whose SPKI differs from the broker key or whose DER digest differs from the bound digest. No in-process root key and no fixture root remains in the authority; the in-module root of SyntheticSigningAuthority and any in-app test authority are not a run root and not a fallback.
- [ ] #2 **Hosting and the wallet-reachable route, with nothing invented.** The authority is a PKG-TESTKIT runtime fixture (ELM-PKG-TESTKIT-002, isolated .test container) inside the pkg-testkit service that BGOW-001.88 first brings up, and it adds no service, role, DNS authority, port, network, secret or volume. Its whole CTR-044 surface (challenge, issue, renew, revoke, CRL) is the authority/path mapping `https://trust.bg-open-wallet.test/device-signing/{run_id}/` on the already listed trust authority (baseline edge_termination.upstream, a static authority/path route over SPIFFE mTLS; the canonical CRL distribution point of baseline 5092 already lies under the same prefix), served by the BGOW-001.86 edge to the pkg-testkit upstream over exact SPIFFE X509-SVID mTLS with exact upstream SPIFFE-ID authorization, no forwarded identity trust and no plaintext or file fallback, and removed with the other dynamic routes at teardown; SVC-TRUST is not in the path. The wallet-originated HTTP binding is one JSON message per request over TLS 1.3 with the CTR-044 message fields unchanged, POST for challenge, issue, renewal and revocation, GET for the CRL. The authority performs the CTR-044 caller validation itself, because the edge forwards no identity: the one-time 256-bit challenge (five minutes, bound to profile, CSR digest, request, run and challenge by the target-key proof), 24 h replay retention with same-binding identical result and conflicting-binding rejection, canonical CSR, proof of possession, returned-SPKI match, key usage and profile, no QC or production claim, and a request whose body run id differs from the path run id or from the authority's own run is refused before any state change. Each refusal uses the existing CTR-044 error code.
- [ ] #3 **Leaf issuance exactly as the accepted validator and canon require.** Each leaf has subject CN=Synthetic Test Signer No Identity, issuer name equal to the root subject, ecdsa-with-SHA256 over a P-256 key, KeyUsage digitalSignature only, no QCStatements, no CA flag, a positive serial of at most 128 bits from the OS CSPRNG (the SPKI-derived serial of the fixture is removed), validity at most 30 d and at most min(teardown, root notAfter), the canonical CRL distribution point `https://trust.bg-open-wallet.test/device-signing/<run_id>/crl.crl`, and is issued only at or after the run start and before teardown, through ordinary typed CA signing under the PKG-TESTKIT identity (services/validation-service PadesEngine.validateSyntheticChain is the verifier of this profile).
- [ ] #4 **CRL publication at the canonical host.** The authority signs an X.509 CRL v2 with a CRL number through the same broker key, publishes it within 15 minutes of every revocation and of start, and serves it at the canonical distribution point through the mapping of AC 2; its nextUpdate is at most 60 minutes after its thisUpdate (the window SVC-VAL enforces, Primitives.kt validateCrl as called by PadesEngine), it revokes exactly the revoked serials, and no other CRL path exists.
- [ ] #5 **One live issuance requested through the route and accepted by the running SVC-VAL, with component-labelled negatives.** In one signed disposable run on the CURRENT accepted broker image re-emitted by BGOW-001.171 (retaining the BGOW-001.169 certificate plan) and the BGOW-001.86, BGOW-001.134 and BGOW-001.88 runtime, the wallet-side CTR-044 client of integration/qes/device-signing requests a leaf through the public mapping of AC 2 over the edge (not an internal shortcut), pins the returned root DER by SHA-256 to the bootstrap SYNTHETIC_DEVICE_SIGNING root_der_sha256, produces a PAdES Baseline B-B signature, and the running SVC-VAL returns typed VALID with the pinned root and the CRL fetched from the canonical path; after revocation and a fresh CRL the same untimestamped signature returns INVALID_REVOKED. SVC-VAL is unchanged and takes root and CRL from its caller (Model.kt PadesRequest), so each negative names the component that refuses and is a single-property proof after an unmutated control: the authority refuses a replayed challenge, a binding conflict, a non-canonical CSR, a failed proof of possession, an SPKI mismatch, a QC or production claim, a run or profile mismatch and issuance before the run start or after teardown; the requester pin refuses a foreign or fixture root, including one with the right name (SIGNING_CA_TEST_ROOT_ESCAPE), before signing; SVC-VAL refuses an expired certificate and a CRL whose nextUpdate is more than 60 minutes after thisUpdate or that is stale at the trusted time, and returns INVALID_REVOKED for a revoked serial; a missing CRL fails closed in the requester before the SVC-VAL call. An independent JDK chain oracle sharing nothing with the authority confirms the issued chain. Controlled-key unit cases are labelled NON_LIVE_CONTRACT_ONLY and never replace the live result.
- [ ] #6 **Boundary, declared paths and foundation contracts.** The paths of this task are integration/qes/device-signing, packages/testkit, scripts/contracts/ownership_specs.py, scripts/contracts/test_foundation.py, scripts/contracts/foundation.py, scripts/build/component_registry.py and scripts/build/test_component_registry.py. Every nongenerated file this task adds under packages/testkit gets an exact-path ownership claim naming BGOW-001.170 in scripts/contracts/ownership_specs.py, and scripts/contracts/test_foundation.py extends its exact expected declared-path set by exactly those claims, keeping every existing test name, within this candidate; python3 -B -m unittest scripts.contracts.test_foundation passes and an unclaimed file fails the foundation drift check. A top-level Dockerfile at packages/testkit, which the component Compose gate requires (scripts/build/component_compose.py: build context ".", dockerfile "Dockerfile"), is claimable only once scripts/contracts/foundation.py COMPONENT_ROOT_TOP_LEVEL_BASENAMES names it; BGOW-001.88 widens that reviewed set by exactly `Dockerfile` for its own runtime image, and this task edits foundation.py only if that basename is still not claimable at its base, by exactly that one name with its test. The fixture runs on the JVM authority code reused from integration/qes/device-signing, so PKG-TESTKIT's manifest implementation_locks and the native-lock attribution gain the Gradle lock row in scripts/build/component_registry.py with its test, no other lock, and the profile stays inside scripts/build/component_compose.py unchanged (network_mode none, no ports, no volumes); the authority/path mapping is delivered through the BGOW-001.86 route mechanism shared by every routed component, with no infra/platform or scripts/platform edit here. The CTR-044 state machine and the authority's public API change only by the root and handle binding; compose pins, locks of other components, catalogue, docs and baseline stay byte-identical. Any other foundation expectation this task changes stops it for scope review; it is never widened silently. BGOW-001.93's wallet requester and root pin are that task's, and services/validation-service and services/trust-publication are not changed.
- [ ] #7 **Human demo and automated drive (FULL every-task rule, no waiver).** The automated drive is AC 5. The human AC is deferred honestly to the single final campaign walkthrough: this task has no surface of its own, so the human observes its effect through the PDF signing of BGOW-001.93, whose emulator wallet requests its certificate through the route of AC 2 and whose signature the running SVC-VAL validates under the bootstrap root; an independent reviewer repeats the bounded procedure; this is the only deferred human AC. After the exact-C PASS and fast-forward this task is Demo Pending.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Why this task exists and what the current truth is. Canon: the authority is PKG-TESTKIT's synthetic-signing-ca-v1 (ELM-PKG-TESTKIT-002, a signing-CA state machine in an isolated .test container; deployment.md:180), its key device-signing-ca lives in the OPS-KEYS device-signing token owned by PKG-TESTKIT and signs under the identity spiffe://bg-open-wallet.test/pkg-testkit (ops-keys.md:236, catalogue.json, authorisedSpiffeId), its root is one of the nine bootstrap roots, the channel is CTR-044 between the wallet and the authority (interfaces.md:193; app-and.md:71; qes.md:60-70; svc-wp.md:66 revocation outbound; svc-val.md:61 read), and the CRL distribution point is https://trust.bg-open-wallet.test/device-signing/{run_id}/crl.crl with a PKG-TESTKIT CRL outbox within 15 minutes (baseline 5076-5092). The CTR-044 wire schema fixes the messages and the state machines and no transport (contract.schema.json: incorporated protocol encodings remain governed by pinned specifications); canon fixes the transport form of every public surface: the edge routes static authority/path mappings to compose services over SPIFFE mTLS without forwarded identity trust (baseline edge_termination.upstream; ops-platform.md:45; deployment.md:64), release-profiles.md:105 declares the bounded synthetic device-signing route enabled, and BGOW-001.134, .135 and .136 already define a routed name as an authority or an authority/path mapping on the exact list that BGOW-001.86 serves. The route of AC 2 is therefore the canonical form, not an override: it adds no authority, keeps PKG-TESTKIT the only signing authority and keeps the typed broker handle and internal SPIFFE mTLS. SVC-VAL's PadesEngine.validateSyntheticChain takes the root and CRL as request inputs and demands root CN=synthetic-signing-ca-v1 and leaf CN=Synthetic Test Signer No Identity; the same host also receives them from its caller, so the foreign-root refusal is the requester's bootstrap-root pin and the authority's own start check, not an SVC-VAL change.

Present state and ownership. SyntheticSigningAuthority (integration/qes/device-signing, harness :device-signing-e2e) and the app test authority (apps/android-wallet CryptoStructures.kt) mint their own roots and the app's acceptCertificate trusts a root by name only; packages/testkit/compose.yaml is a scaffold with no runtime; no code or task serves /device-signing/{run_id}/; BGOW-001.88, .131 and .145 build PKG-TESTKIT runtime peers but not the signing CA; BGOW-001.134 packages SVC-VAL and SVC-TRUST without a device CRL route; BGOW-001.169 issues the root only. This task is the single owner of the authority, its hosting, its route and its CRL; BGOW-001.93 owns the wallet requester and the root pin (its AC 11); BGOW-001.86 owns the edge's authority/path mapping capability (its AC 7).

Constraints. Outcomes only: the root DER and the broker handle are inputs; hosting is the existing pkg-testkit service, reached only through the mapping of AC 2 and by composition-internal workloads over SPIFFE mTLS; no authority, compose service, DNS name, role or canonical value is invented; no silent fixture fallback. Foundation and path contracts affected by new files under packages/testkit and by JVM hosting are listed in AC 6 and were checked against scripts/contracts/ownership_specs.py, foundation.py (top-level basename allowlist), scripts/build/component_compose.py (build context and no network fields) and scripts/build/component_registry.py (native-lock attribution). Oracle route: this task edits builder-side code only and cannot trip the BGOW-001.169 verifier-literal guard; if it ever legitimately changes a guarded verifier literal, its plan commit declares the oracle test path for literal re-pointing with independent review, as written in BGOW-001.169 AC 7. Order: depends on BGOW-001.169 (root), BGOW-001.38 (authority and wallet-side client), BGOW-001.88 (PKG-TESTKIT runtime) and BGOW-001.134 (SVC-VAL host); BGOW-001.86 is reached through .169. Verification: the module and fixture tests with the independent oracle, the one live drive of AC 5 inside the sealed capacity rules, python3 -B -m unittest scripts.contracts.test_foundation and the component registry tests, git diff --check and the swarm preflight and verify-candidate commands recorded at activation; make verify only when ROOT admits it.
<!-- SECTION:PLAN:END -->
