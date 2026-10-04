---
id: BGOW-001.170
title: >-
  Bind the synthetic device-signing authority to the run's token-held
  device-signing root
status: To Do
assignee: []
created_date: '2026-10-04 15:25'
updated_date: '2026-10-04 15:25'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.169
  - BGOW-001.38
references:
  - docs/components/ops-keys.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/qes.md
  - docs/architecture/interfaces.md
  - docs/components/svc-val.md
  - docs/delivery/work-packages.md
modified_files:
  - integration/qes/device-signing
parent_task_id: BGOW-001
type: task
ordinal: 92500
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-70
Blocking decisions: none

Outcome: the synthetic signing-CA authority of integration/qes/device-signing issues CTR-044 device certificates only under the run's device-signing root, the exact certificate issued before the signed horizon by BGOW-001.169 and bound by the verified bootstrap and the signed trust projection, and signs through the typed OPS-KEYS broker, instead of generating its own in-process root key and 365-day root.
requirement_ids: WAL-012
contract_ids: CTR-044
acceptance_ids: ACC-038
journey_ids: J-06
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 **Root binding.** The authority is constructed from the exact device-signing root DER and a typed broker handle for key device-signing-ca (purpose SYNTHETIC_NON_QUALIFIED_DEVICE_CERTIFICATE_ISSUANCE, domain device-signing, caller identity PKG-TESTKIT). It refuses a root that is not self-signed with subject CN=synthetic-signing-ca-v1, BasicConstraints CA:true pathlen 0 and KeyUsage keyCertSign and cRLSign only, whose notBefore is not the run start or whose notAfter is not teardown + 31 d (at most 61 d), whose SPKI differs from the broker's key, or whose DER digest differs from the bound bootstrap and trust-projection digest. No in-process root key, fixture root or private key outside the broker remains.
- [ ] #2 **Leaf issuance under that root.** The CTR-044 challenge, CSR, proof-of-possession, replay and idempotency behaviour is unchanged. Each leaf is the canonical synthetic non-qualified P-256 digital-signature leaf: issuer name equal to the root subject, positive serial of at most 128 bits from the OS CSPRNG (the SPKI-derived serial of the fixture is removed), validity at most 30 d and at most min(teardown, root notAfter), issued only at or after the run start and before teardown; the CRL is signed by the same broker key. Issuance outside the horizon, under a foreign root or with a root whose digest or SPKI differs is refused.
- [ ] #3 **Causal controls with an independent oracle.** Each of AC 1 and AC 2 has a positive and its own mutation-proven negative (foreign root, wrong digest, wrong SPKI, wrong name, pathlen, key usage or interval, issuance before the run start or after teardown, wrong profile), and a JDK-only chain oracle that shares nothing with the authority confirms every issued chain. Controlled keys are labelled NON_LIVE_CONTRACT_ONLY; the live issuance under the real token root and the acceptance of an issued chain by the existing services/validation-service PadesEngine certificate validation are exercised by the consumer that instantiates the authority (the BGOW-001.93 signing smoke), not by this module, which cannot depend on that service.
- [ ] #4 **Boundary.** Only integration/qes/device-signing changes. The CTR-044 state machine and the authority's public API change only by the constructor binding of AC 1; no host, compose profile or runtime service is added (hosting stays with the consumers that instantiate the authority, BGOW-001.93 for the wallet signing flow); compose pins, locks, docs and baseline stay byte-identical.
- [ ] #5 **Human demo and automated drive (FULL every-task rule, no waiver).** The automated drive is AC 3. The human AC is deferred honestly to the single final campaign walkthrough: this task has no surface of its own, so the human observes its effect only through the PDF signing of BGOW-001.93 and an independent reviewer repeats the bounded procedure; this is the only deferred human AC. After the exact-C PASS and fast-forward this task is Demo Pending.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Why this task exists. The canon makes device-signing-ca a token-held CA key of domain device-signing whose root is one of the nine bootstrap roots (ROOT_SYNTHETIC_DEVICE_SIGNING_CA_CERTIFICATE, trust domain SYNTHETIC_DEVICE_SIGNING) and which SVC-VAL verifies. The accepted authority of BGOW-001.38 (SyntheticSigningAuthority.kt) instead generates an in-process root key and a 365-day root with no pathlen, so a device chain it issues cannot chain to the bootstrap root. A semantic read of every outstanding contract found no owner: BGOW-001.93 (scope apps/android-wallet and integration/mobile/android-qualification) only consumes the signing lane, BGOW-001.134 validates chains but does not issue them, BGOW-001.135 covers the RP access CA, BGOW-001.38 is Done and BGOW-001.169 issues the root only. This task binds the authority to that root and to typed broker signing, no more.

Constraints. Outcomes only: the root and the broker handle are inputs, the certificate profile is the canon one used by BGOW-001.169 (CN synthetic-signing-ca-v1, direct P-256 profile), and the independent oracle follows the BGOW-001.169 AC 7 pattern. Where the authority is instantiated at run time (the wallet signing flow, a validation-service peer or a testkit host) is not decided here and no host, port or compose profile is invented; the consumer task that instantiates it supplies the broker client and the root DER, and the first live issuance is proved there. Verification: the module's own tests including the oracle, git diff --check and the swarm preflight and verify-candidate commands recorded at activation; make verify only when ROOT admits it.
<!-- SECTION:PLAN:END -->
