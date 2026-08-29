---
id: BGOW-001.37
title: Implement typed validation service
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-29 18:55'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.30
  - BGOW-001.33
  - BGOW-001.36
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/qes.md
  - docs/architecture/security-and-privacy.md
  - docs/components/svc-val.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
modified_files:
  - services/validation-service
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 37000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-70
Blocking decisions: none

Outcome: implement SVC-VAL with exact four-outcome, format-separated validation for credentials, wallet attestations, trust/status, release evidence and synthetic device signatures.
requirement_ids: SRV-011; SRV-015; SRV-020–SRV-022; SRV-025; SRV-032
contract_ids: CTR-009–CTR-011; CTR-028; CTR-031; CTR-041; CTR-044
acceptance_ids: ACC-001; ACC-002; ACC-005; ACC-030; ACC-032; ACC-033; ACC-036–ACC-039; ACC-046; ACC-047; ACC-053; ACC-060; ACC-061
component_ids: SVC-VAL
journey_ids: J-14; J-16; J-17; J-23–J-26
risk_ids: R-03; R-04; R-08; R-14; R-17; R-19; R-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Return only VALID, INVALID, INDETERMINATE or UNSUPPORTED with stable typed findings; no caller URL fetch, report persistence, reusable signature or boolean coercion exists
- [x] #2 Use distinct exact policies for PID mdoc, PID SD-JWT, WIA/KA, PoA, status/trust/time, release capsule/transparency and synthetic device signing
- [x] #3 Apply bounded sandbox/resource controls and exact project-wire JCS/DSSE/JOSE/COSE/X.509/CRL/PDF rules; reject algorithm, key, profile, digest and cross-format downgrade
- [x] #4 Unknown local release-bound profiles and disabled qualified capabilities are typed non-success, never a certification, legal/business decision or inferred validity
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the Kotlin validation API, isolated engines, compiled profile policies and typed report schema. Add known-answer, malformed, hostile-parser, SSRF/no-fetch, size/time, stale/revoked, downgrade and no-storage tests in Docker.
<!-- SECTION:PLAN:END -->


## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 3
Worker branch: codex/bgow-001-37-attempt-3
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
Attempt 2 (candidate 241a100b) passed the sealed gate; independent review confirmed Gap 1 (exact-24h release
validity) and Gap 3 (partial-PID-snapshot rejection) GENUINELY ENFORCED + load-bearing, Risks A (per-projection
24h) and B (x5c already rejects ROOT_INCLUDED) handled, no crypto regression, and the caller-supplied
rollback-origin boundary CANON-LEGITIMATE. FAILED on ONE remaining deep Gap-2 escape: the candidate-cut TIME
PROOF is only SHA-256-bound (never parsed/verified as a JWS) and feed-freshness is checked against
CALLER-SUPPLIED feedFetchedAt metadata rather than the cryptographically-bound feed bundle — so opaque non-JWS
proof bytes + a zero-row feed bundle + caller-forged "fresh" timestamps pass as VALID (canon: svc-val.md:159,
conformance-profile.md:169 require re-verifying the exact cut record/PROOF and feed closure). Attempt 3 closes it
IN-SCOPE within services/validation-service: in ReleaseEngine.validateClosure, VERIFY candidate_cut_time_proof_jws
as a trusted-time-refresh-proof.v1+jws (ES256 against the trusted-time-signer key resolved from the already-
verified trust decision key_history — no new caller input; reuse Primitives decodeJws/verifyEs256/validateHistoryKey),
assert its payload (profile_id==synthetic-trusted-time-v1, run_id, 32-octet client_challenge, expires_at==
server_time+60s, server_time==candidate_cut_at); PARSE the digest-bound vulnerability feed bundle (exactly 3
ordered rows OSV/TRIVY_DB/TRIVY_JAVA_DB, exact fields, ≤900s acquisition window, generated_at ordering) and DERIVE
each fetched_at from it; apply fetched_at ≤ candidate_cut_at < fetched_at+86400 to the DERIVED times; and REMOVE
ReleaseRequest.feedFetchedAt. Reference rules: scripts/release/publication.py::_validate_time_proof +
supply_chain.validate_feed_bundle (static form; NOT the runtime TrustedTimeConsumer, which is out of scope for a
stateless validator). No committed real cut-proof/feed-bundle exists (producers owned by unbuilt .44/.45) — the
verification is against the canon schema with a conforming test vector (mint a trusted-time-signer keypair, put
its JWK in a test decision key_history row, sign a proof with server_time==candidate_cut_at, build a 3-row
bundle). Gaps 1/3, Risks A/B, the seven crypto engines and AC1/AC4 are retained unchanged.
HISTORY — Attempt 1 (candidate e7436be8) passed the full sealed gate; independent review confirmed AC1 (four-outcome
typing, no boolean/HTTP/persistence/reusable-signer, D4 preflight), AC4 (unknown/disabled → typed UNSUPPORTED),
scope/hygiene, and that ALL SEVEN engines' cryptographic guards are GENUINE + load-bearing (status/WIA-KA/PoA/
mdoc/SD-JWT/PAdES + the transparency engine's Kotlin Rekor-v2/Merkle/C2SP re-implementation, verified to match
the Go VerifyInclusion byte-for-byte; the independent oracle does not import the implementation). FAILED (AC2/
AC3) on THREE POLICY-conformance gaps: (1) release-manifest validity is not enforced to EXACTLY 24h — the engine
only checks issued<expires+in-range, so a 3660s window is wrongly VALID (canon: conformance-profile.md:169,180
expires_at==issued_at+86400); (2) release closure/policy re-verification is absent — ReleaseRequest carries none
of the cut record/proof, lock index, baseline, indexed locks, transitive-closure objects or predecessor manifest,
and ReleaseEngine parses but does not enforce the successor-XOR tuple, feed-freshness or digest-closure
(canon: svc-val.md:154-162); (3) a PARTIAL PID-pair snapshot passes — StatusTrustTimeEngine concatenates both
PID-format arrays and only checks the combined set non-empty, so one format array may be empty (canon:
svc-val.md:57, ACC-032 — both formats required, never partial). Attempt 2 fixes all three IN-SCOPE within
services/validation-service: enforce expires==issued+86400 on the manifest (and per trust-projection head, risk
A); add the closure inputs to ReleaseRequest + a validateClosure step re-verifying caller-supplied
cut-record/proof/lock-index/baseline/indexed-locks/transitive-closure by digest+JCS membership + feed freshness
(fetched_at ≤ cut < fetched_at+86400) + successor-XOR tuple + bounded CALLER-SUPPLIED rollback-origin
re-verification (autonomous rollback-origin RESOLUTION needs OPS-PLATFORM head state SVC-VAL cannot hold and is
out of scope — bounded honest form documented); require BOTH pid_mdoc_lists AND pid_sd_jwt_vc_lists non-empty
(reject partial → MIXED_STATUS_EPOCH); and confirm Primitives.x5c rejects root-injection (leaf-chains-to-root,
not merely length==1, risk B). The seven crypto engines are retained unchanged.
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 3
Assigned base: 4ed0841c4db0d292c83fb6742e538650ecbbad1e
Candidate commit: 746d8e81e2b47c191b116982a85328cd0285ef08
Reviewed candidate: 746d8e81e2b47c191b116982a85328cd0285ef08
Review verdict: PASS
Verification result: PASS
Integration commit: 746d8e81e2b47c191b116982a85328cd0285ef08

Candidate == reviewed == integration commit. SVC-VAL (services/validation-service) is a NEW stateless typed
validation service returning exactly VALID/INVALID/INDETERMINATE/UNSUPPORTED typed findings (never a boolean),
with format-separated validation across seven scopes — status/trust/time, WIA/KA, PoA, PID mdoc, PID SD-JWT,
PAdES B-B device signing, and release capsule/transparency — sandboxed, no caller URL fetch, no persistence, no
reusable signature. Converged over three attempts under independent review. AC1: four-outcome typed model +
outcome mapper (no boolean/HTTP/persistence/reusable-signer; D4 secret preflight). AC2/AC3: seven distinct
engines on pinned crypto (COSE-JAVA, BouncyCastle CMS, JCS, DSSE via :ops-evidence, key custody via :ops-keys),
each rejecting algorithm/key/profile/digest/cross-format downgrade for its named reason; the transparency engine
re-implements the Go Rekor-v2/Merkle/C2SP verification in Kotlin (verified against the Go VerifyInclusion
byte-for-byte); PAdES B-B built on BouncyCastle CMS. Release-closure re-verification: exact-24h manifest +
per-projection validity, digest-closure (cut record/index/baseline/indexed-locks/transitive objects),
successor-XOR tuple, and — the deep fix — the candidate-cut trusted-time PROOF is cryptographically ES256-verified
against the trusted-time-signer key resolved from the verified trust decision key_history, the digest-bound
3-row vulnerability feed bundle is exact-JCS parsed with each fetched_at DERIVED from it and bound to its own
trusted-time proof, and freshness (fetched_at ≤ candidate_cut_at < +86400) applies to those derived times (the
bounded caller-supplied rollback-origin re-verification is canon-legitimate; autonomous origin resolution and
runtime trusted-time liveness are correctly out of scope). PID snapshot requires BOTH mso_mdoc and dc+sd-jwt list
sets (partial → MIXED_STATUS_EPOCH); status-list x5c rejects root-injection. AC4: unknown/disabled qualified
capabilities → typed UNSUPPORTED, never a certification. All guards proven load-bearing by destructive-copy
mutations (each weakening flips its negative to VALID); the independent oracle does not import the implementation.
Full sealed gate green (BUILD SUCCESSFUL 31m20s, 97 tasks, 331 build-foundation tests, B10 passed, git diff
--check clean); scope confined to services/validation-service + settings.gradle.kts (COMPONENT.yaml/compose.yaml/
verification-metadata untouched, no Dockerfile, no new library). Verification is the reviewer's independent full
sealed gate on the exact integration commit.
<!-- SECTION:SUMMARY:END -->
