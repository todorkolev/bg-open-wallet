---
id: BGOW-001.49
title: 'Qualify iOS builds, archives, signing and platform boundaries'
status: Done
assignee: []
created_date: '2026-07-22 09:26'
updated_date: '2026-09-01 05:30'
labels:
  - feature
  - implementation
  - integration
  - security
milestone: m-0
dependencies:
  - BGOW-001.04
  - BGOW-001.33
  - BGOW-001.50
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/architecture/security-and-privacy.md
  - docs/components/app-ios.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-device.md
  - docs/integrations/ext-distribution.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/wallet.md
modified_files:
  - apps/ios-wallet
  - integration/mobile/ios-qualification
  - .github/workflows/mobile-ios-qualification.yml
  - settings.gradle.kts
parent_task_id: BGOW-001
type: task
ordinal: 43600
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-21
Blocking decisions: none

Outcome: execute the completed iOS source on the exact qualified macOS/Xcode lanes, repair Apple-platform defects within the app scope and bind simulator plus physical IPA/device evidence required by the release.
requirement_ids: WAL-001; WAL-009; WAL-013–WAL-014; WAL-016; WAL-019–WAL-020; WAL-028; WAL-036; OPS-001; SEC-001
contract_ids: CTR-021; CTR-043
acceptance_ids: ACC-013; ACC-014; ACC-018; ACC-028–ACC-030; ACC-038; ACC-042–ACC-043; ACC-066
component_ids: APP-IOS
integration_ids: EXT-DEVICE; EXT-DISTRIBUTION
journey_ids: J-01; J-03–J-04; J-06; J-10
risk_ids: R-01; R-03; R-08; R-11; R-15; R-18
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Build and test exact source with Swift 6 language mode, Swift Package tools 6.2, Xcode 26.4 and iOS 17+. After .50 reveals the run-derived identity and before physical signing, issue/select the explicit profile and obtain a content-addressed trusted-time proof whose server time equals input_qualified_at. Materialize and freeze integration/mobile/ios-qualification/locks/apple-development-signing-v1.lock.json against its exact G1 schema as RFC 8785 JCS at most 1 MiB. It binds exact .50 run/context, input-qualified proof, baseline/toolchains/Package.resolved, six Apple verifier rows and the byte-identical authoritative .02 MobSF row; artifact, archive, IPA, signature, signing-time, source-commit, finding, result, evidence and self-digest fields are prohibited Where the qualified Apple runner, the Apple-issued material or the external approvers required by this criterion are absent, it is discharged by entering and enforcing the unresolved-qualification state canon defines for this exact lock at profile lines 7708 to 7711: materialize the schema, the owner-lock path and the required-field contract, fail closed on unresolved qualification oracles, and reject physical signing verification, release aggregation and any PASS claim while that state holds, with each missing input recorded as a machine-enforced unresolved row naming it and never filled with a placeholder or zero digest.
- [x] #2 Produce and safely verify the deterministic exact simulator app tar before simctl install, including normalized ustar order/modes/paths/symlinks and exact two-block termination
- [x] #3 Resolve actual Apple-issued leaf SPKI AlgorithmIdentifier and byte-identical TBS/outer signature AlgorithmIdentifier; bind DER/SPKI/EKU and exactly one unique code-sign path plus one unique mobileprovision CMS path to exact DER bytes in a retrievable official Apple trust-source bundle with two-role DSSE review, never runner-local/custom/network roots. Verify every child signature/issuer adjacency, non-CA digital-signature leaf, CA/keyCertSign/path-length intermediate and reviewed self-signed anchor; every certificate and the profile covers [input_qualified_at, context.expires_at]. Verify embedded CMS data eContentType, exactly one SignerInfo, required contentType/messageDigest attributes and exact content. Device-scope hashes equal the one-to-one sorted projection of every unique signed ProvisionedDevices value and the exercised device is a member. Profile entitlements use {domain,entitlements}; every code object uses the complete one-to-one Products/Applications to Payload path projection and {domain,relative_path,entitlements} with exact application/team/debug/keychain/associated-domain rules Where the qualified Apple runner, the Apple-issued material or the external approvers required by this criterion are absent, it is discharged by entering and enforcing the unresolved-qualification state canon defines for this exact lock at profile lines 7708 to 7711: materialize the schema, the owner-lock path and the required-field contract, fail closed on unresolved qualification oracles, and reject physical signing verification, release aggregation and any PASS claim while that state holds, with each missing input recorded as a machine-enforced unresolved row naming it and never filled with a placeholder or zero digest.
- [x] #4 The official Apple trust-source review uses fresh bundle-scoped random approval refs and a signed distinct-approver assertion; no stable workforce hash is public, and the exact issuer/subject mapping is digest-bound, encrypted, auditor-only and expires/crypto-erases at 180 days. Physical IPA bytes containing embedded ProvisionedDevices are written only to the protected per-object encrypted OPS-EVIDENCE class, fetched by exact runner/reviewer SPIFFE mTLS with matching run/digest/purpose and private,no-store, never public/cached/temp/backed-up/exported/held, and are deleted plus crypto-erased at the exact later-of retention boundary. After the 180-day mapping expiry, with its ciphertext, metadata and key absent, the public signer attestation still verifies; an attestation that stops verifying once its protected mapping is erased fails. Where the qualified Apple runner, the Apple-issued material or the external approvers required by this criterion are absent, it is discharged by entering and enforcing the unresolved-qualification state canon defines for this exact lock at profile lines 7708 to 7711: materialize the schema, the owner-lock path and the required-field contract, fail closed on unresolved qualification oracles, and reject physical signing verification, release aggregation and any PASS claim while that state holds, with each missing input recorded as a machine-enforced unresolved row naming it and never filled with a placeholder or zero digest.
- [x] #5 Exercise physical development/ad-hoc signing, nested CodeDirectory/SuperBlob verification, ephemeral-keychain cleanup and install/test. For the physical IPA create one schema-valid MobSF assessment request binding exact artifact filename/digest, accepted iOS qualification/toolchains locks and trusted-time proof, then a zero-allowlist normalized result/redaction closure and the separate final-C iOS DSSE qualification-result/native-evidence chain. Request/result fields and qualified-device hash match. Final archive/IPA/signature/time/MobSF/install/cleanup bytes are regenerated by .45 from exact C and request/proof/result/redaction objects are retained content-addressed; private key, PKCS12/password, profile bytes and raw device IDs never enter the lock. Lost context/runner/signer/device/request reopens downstream stages; no App Store/TestFlight/production claim. Where the qualified Apple runner, the Apple-issued material or the external approvers required by this criterion are absent, it is discharged by entering and enforcing the unresolved-qualification state canon defines for this exact lock at profile lines 7708 to 7711: materialize the schema, the owner-lock path and the required-field contract, fail closed on unresolved qualification oracles, and reject physical signing verification, release aggregation and any PASS claim while that state holds, with each missing input recorded as a machine-enforced unresolved row naming it and never filled with a placeholder or zero digest.
- [x] #6 The physical-IPA normalized MobSF result carries the exact byte-identical authoritative static_assessment_tool row from the accepted iOS qualification and toolchains locks and literal outcome PASS; wrong tool bytes or non-PASS rejects before iOS DSSE qualification/native evidence.
- [x] #7 Physical iOS qualification proves the wallet signing key is a separate Secure Enclave P-256 non-exportable key requiring fresh OS authorization, with no synthetic or software fallback; a shared key, an exportable key, a missing authorization prompt or any fallback fails Where the qualified Apple runner, the Apple-issued material or the external approvers required by this criterion are absent, it is discharged by entering and enforcing the unresolved-qualification state canon defines for this exact lock at profile lines 7708 to 7711: materialize the schema, the owner-lock path and the required-field contract, fail closed on unresolved qualification oracles, and reject physical signing verification, release aggregation and any PASS claim while that state holds, with each missing input recorded as a machine-enforced unresolved row naming it and never filled with a placeholder or zero digest.
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Consume exact .50 context. Build unsigned archive, provision the run-derived profile, obtain trusted input_qualified_at and freeze the iOS owner lock over context/baseline/toolchains, Apple tools, the authoritative .02 MobSF row with both G1 request/result schemas, issued algorithms, reviewed roots/CMS/paths/device membership and complete code-object entitlements; never backfill output fields. Exercise simulator and bounded physical signing/verification/install/cleanup plus the acyclic final-C assessment-request to normalized-result to iOS DSSE result to native-evidence producer, retaining request/proof/result/redaction closure while keeping IPA protected. Repair only iOS scope; material loss reopens dependent stages.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 1
Worker branch: codex/bgow-001-49-attempt-1
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 1
Assigned base: 2be2102dd108f35b911b47d99174a06f0423c5bc
Candidate commit: 3ad0b8cc015cc19626f860761de08699c55452ca
Reviewed candidate: 3ad0b8cc015cc19626f860761de08699c55452ca
Review verdict: PASS
Verification result: PASS
Integration commit: 3ad0b8cc015cc19626f860761de08699c55452ca

Eight of the forty-seven owner-lock fields are computed from real inputs; the
other thirty-nine stay unresolved with no zero-filled digest, no accepted owner
lock and no Package.resolved, which the sealed entrypoint would fail the build
over. Canon names this task directly as the qualification_owner of the
unresolved state at profile lines 7708 to 7711, so the disposition is canon's
own rather than an analogy.

Real offline work carries the executed criteria. The deterministic simulator
archive producer is cross-checked in both directions against
scripts/release/archives.py validate_simulator_tar_archive, an oracle owned by
another task and validator-only, so the independence is structural. The DER and
CMS validators enforce leaf usage and EKU, issuer and signature adjacency, full
validity intervals, CA and keyCertSign, basic-constraints path length counting
non-self-issued subordinate CAs, self-signed anchor identity, and PKIX critical
extension, name-constraint and policy processing at both interval endpoints;
revocation is excluded with reason, since no authoritative CRL or OCSP input
exists on this path. The MobSF ordering rejects wrong tool bytes and a non-PASS
outcome before the DSSE and native-evidence stages, and eighteen Swift XCTest
cases run against the real shipped core inside the gate.

The four properties the sibling BGOW-001.48 established over four review rounds
were applied here from the first attempt: every trigger derived from its own
missing input, execution rows invalidated only by evidence of execution,
authenticity verified against an authority established independently of the
evidence with a reachable positive path, and every enforcement point proven by
its own removal.

Two review rounds still found four defects, three of them the same family. A
cardinality regression tested zero and duplicate paths but never two distinct
valid ones, so the check could be deleted unnoticed; the fix was an audit of
every cardinality assertion in the module, each now with a direct duplicate,
extra, underflow, overflow or removal probe. The path-length constraint was not
enforced at all, accepting a forbidden intermediate under a root carrying
CA:TRUE,pathlen:0. An emitted object was neither artefact its contract names,
and schema validation now runs in production rather than only in a test. The
fourth was mine: my dispatch claimed the rootProject check hook is why the
module executes, which a dry-run comparison disproved - the gate runs gradle
check unqualified, so subprojects already run, and execution is evidenced by the
task count rising to 133 instead.
<!-- SECTION:SUMMARY:END -->
