---
id: BGOW-001.04
title: 'Implement release artifacts, SBOM, provenance and manifest tooling'
status: To Do
assignee: []
created_date: '2026-07-22 08:57'
updated_date: '2026-07-27 19:07'
labels:
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.02
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/architecture/capabilities.md
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/release-profiles.md
  - docs/components/ops-keys.md
  - docs/components/ops-platform.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-017.md
  - docs/governance/risks.md
  - docs/integrations/ext-distribution.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
modified_files:
  - infra/platform/release
  - scripts/release
  - .github/workflows/supply-chain.yml
parent_task_id: BGOW-001
type: task
ordinal: 5000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: implement exact artifact-set, OCI/mobile admission, complete dependency/licence/vulnerability evidence, CycloneDX, provenance, signing, release-manifest chain, trust-capsule, heartbeat, kill, rollback and content-addressed closure mechanics.
requirement_ids: GOV-001; SEC-001; SUP-001; OPS-001
acceptance_ids: ACC-012; ACC-014; ACC-026; ACC-035; ACC-036; ACC-043
contract_ids: CTR-013; CTR-014; CTR-021; CTR-036; CTR-038
capability_ids: CAP-001; CAP-052; CAP-055
journey_ids: J-10
risk_ids: R-03; R-04; R-10; R-12; R-17; R-21
delivery_gate_ids: DOR-009; DOD-004–DOD-006; DOD-010
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [ ] #1 Tooling enforces the exact 21-row/20-family artifact set, platform identity/version rules, one supported OCI manifest shape and Android/iOS byte-level safety constraints
- [ ] #2 Producer can generate source-commit-bound external content-addressed release bytes, acyclic raw Android apksigner report to DSSE result to native-evidence bindings and exact iOS qualification-result bindings after candidate C without adding self-referential bytes to Git tree C
- [ ] #3 Release tooling implements channel-aware closure publication: exact physical iOS IPA bytes are encrypted per object and served only by the protected runner/reviewer SPIFFE mTLS path with matching run/digest/purpose, while public object/history paths return constant not-found and retain only digest/SBOM/provenance/redacted evidence. Tooling also enforces unlinkable public Apple approval refs, protected mapping digest/180-day expiry, access audit, no cache/temp/backup/export/hold and bounded delete+crypto-erasure.
- [ ] #4 ORT with local ScanCode and OSV produces complete dependency/licence/NOTICE/CycloneDX evidence offline. Implement the exact three-row vulnerability-feed bundle: OSV all.zip validates every JSON against pinned ossf/osv-schema v1.8.0 commit b4f3e11785fd0e13636bcff3884766866d6dc8c6 validation/schema.json bytes SHA-256 c57d4dbbed4351e44b70c9dc959d4234e3806a7100bdec24fabeb0aaf74a8531; Trivy DB and Java DB enforce the literal schema-2 OCI artifact/config and one feed-specific layer descriptor plus safe metadata.json/trivy.db or trivy-java.db archive. Trusted fetched/generated proofs, at-most-15-minute acquisition, per-row freshness, content-addressed schema/config/layer closure and no scan network are mandatory. Trivy denylist/rebuild/review/preactivation and PENDING schema are executable with non-release fixtures only.
- [ ] #5 DSSE/in-toto tooling enforces the six-field release identity including candidate_cut_record_digest, chain/transparency/rollback and two ordered {uri,digest} provenance descriptors. Implement canonicalizer/validator/negative fixtures for the external post-C candidate-cut record and proof, the seven-owner/seven-schema/common-component-schema/all-38-manifest/native index, and remote byte validation. Publish/reverify every Trivy image/preactivation/rebuild/diff/review/feed/OSV-schema/time-proof/signature object and the complete authoritative MobSF image/static-input plus per-scan request/result/redaction/time-proof closure with protected physical-IPA routing; do not emit the final index or activate Trivy.
- [ ] #6 Mobile assessment validators require normalized_result.static_assessment_tool to equal the byte-identical authoritative MobSF row in both accepted platform qualification and toolchains locks and normalized_result.outcome to equal PASS; wrong tool bytes or non-PASS rejects before DSSE qualification/native evidence publication.
- [ ] #7 Every manifest sequence binds one pre-signature immutable content-addressed RFC 8785 JCS trust capsule of at most 1 MiB in both the manifest and the transparency bundle, containing only the exact bootstrap JWS, the external caller-pinned bootstrap-signer SPKI digest, the initial projection, the required-head sequence, digest and compact JWS, the release key identifiers and created_at; intervening trust projections are separate immutable content-addressed compact-JWS objects of at most 262,144 bytes fetched backward by previous_digest and verified forward from sequence zero, and missing, gapped, forked, key-invalid or time-invalid history rejects
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [ ] #1 Declared verification commands pass
- [ ] #2 Independent review passes for the exact candidate commit
- [ ] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement canonical artifact/SBOM/provenance/manifest/trust/transparency serializers and validators. Materialize the Trivy owner-lock PENDING variant and official three-feed bundle with pinned OSV schema, literal Trivy DB/Java DB OCI descriptors and safe extraction; add full content-addressed closure traversal. Implement six-field successor/rollback logic and the post-C candidate-cut-record canonicalizer/schema fixtures without producing a real record. Validate the five-kind 53+N implementation-lock index mechanics and complete .02 MobSF image/static/request/result/redaction/time-proof replay closure, including protected physical-IPA routing. Add acyclic mobile result/native-evidence and adversarial source/freshness/state/path/remote vectors; .44 alone activates Trivy/emits the final index and .45 alone produces the real cut record.
<!-- SECTION:PLAN:END -->
