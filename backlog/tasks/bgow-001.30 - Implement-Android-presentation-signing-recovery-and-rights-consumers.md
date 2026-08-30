---
id: BGOW-001.30
title: 'Implement Android presentation, signing, recovery and rights consumers'
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-30 14:20'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.18
  - BGOW-001.29
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/qes.md
  - docs/architecture/security-and-privacy.md
  - docs/components/app-and.md
  - docs/components/app-selfcare.md
  - docs/components/svc-val.md
  - docs/components/svc-verifier.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/wallet.md
modified_files:
  - apps/android-wallet
parent_task_id: BGOW-001
type: task
ordinal: 30000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-20
Blocking decisions: none

Outcome: complete APP-AND client behavior for remote/proximity disclosure, synthetic device signing, history/rights and lost-unit recovery handoffs using local policy caches only.
requirement_ids: WAL-004–WAL-008; WAL-011–WAL-012; WAL-015–WAL-021; WAL-023–WAL-024; WAL-026–WAL-036; DAT-002
contract_ids: CTR-006; CTR-008–CTR-012; CTR-015–CTR-017; CTR-023–CTR-024; CTR-028; CTR-033; CTR-042–CTR-044
acceptance_ids: ACC-003–ACC-010; ACC-013; ACC-017–ACC-018; ACC-023–ACC-025; ACC-027–ACC-032; ACC-034; ACC-036–ACC-038; ACC-042; ACC-045; ACC-048–ACC-051; ACC-060; ACC-063–ACC-064; ACC-066–ACC-068
component_ids: APP-AND
journey_ids: J-03–J-13; J-15–J-17; J-20–J-27
risk_ids: R-01–R-04; R-08; R-11; R-14–R-15; R-17–R-19; R-24
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Authorize and minimize online and QR/BLE disclosure from complete signed local caches with fresh user choice, no presentation-triggered network/telemetry and no hidden/disabled channel route
- [x] #2 Implement mandatory ReaderAuth verification, one-use PoA consumption ordering, boolean-only age disclosure, exact transport termination and privacy-preserving local history
- [x] #3 Implement generated-PDF synthetic PAdES signing client with exactly one manifest lane, fresh authorization, non-exportable handle, final typed validation and no timestamp/QES/legal-effect claim
- [x] #4 Expose only purpose-bound self-care, support and controller-rights handoffs; no central history, returned-data cache, key restore, migration or simultaneous-unit behavior is invented
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Attempt 1 FAILED review on three substantive contract gaps (guards bite a PROXY, not the real property)

Candidate `0b339ec9` has the right structure and every requested mutation reddens, but the reviewer
found the enforced properties are proxies for the real canon contract. Keep the scaffold; fix the
substance.

1. **AC3 is not real PAdES Baseline B-B.** `PadesSigning.kt:138` only checks a `%PDF-` prefix, signs a
   custom digest payload, and appends a `%BGOW-SYNTHETIC-PADES-B-B` comment — NO PDF signature
   dictionary, `ByteRange`, CMS/PKCS#7 SignedData container, or embedded signer certificate. The
   regression only checks for the marker. Fix: produce an actual PAdES B-B artifact (a PDF with an
   incremental-update signature dictionary + `ByteRange`, a CMS SignedData embedding the signer cert
   and the ECDSA-P256/SHA-256 signature over the ByteRange digest), deterministic and in pure
   Kotlin/JDK; assert its real structure (dict, ByteRange covering the doc, CMS parses, cert chains to
   the synthetic CA, signature verifies) — no timestamp/QES/legal-effect claim.
2. **AC4 uses ACCEPTED instead of the canon RECEIVED, and the oracle aliases the impl.** `RightsHandoff.kt`
   has no `RECEIVED` disposition; the "independent" Canon set at test:24 repeats the impl's wrong
   `ACCEPTED`. Baseline `onboarding-synthetic-v1.yaml:7424` requires distinct `HANDED_OFF` and
   `RECEIVED` (HANDED_OFF != RECEIVED). Fix: implement the canon disposition set (incl. RECEIVED),
   read the EXPECTED set INDEPENDENTLY from the baseline yaml (not from the impl), and assert
   HANDED_OFF != RECEIVED != COMPLETED.
3. **AC2 four-key validates labels, not cryptographic binding.** `Presentation.kt:177` accepts four
   caller-provided JKT-shaped strings and checks only textual distinctness; `respond` (:228) never
   binds `readerAuthKeyJkt` to `readerLeafPublicKey` nor validates a credential DeviceAuth
   signature/key, so arbitrary distinct strings pass despite real key reuse (contra WAL-004's four
   distinct CRYPTOGRAPHIC purposes). Fix: derive/verify each JKT as the RFC7638 thumbprint of its
   actual public key, bind `readerAuthKeyJkt` to the verified `readerLeafPublicKey`, validate the
   credential DeviceAuth signature; two purposes SHARING a key (same thumbprint) must redden.

Also correct the over-claiming regression names for PAdES and four-key.

## Attempt 2 PASSED AC1/AC2/AC4 + real CMS; FAILED on one AC3 conformance gap (/M)

Attempt 2 candidate `6ed965c4` fixed all three attempt-1 proxy gaps with REAL substance and the
reviewer confirmed by execution + OpenSSL: AC2 four real P-256 keys bound by RFC7638 thumbprint +
reader-leaf SPKI (pairwise-distinct, ReaderAuth COSE_Sign1 verified, DeviceSignature verified;
key-reuse & bad-sig mutations redden); AC3 CMS is a real detached SignedData (SHA-256, ecdsa-with-
SHA256, embedded cert, signed attrs; OpenSSL "CMS Verification successful"; signature/ByteRange/
message-digest corruptions redden); AC4 canon transport states (QUEUED..RECEIVED..DELETED,
HANDED_OFF!=RECEIVED) + separate CTR-042 dispositions, oracle read from canon not the impl. KEEP all
of it.

### The one BLOCKING gap (AC3) — PDF signature dictionary omits the mandatory PAdES B-B `/M`
ETSI EN 319 142-1 PAdES Baseline B-B requires the Signature Dictionary `/M` CLAIMED signing time
(`D:YYYYMMDDHHmmSSZ`), distinct from a trusted timestamp token. Canon forbids only a TRUSTED timestamp
(`onboarding-synthetic-v1.yaml:5077 NO_TRUSTED_TIMESTAMP`); a claimed `/M` is required and compatible.
The artifact has `signature_M=absent` and the regression does not assert it (false-positive
completeness). Fix: add `/M` (claimed UTC signing time from the INJECTED clock, D: format) to the PDF
signature dictionary; assert its presence + format + that it equals the injected signing time; add a
mutation bar (omitting/altering `/M` reddens). Do NOT add a trusted timestamp token, DSS, or QES.

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Complete Android presentation, signing and recovery/rights domain flows against G2 simulators and signed local-cache contracts. Add offline packet, disclosure, ReaderAuth, transport, rotation, WYSIWYS, failure, accessibility and disabled-feature tests; later WP-60/WP-70/WP-80 tasks replace simulators in end-to-end runs.
<!-- SECTION:PLAN:END -->



## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 4
Worker branch: codex/bgow-001-30-attempt-4
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && make verify-build-foundation && git diff --check
REOPENED (pre-existing FLAKY defect found while integrating BGOW-001.43). Attempt 3 (integrated 80b2262d) passed,
but apps/android-wallet/src/main/kotlin/bg/openwallet/androidwallet/CryptoStructures.kt positiveSerial() draws
`serialOctets` random bytes and guards ONLY the all-zero case, so BigInteger(1,bytes).bitLength() equals the full
octets*8 bits (128 for the 16-octet leaf/CA serials at :147,:180) only ~50% of runs — it needs the top byte >=
0x80. When the top byte is small the serial is < 128 bits and the AC3 "synthetic signing leaf serial is 128-bit"
assertion fails NON-DETERMINISTICALLY; .30 passed at integration by luck, and the flaky failure intermittently
blocks every task gate (shared android crypto; it stopped the .43 gate before B10). Attempt 4 makes the serial
DETERMINISTICALLY exactly octets*8 bits and positive: force the top byte high bit (bytes[0] = bytes[0] or 0x80),
which guarantees bitLength()==octets*8 and BigInteger(1,...) stays positive (the all-zero guard becomes
unnecessary). This preserves >=127 bits of entropy, keeps positivity, and makes AC3 deterministic. Only
apps/android-wallet (CryptoStructures.kt, one function) changes; all other .30 behavior and every AC are retained.

<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 4
Assigned base: a11aee35406aa1aedc4fea956fe5e083f02f6c36
Candidate commit: 368aeee6f9b40b25c17e3695db965dfba97e7241
Reviewed candidate: 368aeee6f9b40b25c17e3695db965dfba97e7241
Review verdict: PASS
Verification result: PASS
Integration commit: 368aeee6f9b40b25c17e3695db965dfba97e7241

This attempt is a serial-width re-fix on top of the accepted attempt-3 implementation (superseded integration
80b2262dfe0e61ff34f66e62cfff078804885e61, base 43b1d48282f650ce142d69fd858df32f2dd6deb6, review PASS). It was
reopened when BGOW-001.43's full-repo sealed gate surfaced a PRE-EXISTING FLAKY defect: CryptoStructures.kt
positiveSerial() drew 16 random bytes and guarded only the all-zero case, so BigInteger(1,bytes).bitLength()==128
held only ~50% of runs, making the AC3 "synthetic signing leaf serial is 128-bit" assertion fail
non-deterministically and intermittently blocking every task gate (shared Android crypto). The fix forces the top
byte's high bit (bytes[0] = bytes[0] or 0x80), giving deterministically 2^127..2^128-1 — always positive,
bitLength always exactly 128 — and makes the all-zero guard unnecessary. The reviewer independently verified all
256 first-octet values plus 1,000,000 OS-CSPRNG samples with zero width or sign failures (edges exactly 2^127 and
2^128-1), confirmed the diff is confined to that one function, and confirmed the CA (:147) and leaf (:180) call
sites are unchanged with valid positive X.509 serials. Full sealed gate green (verify 32m36s / 114 tasks, the
previously-flaky AC3 128-bit regression passed, device-signing and SVC-VAL PAdES leaf-serial checks passed, B10
passed, git diff --check clean). All other attempt-3 behaviour and every AC are retained unchanged.
<!-- SECTION:SUMMARY:END -->
