---
id: BGOW-001.63
title: Bind key-broker authorisation to a verified workload identity
status: Done
assignee: []
created_date: '2026-08-12 19:41'
labels:
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.02
  - BGOW-001.22
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/components/ops-keys.md
  - docs/architecture/security-and-privacy.md
modified_files:
  - infra/key-management
  - adapters/rp-access-ca
parent_task_id: BGOW-001
type: task
ordinal: 63000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-10
Blocking decisions: none

Outcome: make the typed key broker refuse a caller whose workload identity it has not verified, so possession of a key is not granted on the strength of strings the caller supplies.
requirement_ids: OPS-001; SUP-001
acceptance_ids: ACC-020
component_ids: OPS-KEYS
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 The broker authorises a signing request only against a workload identity it has independently verified, and refuses a caller that merely asserts an identity, an owner or a run
- [x] #2 A caller presenting an unrecognised SPIFFE ID under any prefix is refused by name, and so is a recognised identity requesting a key or domain it does not own
- [x] #3 The refusal is proved by the four-step method against a real request path: an authorised caller signs, an unauthorised caller is refused, the same request succeeds when only that authorisation check is disabled, and is refused again on restore
- [x] #4 Every existing broker consumer continues to sign successfully, shown by running their suites rather than by inspection
<!-- AC:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Establish how a workload identity can be verified rather than asserted on the paths the broker actually serves, then make authorisation depend on that verification and on the caller's own ownership of the requested key and domain. Refuse an unrecognised identity and a recognised identity requesting a key it does not own, each by name, and prove both by the four-step method against a real request path. Confirm every existing consumer still signs by running their suites.
<!-- SECTION:PLAN:END -->

## Authorities and scope, settled before dispatch

**Scope widened by one path.** BGOW-001.24 is Done, and its accepted adapter
constructs `WorkloadIdentity("spiffe://bg-open-wallet.test/adp-rp-access-ca",
RUN_ID, "ADP-RP-ACCESS-CA")` itself and hands it to `broker.sign`. Replacing an
asserted record with a verified identity necessarily edits that call site, so
`adapters/rp-access-ca` is declared now rather than discovered mid-attempt.

**The defect.** `infra/key-management/src/main/kotlin/bg/openwallet/infra/keys/Broker.kt`
`identityMatches` accepts any caller whose `spiffeId` merely starts with
`spiffe://bg-open-wallet.test/` and whose `runId` and `serviceOwner` strings match
the key definition. Every field of `WorkloadIdentity` is supplied by the caller,
so possession of a key is granted on the strength of strings the caller writes.
Review 1 of BGOW-001.24 demonstrated it: `spiffe://bg-open-wallet.test/untrusted-caller`
with a self-declared owner of `ADP-RP-ACCESS-CA` wielded the CA key to create and
self-verify a root.

**The authorities that determine the answers**, so the implementation conforms
rather than invents:

- `docs/architecture/implementation-technology-stack.md:1443` — workload identity
  is SPIRE with `java-spiffe`, issuing **short-lived X.509 SVIDs**. The verifiable
  artefact is a certificate, not a string.
- `infra/key-management/catalogue.json` already provisions `spire-upstream-ca`
  with purpose `WORKLOAD_X509_SVID_ISSUANCE`, class `synthetic_ca_p256`, owner
  `OPS-IAM`, domain `workload-identity`, and `docs/components/ops-keys.md:218`
  describes it as the run's workload SVID issuer whose leaves are capped by
  teardown, issuer `notAfter` and their own 24-hour validity. So the broker
  already holds the root against which an SVID chain can be validated.
- `docs/components/ops-keys.md:314` names `ROOT_SPIFFE_WORKLOAD_CA_CERTIFICATE`.
- `docs/components/ops-keys.md:332-346` — the three witness domains share the
  service owner `SVC-WIT` but have **three distinct SPIFFE IDs**, and canon states
  that no key, role, policy, SPIFFE ID, broker namespace or token may be shared
  across them. Authorisation therefore cannot key on `serviceOwner` alone; the
  witness rows are separated only by identity and domain.
- `baseline/test-profiles/onboarding-synthetic-v1.yaml:8899-8925` and `:6428-6429`
  give the exact SPIFFE IDs canon fixes for the transparency log, the three
  witnesses and the two release identities. Canon does not enumerate an ID for
  every owner; where it does not, the attempt must state the derivation rule it
  uses rather than inventing IDs silently.
- SPIFFE requires exactly one URI SAN on an SVID leaf. The identity is read from
  parsed DER, never from a caller-supplied field.

**The oracle rule applies here as it did to BGOW-001.24.** Expected SPIFFE IDs
must be read at test time from `docs/` or `baseline/`, and refusal must be
observed as a real validation outcome rather than an enum the implementation
defines. Prove it by corrupting a canonical SPIFFE ID in the implementation and
requiring the suite to fail.

## Faults from review 1

Review 1 of candidate `db6a564c` confirmed the substance of the fix. Every
malformed certificate shape is refused; the canonical transparency-log, three
witness and two release identities match canon's literals; derived lowercase-owner
rows neither collide with nor contradict them; neither release identity has
catalogue-key access; cross-witness and mismatched-domain requests fail on `sign`,
`mac`, `revoke` and `destroy` alike; every array boundary retains its defensive
copy; mutating the implementation's transparency-log identity fails the suite and
restoring it passes; both consumer suites and both gates are green, with the RP
access CA still enforcing exact key-version binding and root pinning. Two faults
block.

**1. BLOCKING — refusals are unnamed, and the test supplies the name.**
`Broker.kt:150` catches every validation exception and collapses it to `false`,
and `Broker.kt:141` then throws only `IllegalStateException("operation refused")`.
An independent harness observed that single generic message for self-signed,
foreign-root, expired, not-yet-valid, missing URI SAN, two URI SANs, near-miss
identity, CA leaf, over-24-hour lifetime, missing digital-signature usage and
reversed-chain inputs. Only the empty chain kept a specific pre-broker message.

Criterion 2 requires refusal **by name**. What conceals the gap is the test:
`OpsKeysTest.kt:37` defines `expectNamedRefusal(label, …)`, accepts any
`IllegalArgumentException` or `IllegalStateException`, and prints
`PROOF refused by name: $label` using the **caller's own label**. Every
"refused by name" line in the attempt's report was the test naming the refusal,
never the broker. That is the answer-channel defect once more, here manufacturing
the exact evidence the criterion asks for.

The broker must return a distinct, typed reason per cause, the tests must assert
the broker's own reason rather than a label they pass in, and a helper that
prints a caller-supplied string as proof must not exist.

**2. BLOCKING — the four-step authorisation proof is absent.**
`OpsKeysTest.kt:525` shows one authorised request and several refusals, but
nothing performs the disable step, and no equivalent exists elsewhere. Criterion 3
requires all four: authorised success, unauthorised refusal, the identical
unauthorised request succeeding when **only** the authorisation check is
disabled, and refusal again on restore. A mutation run in scratch does not
satisfy it — the proof must be committed and repeatable, which is why BGOW-001.24
carries independently disableable enforcement flags. Add the equivalent here and
prove all four steps in a committed test.

**Preserve, do not "fix".** Review 1 examined issuer-capability confinement and
found that the fixture's provisioning API returns a reusable `WorkloadSvidIssuer`
able to mint any identity. That is the intended trusted-setup capability for a
synthetic run and is not a fault, but it must stay on the setup side and must
never become reachable from an application-caller path.

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 2
Worker branch: codex/bgow-001-63-attempt-2
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 2
Assigned base: e31570d02b1c73386a330d928aba2e2682aed2c9
Candidate commit: c95f5ba984465b55da0b8a7647c9323e14707b51
Reviewed candidate: c95f5ba984465b55da0b8a7647c9323e14707b51
Review verdict: PASS
Verification result: PASS
Integration commit: c95f5ba984465b55da0b8a7647c9323e14707b51
<!-- SECTION:SUMMARY:END -->
