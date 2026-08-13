---
id: BGOW-001.24
title: Implement isolated synthetic RP access CA
status: Done
assignee: []
created_date: '2026-07-22 09:11'
updated_date: '2026-08-12 19:47'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
  - BGOW-001.22
references:
  - baseline/conformance-profile.md
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - docs/architecture/interfaces.md
  - docs/architecture/security-and-privacy.md
  - docs/components/adp-rp-access-ca.md
  - docs/delivery/quality-gates.md
  - docs/delivery/work-packages.md
  - docs/governance/risks.md
  - docs/integrations/ext-rp-access-ca.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/services.md
modified_files:
  - adapters/rp-access-ca
  - settings.gradle.kts
  - gradle/libs.versions.toml
  - gradle/verification-metadata.xml
parent_task_id: BGOW-001
type: task
ordinal: 24000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-50
Blocking decisions: none

Outcome: implement ADP-RP-ACCESS-CA with exact run-scoped P-256 access leaves, ReaderAuth bindings and CRL publication behind typed key custody.
requirement_ids: SRV-007; SRV-022
contract_ids: CTR-006; CTR-035; CTR-036; CTR-037
acceptance_ids: ACC-003; ACC-004; ACC-005; ACC-020; ACC-040; ACC-047
component_ids: ADP-RP-ACCESS-CA
integration_ids: EXT-RP-ACCESS-CA
risk_ids: R-04; R-08; R-14; R-17
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Issue only exact P-256/SHA-256 run- and RP-bound leaves of at most 30 days with required digitalSignature, EKU, AKI, SKI, CN and distinct online/ReaderAuth key bindings
- [x] #2 Publish signed CRL v2 changes within 15 minutes with nextUpdate at most 24 hours; wrong chain, key, RP, purpose, status or expiry fails closed without per-presentation calls
- [x] #3 The CA private key remains behind the typed key broker, is never delivered to verifier/mobile code and the synthetic root is rejected outside the exact profile/run
- [x] #4 Docker contract tests cover issuance, idempotency, revocation, stale CRL, replay, cross-profile/run and absence of any real CA route or fallback
<!-- AC:END -->

## Authorities and scope, settled before dispatch

**Scope widened by three paths.** `adapters/rp-access-ca` is registered in
`scripts/build/component_registry.py:72` as active with a `GRADLE_LOCK`
expectation, but no first-party module is registered in `settings.gradle.kts`, so
the component cannot build without it. Canon also names Bouncy Castle for this
component's X.509 handling, and BGOW-001.58 made adding a dependency legitimate
through `gradle/libs.versions.toml` and `gradle/verification-metadata.xml`. All
three are declared now rather than discovered mid-attempt, which is the remedy
BGOW-001.02 recorded and which four earlier tasks each had to learn.

**The authorities that determine the answers**, so the implementation conforms
rather than invents:

- `docs/architecture/implementation-technology-stack.md:1733` — ADP-RP-ACCESS-CA
  is a Kotlin EST/CMP/ACME/REST adapter with **Bouncy Castle/EU DSS X.509
  handling**. Whether canon pins a version is a separate question the attempt
  must answer by citation rather than assumption.
- `docs/components/ops-keys.md:228` — the `rp-access-ca` domain and token, key
  `CA-31`, **one non-rotating run root** whose template-specific validity runs
  through maximum leaf and CRL verification expiry and never later than
  teardown+31 days or a maximum of 61 days, with every RP leaf and all issuance
  capped by teardown and root. Revocation revokes leaf or CA and publishes a CRL;
  loss recreates RP fixtures and leaves under a reseeded new-run domain.
- `docs/components/ops-keys.md:229` — proximity ReaderAuth uses a **distinct
  device-local leaf key outside OPS-KEYS**, which is what criterion 1's "distinct
  online/ReaderAuth key bindings" refers to.
- `docs/components/ops-keys.md:300` — `ROOT_RP_ACCESS_CA_CERTIFICATE` and
  `STATUS_RP_ACCESS_CRL` are the named artefacts.
- X.509 and CRL v2 structure is fixed by RFC 5280, not by this task. Field
  presence, encoding and validation follow that grammar; a string check over a
  certificate is not a parser.

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 8
Worker branch: codex/bgow-001-24-attempt-8
Verification commands: make provision-jvm-dependencies && ./scripts/build/run-target.sh verify && git diff --check
<!-- SECTION:NOTES:END -->

## Faults from review 1

**1. BLOCKING — the conformance oracle is self-referential.** `RpAccessCaTest.kt:359`
uses the implementation's own `READER_AUTH_EKU_OID` as the expected value, and the
four-step helper at `:169` trusts the implementation's `ValidationFinding`. Review
changed the implementation OID from canonical `1.0.18013.5.1.6` to invalid
`1.2.3.4.5` **and the complete sealed `run-target.sh verify` still passed**,
including every RP-access-CA test.

This is the answer-channel defect, twenty-fourth occurrence, and it happened in a
dispatch that named RFC 5280 and warned about exactly this. Naming the authority
is necessary and not sufficient. The rule that follows: **the oracle must not
import from the implementation.** Every canonical literal a test asserts must be
read at test time from `docs/`, `baseline/` or the RFC-defined structure, and
refusal must be observed as parser behaviour rather than as an enum value the
implementation defines.

**2. BLOCKING — RP projection, purpose and channel are not certificate-bound.**
`RpAccessCa.kt:582` trusts unsigned `AccessCertificateReference` fields and
caller-supplied expectations at `:592`, and `leafKeyId` is never checked. Review
issued an online leaf, relabelled its reference to another service, instance,
use, policy and attribute set and to `PROXIMITY_READER_AUTH`, gave it a
device-local-looking key ID and supplied the online SPKI as expected — PKIX
accepted the chain and the validator returned valid. That defeats both exact RP
binding and the distinct online/ReaderAuth binding. These values must live in the
certificate — subject DN or a critical extension — so the check reads parsed DER.

**3. BLOCKING — cross-run roots are accepted.** `RpAccessCa.kt:635` validates
cryptographic shape but not the root's profile, run or lifetime identity. A root
for `run-999…` signed a leaf claiming `run-000…`, and installing that root as the
expected root produced a valid result. Criterion 3 requires the synthetic root to
be rejected outside the exact profile and run.

**4. BLOCKING — overlong issuance is truncated, not refused.**
`RpAccessCa.kt:280` silently caps a request for `notBefore + 30 days + 1 second`
and returns a parser-valid certificate. The boundary requires refusal.

**5. BLOCKING, but not this task's to fix — the key broker authorises on
self-asserted identity.** `infra/key-management` `Broker.kt:106` accepts any
SPIFFE ID under the test prefix when the run and owner strings match, so
`spiffe://bg-open-wallet.test/untrusted-caller` with a self-declared owner of
`ADP-RP-ACCESS-CA` wielded the CA key to create and self-verify a root. Raw
private-key bytes were not exportable, but unauthorised signing was not refused.
That path belongs to BGOW-001.22 and affects every component using the broker, so
it is owned separately by BGOW-001.63.

**Also noted.** Canon names Bouncy Castle but fixes no version; the candidate
pins **1.84** while its report stated 1.83. The provisioned JARs match their
`verification-metadata.xml` digests. Gates, scope, modes and the real-CA absence
all passed: no HTTP client, network dependency, egress constructor or
verification-path lookup exists, and a supplied URI returns
`REAL_CA_ROUTE_ABSENT`.

## Faults from review 2

Review 2 of candidate `bc0b69bf` cleared all four faults above and passed both
gates. Independent corruption of the implementation's EKU OID, access-profile ID,
channel binding and 30-day bound each broke the baseline-backed suite; RP
relabelling one field at a time was refused, including with the RP ID held
constant and with a critical extension disagreeing with the subject DN;
cross-run, overlong, metadata-less and non-critical-metadata roots were refused;
exactly 30 days was accepted and 30 days plus one second refused without
truncation; Bouncy Castle 1.84 and all 67 provisioned artefacts matched their
verification metadata. One new fault blocks integration.

**1. BLOCKING — untrusted extensions are decoded before trust is established.**
`RpAccessCa.kt:588` calls `rootBinding(presentedRoot)` and `:589` calls
`leafBinding(leaf)` before the root pin at `:591` and before PKIX path validation
at `:595`. Two consequences were demonstrated against the genuine `run-000…`
root. A foreign self-signed `run-999…` root with no metadata returns
`WRONG_ROOT_PROFILE` from `:588`, so the caller is told its profile is wrong when
the real defect is that the root is not the pinned one. A foreign root that does
carry the private OID reaches attacker-controlled ASN.1 decoding at `:725`–`:735`
while it is still untrusted input.

Validation must establish trust before it interprets anything the presenter
supplied: pin the root, verify the chain, and only then decode and check the
binding extensions. `WRONG_ROOT` must be the finding for a root that is not the
pinned root, whatever its extensions contain or fail to contain. Negative tests
whose expected finding changes under the corrected order must be updated to the
order the code now enforces rather than the order it happened to have.

## Faults from review 3

Review 3 of candidate `3396cc79` confirmed the trust-order fix by independent
enumeration: every value the validator reads from presenter-supplied leaf, root
and CRL bytes was traced against the pin and the signature that make those bytes
trustworthy, and none is interpreted early. A signature-broken leaf with a still
decodable binding returned `WRONG_CHAIN`; a foreign-signed CRL carrying the target
serial returned `WRONG_CRL_SIGNATURE`; a pinned-root-signed CRL naming a foreign
issuer returned `WRONG_CRL_PROFILE`, never `REVOKED`. Every property review 2
cleared was re-derived and still holds, and both gates pass. Two faults block.

**1. BLOCKING — a CA certificate is accepted as an access leaf.**
`RpAccessCa.kt:609` enforces the leaf's signature algorithm, curve, validity, key
usage, EKU, AKI, SKI, distribution point and CN, but never its Basic Constraints.
A root-signed leaf correct in every other respect, with only the critical Basic
Constraints extension set to `CA=true`, parsed as `basicConstraints=2147483647`
and validated as valid; a variant with the extension absent was also accepted.
PKIX path validation does not reject an end-entity asserting `CA=true`, so
nothing else catches it.

Canon states the field. `baseline/test-profiles/onboarding-synthetic-v1.yaml:4416`
gives `leaf_basic_constraints: CA_FALSE` inside
`trust_projection_payload.direct_p256_certificate_profile`, whose trust domains
include `RP_ACCESS` at `:4387` and `:4499`. `CA_FALSE` requires the extension
present and asserting false, so an absent extension is refused as well as
`CA=true`. Canon does not state its criticality, so do not invent one.

This is the second consecutive review to end on a single unchecked field of a
profile canon states in full, so fix the class rather than the instance.
Enumerate every key under `direct_p256_certificate_profile` and under
`rp_access_certificate` at `:4633`, and record for each where it is enforced or
why it does not apply to this component. Close every gap the enumeration finds.
`certificate_serial: POSITIVE_128_BIT_OS_CSPRNG_X509_INTEGER` is one to look at:
issuance produces it correctly, but validation only compares the serial to the
reference and never checks its width.

**2. BLOCKING — five control-matrix rows cite anchors that substantiate nothing.**
`control-matrix.tsv` rows 2, 3 and 11 cite
`docs/requirements/acceptance-criteria.md:22`, which is the Markdown table
separator `| --- | --- | --- |`; rows 9 and 15 cite
`docs/components/adp-rp-access-ca.md:31`, which is blank. An anchor must name the
line that states the control. Re-check every row rather than only these five.

## Faults from review 4

Review 4 of candidate `c5d6e37e` confirmed the Basic Constraints fix, both
interpretive readings, the key-set closure tests, all 17 corrected anchors, the
trust order, the CRL ordering and every prior mutation control, and both gates.
Six faults block. The first two are canon conflicts; the next three are proofs
that do not own what they claim; the last names the common cause.

**1. BLOCKING — the canonical profile name is rejected.** `RpAccessCa.kt:53`
defines `ACCESS_PROFILE = "synthetic-rp-access-ca-v1"` and `:642` requires the
leaf's signed binding to carry it. Canon names this profile
`SYNTHETIC_WRP_ACCESS_P256` at
`baseline/test-profiles/onboarding-synthetic-v1.yaml:4634`, and uses that same
identifier at `:2156`, `:4073` and `:4113`. A correctly root-signed leaf
differing only by carrying the canonical name returned `WRONG_RP`. An invented
literal where canon states one is the defect BGOW-001.61 was created to fix in
CTR-001; do not repeat it here.

**2. BLOCKING — the exact key-history row is not enforced.** Canon requires
`logical_key_version_purpose_binding: EXACT_TRUST_DOMAIN_AND_KEY_HISTORY_ROW` at
`baseline/test-profiles/onboarding-synthetic-v1.yaml:4426`. `RpAccessCa.kt:837`
accepts any `leafKeyId` beginning `verifier-request-signer.`, so a validly signed
leaf and matching reference using `verifier-request-signer.fabricated-history-row`
validated as `valid=true`. The binding must be to the exact key version the typed
broker returned for that signature, not to a prefix. This is observable through
the validator's own `leafKeyId` input and cannot be marked non-applicable.

**3. BLOCKING — serial positivity is not owned.** The enforcement exists at
`RpAccessCa.kt:794`, but `RpAccessCaTest.kt:710` covers only an over-128-bit
positive serial. Removing only the `signum() > 0` clause left the entire suite
green. Zero and negative serials are in fact refused, so the behaviour is right
and the proof is missing.

**4. BLOCKING — issuer `notAfter` capping is not owned.** The enforcement exists
at `RpAccessCa.kt:616`, but `RpAccessCaTest.kt:717` exercises only environment
teardown. Replacing `minOf(signedRoot.teardown, presentedRoot.notAfter)` with
`signedRoot.teardown` left the focused test passing.

**5. BLOCKING — the 30-day control regressed into a masked test.** Changing the
bound at `RpAccessCa.kt:68` from 30 to 31 days left the entire suite green,
because the short teardown horizon in the cited fixtures makes the overlong cases
fail for teardown instead of the 30-day rule. Reviews 2 and 3 both confirmed this
control; attempt 4's own new cap masked it. Every clause needs a fixture in which
it is the only thing that can refuse.

**6. BLOCKING — the enumeration asserts key names, not canonical values.**
`RpAccessCaTest.kt:638` asserts that the canonical key sets match and nothing
more, which is why faults 1 and 2 survived an enumeration that claimed to cover
them. `status_publish_max_interval_minutes` is likewise misclassified as
non-applicable while `RpAccessCa.kt:323` and `RpAccessCaTest.kt:891` already
exercise publication through `CrlArtifact.publishedAt`. Only `jose_x5c_order` and
`chain_order` are genuinely non-applicable, because the API receives separate
leaf and root values rather than an ordered chain.

For every canonical key, the suite must read its **value** from
`baseline/test-profiles/onboarding-synthetic-v1.yaml` at test time and assert
that the implementation observes that value. A key-name inventory is not an
enforcement audit.

## Faults from review 5

Review 5 of candidate `f9138de7` confirmed both canon fixes with certificates it
generated outside the committed fixtures, confirmed that serial positivity, the
issuer cap and the 30-day bound are now genuinely owned — each mutation turns its
named test red at the four-step assertion — confirmed that `jose_x5c_order` and
`chain_order` are the only non-applicable rows, and confirmed every regression
from reviews 2 to 4 plus both gates. Three faults block. The third was found by
the reviewer mid-run, omitted from its own final report, and is carried here on
independent verification of the source.

**1. BLOCKING — the canonical-value audit is still laundered.**
`RpAccessCaTest.kt:1028` copies `validity_days` and `validity_semantics` straight
from the canon object into the observed map, and `:994` checks serial shape only
on an already-conforming issued leaf. With three simultaneous divergences —
`MAX_LEAF_VALIDITY` 30→31, issuer capping reduced to teardown alone, and serial
validation made unconditional — `auditEveryCanonicalProfileValue` still passed
and printed all three as `enforced`. An audit that cannot fail is not an audit,
and this is the second review to find the same laundering in a new shape.

The requirement is behavioural, not cosmetic. For every canonical key the audit
claims to cover, its observed side must come from a probe that distinguishes
conformance from divergence — a parsed artefact or an accept/refuse outcome —
never from the canon object. Where a value genuinely cannot be probed through
this component's API, the audit must name the test that owns it and that test
must be shown to fail under its own mutation. Prove the audit by running it alone
under those same three simultaneous divergences and requiring it to exit
non-zero.

**2. BLOCKING — a negative CRL number escapes as an exception.**
`RpAccessCa.kt:677` decodes the CRL number through `:851` without catching
semantic decoding failures. A fresh root-signed CRL v2 with correct issuer, AKI,
signature and time bounds but `cRLNumber = ASN1Integer(-1)` verified its
signature and then threw `java.lang.IllegalArgumentException: Invalid CRL number
: not in (0..MAX)` instead of returning an invalid `ValidationResult`. Canon
requires `crl_number_extension: REQUIRED_NONNEGATIVE_INTEGER` at
`baseline/test-profiles/onboarding-synthetic-v1.yaml:4199`. Every presenter-
supplied field must fail as a typed refusal; an escaping exception is not a
refusal. Check the other decoders on the same path for the same shape rather
than only this one.

**3. BLOCKING — a rejected issuance poisons a later legitimate one.**
`RpAccessCa.kt:281` reserves the SPKI-to-channel binding with
`channelBySpki.putIfAbsent(...)` before the horizon check at `:288` that throws
`OUTSIDE_RUN_HORIZON`. An overlong online request is therefore refused while
still reserving its key for the online channel, and a later, otherwise valid
ReaderAuth issuance using that never-issued key is refused as
`CROSS_CHANNEL_KEY_REUSE`. No state may be committed until every validation that
can refuse the request has passed. Audit the whole issuance path for other state
written before the last refusal point, including the replay map and the serial
allocation, and prove that a refused request leaves no observable trace.

## Faults from review 6

Review 6 of candidate `35e82cfc` confirmed that the typed decode boundary yields
distinct findings rather than collapsing them and is not the normal path; that
every issuance refusal path leaves `issuedByRequest`, `issuedBySerial` and
`channelBySpki` unchanged; that concurrent identical requests produce exactly one
certificate and concurrent conflicting ones exactly one `REPLAY_CONFLICT`; that
the audit does fail under the three simultaneous divergences from review 5 and
detects a CRL validity change; and the whole regression surface of reviews 1 to 5
plus both gates. Two faults block.

**1. BLOCKING — manager triage: the audit design is unsound, not merely wrong.**
`RpAccessCaTest.kt:970` passes a conforming `forgedLeaf` into the audit as the
observed artefact. Changing production issuance at `RpAccessCa.kt:403` from
`CA=false` to `CA=true`, and separately changing the issued key usage at `:404`
from `digitalSignature` to `keyEncipherment`, each left
`canonical-value-behavioural-audit` green and still reporting both rows as
enforced.

This is the third consecutive review to find the same laundering in a new shape:
key names only, then canon copied into the observed map, now a fixture standing in
for the production artefact. The common cause is structural. A test that builds
its own observed sample can always be made to pass, which is the answer-channel
defect inside the mechanism built to detect it. Do not attempt a fourth honest
audit.

The acceptance criterion is now mechanical and design-free. **For every canonical
key under `trust_projection_payload.direct_p256_certificate_profile` and under
`rp_access_certificate`, there must be exactly one named test that owns it, and
mutating the production behaviour for that key must make that named test fail.**
Any structure satisfying that is acceptable: an audit whose observed side is the
DER returned by `issue()` and parsed by a real X.509 parser, or a coverage map
that names each key's owning test, or a mixture. What is not acceptable is any
row whose observation the test itself constructs. Prove it by mutating the
production behaviour for **each** key, one at a time, and reporting the exit code
per key. A key whose mutation leaves its named test green is an unowned key.

**2. BLOCKING — revocation commits state before publication succeeds.**
`RpAccessCa.kt:331` inserts the serial into `revoked` before CRL construction and
signing at `:332`. With an injected one-shot signer failure the first `revoke()`
threw; the retry returned the existing CRL number `0`, which does not contain the
certificate, and no further retry can ever publish it because `putIfAbsent`
reports it already revoked. The `check` on the fifteen-minute publication bound
sits after the same mutation and gives a second route to the same wedged state.

Attempt 6 fixed exactly this defect in `issue()` because the previous dispatch
named the issuance path; that scoping was too narrow and this is its consequence.
The rule is general: **no state-mutating method may commit any state until every
fallible step it depends on has succeeded.** Enumerate every method on this
component that writes state, list them in the report, and prove for each that an
injected failure of its fallible work leaves no residue and that a retry then
succeeds.

## Faults from review 7

Review 7 of candidate `157d7db8` confirmed the ownership design works. Mutations
of leaf Basic Constraints, key usage, EKU, CN, AKI, SKI, profile, path, the
30-day bound, serial positivity, the issuer cap, the exact key version, CRL
format, publication and validity, and stale CRLs each failed on a
property-specific assertion. Adding a canonical key to either baseline block and
deleting an ownership row each failed `canonical-key-ownership-map`. The
self-constructed audit is gone. All three state writers survived failure
injection with no residue and succeeded on retry, and no fourth defective writer
exists. Forty-eight concurrent identical requests produced one DER. Both gates
and all 22 anchors pass. Three faults block.

**1. BLOCKING — `root_maximum_validity_days` cannot be owned as written.**
Changing `MAX_ROOT_VALIDITY` at `RpAccessCa.kt:68` from 61 to 62 days leaves the
named owner `root-run-lifetime` green, so the per-key table's claim of exit 1 for
that key is false.

The cause is stronger than a badly chosen fixture. `RpAccessCa.kt:183` and `:743`
compute `minOf(teardown + 31d, runStart + MAX_ROOT_VALIDITY)`, while
`validRootProfile` independently requires `runDuration <= 30 days`. Therefore
`teardown + 31d <= runStart + 61d` always holds and the second term can never
bind. No fixture can make that constant load-bearing, so do not go looking for
one. Either point the ownership row at the `30d + 31d` composition that actually
produces canon's 61 days and mutate a term of that composition, or delete the
unreachable branch. Whichever you choose, the mutation that proves the row must
change observed behaviour.

**2. BLOCKING — byte arrays cross the API boundary without defensive copies.**
Two instances of one defect class, both demonstrated:

`OnlineLeafKeyBinding` at `RpAccessCa.kt:115` clones its input but exposes the
same internal array through `publicKeySpki` at `:125`. A caller took a binding
from the typed broker, kept its original `verifier-request-signer.<version>` ID,
copied an independently generated P-256 SPKI into the returned array, and issued:
the certificate carried the substituted public key while its reference and signed
metadata kept the original broker key-version ID, and validation accepted it
against the substituted key. That defeats the exact key-history binding.

`RpAccessValidator` at `RpAccessCa.kt:559` stores the caller's `expectedRootDer`
directly, and the pin at `:608` reads that mutable reference. Replacing the
array's contents after construction with a different same-length root made a leaf
and CRL from that foreign root validate. The pinned trust root is replaceable
after pinning.

Kotlin's `val` prevents reassignment, not mutation. Every byte array crossing this
component's API — constructor parameters, properties, method arguments and return
values, in both directions — must be defensively copied. Fix the class, not the
two sites: enumerate every such array in the report and prove each with a
post-construction or post-return substitution that must now have no effect.

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement the run-scoped CA API, typed-key operations, leaf/CRL profiles and immutable publication state. Add deterministic fixtures and positive, revocation, wrong-binding, stale, replay, no-phone-home and production-rejection tests under the isolated Docker profile.
<!-- SECTION:PLAN:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 8
Assigned base: 7b73b5ec3a80a579f6c5b1fae8bbaf99e28d8ed3
Candidate commit: 7b635b4f01f6a7bda5d0fa59a83978349c04c7ed
Reviewed candidate: 7b635b4f01f6a7bda5d0fa59a83978349c04c7ed
Review verdict: PASS
Verification result: PASS
Integration commit: 7b635b4f01f6a7bda5d0fa59a83978349c04c7ed
<!-- SECTION:SUMMARY:END -->
