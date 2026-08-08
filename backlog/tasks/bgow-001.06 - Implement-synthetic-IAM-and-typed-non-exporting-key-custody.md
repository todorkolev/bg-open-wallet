---
id: BGOW-001.06
title: 'Implement synthetic IAM, workload identity and privileged governance'
status: Done
assignee:
  - '@codex-worker'
created_date: '2026-07-22 08:59'
updated_date: '2026-08-08 07:25'
labels:
  - feature
  - implementation
  - security
milestone: m-0
dependencies:
  - BGOW-001.03
  - BGOW-001.05
references:
  - baseline/test-profiles/onboarding-synthetic-v1.yaml
  - baseline/versions.lock
  - docs/architecture/implementation-technology-stack.md
  - docs/architecture/interfaces.md
  - docs/architecture/journeys.md
  - docs/architecture/security-and-privacy.md
  - docs/components/ops-iam.md
  - docs/delivery/operations.md
  - docs/delivery/work-packages.md
  - docs/governance/decisions/DEC-009.md
  - docs/governance/decisions/DEC-029.md
  - docs/governance/risks.md
  - docs/requirements/acceptance-criteria.md
  - docs/requirements/cross-cutting.md
  - docs/requirements/services.md
modified_files:
  - infra/iam
parent_task_id: BGOW-001
type: task
ordinal: 7000
---

## Description

<!-- SECTION:DESCRIPTION:BEGIN -->
Work package: WP-90
Blocking decisions: none

Outcome: deliver OPS-IAM for synthetic human and workload identity, mutually exclusive roles, two-distinct-role privileged approval and run-scoped SPIFFE mTLS admission.
requirement_ids: SEC-001; OPS-001; SRV-029; SRV-030
control_ids: SEC-001-C02; OPS-001-C02; SRV-030-C01–C02
acceptance_ids: ACC-015; ACC-033; ACC-035; ACC-038; ACC-040; ACC-043; ACC-055; ACC-058; ACC-063; ACC-068
contract_ids: CTR-024; CTR-035
component_ids: OPS-IAM
journey_ids: J-21; J-22
risk_ids: R-08; R-09; R-16; R-18; R-22; R-29
<!-- SECTION:DESCRIPTION:END -->

## Acceptance Criteria
<!-- AC:BEGIN -->
- [x] #1 Four distinct human roles, three mutually exclusive witness roles, no superadmin and two distinct-role approval are enforced with immutable audit and expiry
- [x] #2 SPIRE workload-identity policy and typed upstream-signing contract enforce scoped mTLS SVIDs of at most 24 hours and reject wrong workload, role, audience, profile or run; before OPS-KEYS exists they are exercised only in a non-deployable G2 fixture contract lane and fail closed for active admission
- [x] #3 Keycloak, SPIRE and Guacamole definitions pass bounded policy and component-contract tests only inside a non-deployable G2 harness; each definition binds the exact canonical pin where canon states one and records the pin as unresolved where canon does not, refusing a fabricated version rather than asserting it, because baseline/versions.lock marks iam-secrets-and-keys exact_pin_status PENDING and pins only Keycloak 26.6.2 with generated broker/material fixtures; fixture keys, file/JWK/JKS fallback, composed-runtime READY claims, production admission and external identity fallback are prohibited, and every key-dependent service fails closed without the real OPS-KEYS broker
- [x] #4 Every privileged operation begins with PAM authentication and a narrowly scoped approval confirmed by a secondary approver, break-glass use is bounded by an expiry and receives a mandatory retrospective review, and immutable audit evidence binds each action to its exact change; a privileged operation without PAM authentication, an approval that is not narrowly scoped or lacks its secondary approver, break-glass without an expiry or left unreviewed, or an action whose evidence is absent or mutable fails
<!-- AC:END -->

## Definition of Done
<!-- DOD:BEGIN -->
- [x] #1 Declared verification commands pass
- [x] #2 Independent review passes for the exact candidate commit
- [x] #3 Accepted commit is integrated and recorded
<!-- DOD:END -->

## Implementation Plan

<!-- SECTION:PLAN:BEGIN -->
Implement pinned Keycloak, SPIRE and Guacamole component definitions, human/workload identity schemas, typed key-operation interfaces and policy enforcement. Exercise them only through an isolated non-deployable G2 broker/material fixture harness before OPS-KEYS exists; label every fixture non-admissible, expose no runtime fallback and assert fail-closed behavior without the real broker. Add mutual-exclusion, maker/checker, expiry, workload-audience and cross-profile/run negative suites; leave actual realm signing, SPIRE upstream CA/bootstrap credential, composed-runtime readiness and active mTLS startup to BGOW-001.22 and BGOW-001.09.

## Two canon gaps in the privileged-operation criterion

Criterion 4 was widened from journey J-22 during the journey-coverage sweep, and
extraction found two of its clauses unsupported by canon. Both are narrowed out
rather than implemented on assumption, and recorded here so a later reader can
see the choice was made rather than overlooked.

**An ordinary scoped approval is not said to expire.** J-22 requires the approval
to be narrowly scoped and confirmed by a secondary approver, and says only that
break-glass has an expiry; the privileged-operation flow states "four-eyes or
expiring break-glass" as alternatives. Minimal canonical addition that would
close it: "A scoped approval carries an explicit expiry and an operation
performed after that expiry rejects."

**The retrospective reviewer is not required to be a distinct role.** J-22
mandates retrospective review of break-glass use but does not say who performs
it; its secondary approver belongs to the ordinary approval sequence, which the
flow treats as the alternative to break-glass. Minimal canonical addition:
"Retrospective break-glass review is performed by a role distinct from the
break-glass actor, and a review recorded by that actor does not discharge it."

Nothing in criterion 4 is gated out of the active profile. ACC-058 and
SRV-030-C05 exclude production zones and endpoints, HA/DR, SLO/RTO/RPO and
sovereignty claims and managed-provider failover, and forbid a production
readiness verdict from synthetic fixtures. PAM authentication, scoped and
four-eyes approval, break-glass expiry and retrospective review, immutable audit
evidence and their negative tests all survive that exclusion and are owed here.
## Pinned obligation counts

The previous task closed only when its obligations became ledger data rather
than prose, after eleven attempts spent rediscovering that. These counts are
pinned before implementation begins, not after.

They were produced by four passes and the order matters: an extraction, an
independent verification that found the range set both too narrow and too broad,
a delta extraction for the passages the first pass missed, and a consolidation
that recounted everything and deduplicated across ranges. The verification is
why this is not the first pass's answer — it found one range collapsed, two
subranges belonging to other tasks, and seven governing passages omitted
entirely. A thirteenth range was added afterwards because the consolidation
reported criterion 4 unsupported, which was true of its ranges and false of
canon: `journeys.md` J-22 and `ACC-058` carry it and neither had been read.

| Range | Canon | Subject | Conditions |
|---:|---|---|---:|
| 1 | CONF 18–23, 48–60; ONB 24–35 | synthetic and admission boundary | 28 |
| 2 | ONB 7424–7457 | human and witness roles, superadmin, two-role approval | 35 |
| 3 | ONB 137–138, 4397–4401, 4517–4523 | SPIFFE workload identity and upstream routing | 22 |
| 4 | ONB 7459–7517 | typed key custody, broker boundary, maker/checker | 147 |
| 5 | ONB 5349–5351, 6818–6820, 9420–9427, 9531–9533 | component manifest and contract readiness | 28 |
| 6 | cross-cutting 19–21; services 34, 51 | cross-cutting controls and service obligations | 50 |
| 7 | ONB 8357–8361, 8623–8627 | spire-upstream-ca purpose, class, ownership and CA_SIGN binding | 9 |
| 8 | ONB 8889–8892 | fixture signature state and the fixture-key activation prohibition | 7 |
| 9 | ONB 8899–8928 | transparency and witness workload identities and domain separation | 55 |
| 10 | ACC-038; SRV-019 | synthetic test-key admission and the three witness domains | 46 |
| 11 | ONB 5101, 5111–5116, 5129–5135 | witness domains, signers and the 2-of-3 policy | 2 |
| 12 | CONF 165, 169, 174, 177, 179 | key binding, witness separation, broker-only SPIRE, fixed-seed limits | 49 |
| 13 | journeys J-22; ACC-058; SRV-030-C03–C04 | privileged operation, PAM, break-glass and immutable audit | 32 |

Total pinned: **510 conditions**.

Two corrections were made after the first implementation attempt attacked this
artefact rather than accommodating it, which is what pinning is for.

**Range 4 is 147, not 137.** Reaching 137 requires collapsing ten independently
falsifiable observations, contrary to the no-merge rule: read and sign at ONB
7488, the six separately forbidden edge operations there, auto-unseal and
wrapping at ONB 7489, and the scope, length, entropy source and creation time of
the seal PIN at ONB 7490. Each can fail alone — read can exist without sign, any
single forbidden operation can be enabled by itself. The consolidation had named
this range as its own likeliest error and it was right.

**Range 6 cited two invalid sources.** `ACC-080` does not exist; canon has
seventy acceptance criteria and ends at ACC-070. `ACC-055` was cited as a source
while this same section lists it among the identifiers with no nexus to this
task, owned by BGOW-001.43. Neither contributed a condition, so the count is
unchanged at 50 and only the citation is corrected — but a fabricated citation
in ledger data is a defect whether or not it changed a number.

Every one is a concrete observation. The extraction proposed no summary boolean
anywhere, because a contract of caller-supplied assertions let a caller mask
real failures for four consecutive attempts on the previous task.

**Validity is decided outside this project.** Requiring an external format was
evaded by keeping the judgement internal: the candidate accepted a Keycloak
realm and then applied its own whitelist of permitted fields, rejecting clients,
protocol mappers, authentication flows, required actions, components and
admin-event configuration that a real `RealmRepresentation` carries. Controlling
what the format may contain controls what can be observed, which is the answer
channel in negative form.

So an artefact must be checkable by something outside this project — the
format's published schema, a real parser, a real cryptographic verification, or
the tool that consumes it — and the checker may read only paths that the
format's own specification defines. A JWKS key must be an actual point on its
named curve, not a value of the right type. A Compose file must declare the
components the profile requires and be accepted by `docker compose config`. An
append-only log must chain such that rewriting it and recomputing the hashes is
detectable. No project-authored allowlist decides what a format may hold.

**An artefact is a file in an externally defined format, parsed by a parser for
that format.** Seven candidates have relocated the expected side rather than
removed it: the condition's identifier spelling, the canon phrase, literals
beside the predicate, a pre-computed `observations` block, and finally top-level
JSON keys named after the conditions themselves. Every rule naming where the
answer may not sit was satisfied by moving it, because as long as this project
chooses the field names, there is always somewhere for the writer to put an
answer the reader knows to find.

The degree of freedom is the field names, so the fix removes them. An artefact
must be a genuine artefact of a real format — a Keycloak realm export, a
docker-compose file, a SPIRE registration entry, an X.509 certificate, a
JSON-Lines audit log — and the observation must be obtained by navigating that
format's own structure with a parser for it. A Keycloak realm has
`roles.realm[].name`; it has nowhere to record that superadmin is prohibited.
That is the point: the format decides what can be said, so a conclusion cannot
be stated, only computed. No artefact may contain a property whose name matches
a condition identifier or is derived from its tokens, and a check must fail
naming any that does.

The fixture SVID already worked this way, decoded from PEM bytes, and it is the
one observation no review has faulted.

**Where a fact has no format-defined artefact at this gate, it is deferred by
name**, with the artefact and the owning task recorded. That is the honest
consequence of this rule and is expected to move conditions back into the
deferral list. A deferral with a named owner and a named artefact is worth more
than an observation of a file we invented to be observed.

**An artefact contains substance only. There is no answer field.** Five
candidates have now put the expected side somewhere other than the artefact
under test, and the fifth did it by writing both the substance and a
pre-computed `observations` block into the same file, then reading the block. A
review added a real `superadmin` role to the Keycloak realm while leaving
`observations.superadmin_prohibited` empty, and the check passed. Mutating an
answer field changes the verdict, but that only proves the checker reads its own
answers.

So the materialised artefact carries the realm, the Compose file, the
registration entries, the approval and audit records — and nothing else. Every
observation is derived by the checker parsing that substance. With no answer
field there is nothing to read but the content, and the defect class is closed by
construction rather than guarded against.

**A parser may not return a value the bytes do not contain.** One parser read
whether a service name appeared and then returned a hard-coded address absent
from the file, matched against the same address hard-coded in the registry. If a
fact is not in the artefact, the observation is missing, not invented.

**A deferral is valid only when no artefact this lane can write would settle the
condition.** Deferral is not the easier path for a condition that is merely
awkward. Review found IAM threat obligations deferred to an already-completed
task, audit obligations deferred while this lane writes audit records, and
four-eyes, PAM and superadmin controls deferred while this fixture already
observes them. Each deferral names the artefact that would be required and the
task that will produce it, and a condition observable from any file this lane
emits is not deferrable.

**An observation is parsed from an artefact the lane materialises.** This gate
runs before OPS-KEYS exists and before anything is deployed, so there is no
running system to observe, and four candidates have each produced a different
simulacrum in its place: the condition's identifier text, the canon phrase, and
literals stored beside the predicate and handed straight back to it. Each
satisfied the letter of "observe the system" and observed nothing.

The mechanism this gate does have is the one AC#3 names: task-local
non-deployable fixtures. An observation is obtained by parsing a file the lane
writes — a rendered Compose or realm configuration, a generated fixture SVID, an
approval record, an audit line, a mounted file's mode. The positive and negative
cases of a condition differ by **the bytes of that artefact**, not by a literal
passed to the predicate. If a condition's positive and negative cases can be
produced without changing any file the lane emits, the condition observes
nothing and must be reported rather than implemented.

**What cannot be materialised here is deferred by name, not simulated.** Some
pinned conditions describe artefacts a later task produces — real broker
operations, real SVIDs from the SPIRE upstream CA, real composed-runtime
readiness. Those are recorded with the task that will own the observation, in
the same way BGOW-001.05 recorded TLS 68 for BGOW-001.36 and bootstrap 9B for
BGOW-001.50, and they are neither implemented against an invented artefact nor
quietly dropped. A deferred condition still counts; what changes is that its
proof is owed elsewhere and said so.

**Three things, and the phrase is never the expected value.** A condition has a
canon phrase, an observation and a predicate, and confusing any two of them
produces a proof of nothing.

The *phrase* states the property that must hold. It is recorded with its file
and line so a reader can check the predicate against canon, and so a check can
fail for any condition lacking one. It is documentation of why the predicate is
what it is.

The *observation* is a value the running system produces — an encoded TTL, an
algorithm identifier, the set of methods a route answers, the mode of a mounted
file. It is never the canon text. If satisfying a condition requires feeding
specification bytes back as evidence, the condition observes the specification
rather than the system, and the whole apparatus proves that canon equals canon.

The *predicate* encodes the phrase's property and applies it to the observation.

This has now failed twice in different costumes: first predicates generated from
the condition's identifier spelling, then predicates comparing a field to the
entire prose or YAML block the phrase was cut from. Both are the same defect —
the expected side taken from something other than the artefact under test.

**Where canon is prose, model the fact rather than matching the text.** Much of
this task's canon is requirement-table prose, not scalar YAML. A prose sentence
stating that privileged actions are four-eyes and tamper-evident is not observed
by comparing a field to that sentence; it is observed by whether an action
carries two distinct approver identities and an append-only audit record. Model
what the prose requires as a structured observation, and record the phrase
beside it.

**Every condition carries its canon phrase as data.** A predicate generated from the condition's own
identifier checks whether an input matches a name the implementation chose, not
whether it matches canon — so uppercase restatements pass while real canonical
observations fail, and a full proof over every condition can be structurally
sound and semantically empty at the same time. Each registry entry therefore
carries the exact canon phrase and its file and line, and a check verifies that
every entry has one. Nothing anchors a predicate to canon except the phrase
itself.

**A check with no negative proof is not a check.** Every enforcement, including
those outside the counted conditions such as an exact version pin, must have a
case that fails when that enforcement alone is disabled. An enforcement whose
removal leaves the suite green is indistinguishable from an absent one.

**What the counts oblige.** The implementation declares one named condition per
pinned condition, and the evidence contract accepts exactly the observations
those conditions require and nothing else. A count that falls means an
obligation was dropped; one that rises means a redundant or invented field
entered. Each condition is proved by disabling exactly its own enforcement and
requiring exactly its own case to fail by name, through the public entry the
system itself uses.

Where a condition names a property of a value the row also receives, the
observation is that value and never a boolean asserting the property.

**Confidence and where this is most likely wrong.** The consolidation reported
about 85% confidence, and named ONB 7459–7517 as the likeliest error — whether
its compound edge, OpenBao and PIN scalars should split one step further — with
SRV-019's external signature-line grammar second. Both were counted decomposed,
because collapsing is the failure this whole exercise exists to prevent. If a
pinned count is wrong, say so by name with the range and the reading that makes
it wrong, and leave that part failing. Do not adjust an implementation to reach
a count, and do not adjust a count to match an implementation.

**An unresolved canon gap.** `baseline/versions.lock` records
`iam-secrets-and-keys` — Keycloak, SPIRE, Guacamole, OpenBao and an external HSM
— with `exact_pin_status = "PENDING"`. Only Keycloak 26.6.2 is pinned exactly
anywhere. Exact SPIRE and Guacamole versions therefore cannot be asserted at
this gate, and that check stays failing by name rather than being satisfied with
an invented pin. Minimal canonical addition: exact SPIRE and Apache Guacamole
versions and digests in `baseline/versions.lock` under that entry.

**Declared identifiers that are not obligations here.** The task declares
`SRV-029`, `ACC-055`, `CTR-024`, `J-21`, `ACC-063`, `ACC-068`, `R-08`, `R-09`
and `R-29`, none of which has any nexus with its four criteria. They belong to
BGOW-001.40, .43, .34, .35, .10, .11, .48 and .49. They are recorded here so
they are neither silently implemented — which would move self-care, presentation
and rights obligations into `infra/iam` — nor reported as unimplemented gaps.

## How a condition qualifies as observed

Nine attempts failed here, and the ninth is why this section exists. Attempt 9
obeyed the standing rule — every artefact a file in an externally defined
format, parsed by a parser for that format — and still failed independent
review, in both directions at once: about twenty-five conditions were deferred
that the emitted formats already settle, while about six were counted as
observed although the format leaves their slot free-form. The defect was never
the absence of real formats. It was that "real format" does not by itself decide
whether a particular fact is readable from one.

So the rule is no longer about the file. It is about the field.

**Tier 1 — the consumer enforces it.** Violating the condition makes a real
consumer of that artefact reject it: a public key that is not a point on its
curve, a Compose file `docker compose config` refuses, a realm the Keycloak
importer refuses, a JWS whose signature does not verify. Counted as observed.

**Tier 2 — the format fixes the field's meaning and the project computes over
it.** No consumer enforces the project's rule, but the field is not ours to
define: an X.509 `notBefore`/`notAfter` pair, a `subjectAltName` URI, a JWKS
`kid`, a Compose `services[].secrets[].target` and `mode`. Counted as observed
**only when the registry entry carries a citation to the format's own
specification** — RFC number and section, or the format's published schema — for
the meaning being relied on. A tier-2 entry without that citation is tier 3.
This is the same discipline the canon phrase already imposes, pointed at the
format specification instead of at canon.

**Tier 3 — the slot is free-form.** The format accepts any string, any provider
name, any configuration map, so the project would be authoring both sides:
Keycloak `authenticatorConfig[].config.eligibleRoles`, a `providerId` naming a
provider that need not exist, an audit `action` whose vocabulary no one governs,
a TUF `targets.threshold` reinterpreted as witness quorum. **Not observable at
this gate.** Defer it by name with the artefact that would settle it and the
task that could produce it. Deferring here is correct and expected; a deferral
that names what is missing is worth more than an observation of a slot chosen
because it was permissive.

Two rules follow from the same review and are not optional.

**An external parser must sit on the decision path.** Attempt 9 defined
`validate_keycloak_with_consumer` and called it only from tests, while the
public checker fell back to a plain JSON object check. An authority reachable
only from a test is not an authority; every external parser is invoked from the
same public entry that decides the observations, and a candidate must prove it
by corrupting the artefact so the external tool itself rejects it and showing
the public verdict follow.

**A check that can check nothing is not a check.** Attempt 9's TUF loop skipped
every non-Ed25519 key, so a document carrying none passed with no external call
made. Any loop that skips asserts the number of items it actually checked, and
that assertion has its own negative proof.

**What this does to the ledger.** The pinned total of 510 is unchanged and stays
immutable; only the split between observed and deferred moves, and it moves in
both directions. Reclassification is a per-condition judgement with a written
reason, not a target — do not tune the split to reach a number, and report any
condition whose tier you believe misjudged rather than adjusting to it.

## Tier 2 is withdrawn — the correction after attempt 10

Tier 2 above was my error and attempt 10 proved it. I required a tier-2 entry to
carry a citation to the format's own specification, as data, and a check that
every entry has one. Independent review replaced a tier-2 citation with an
unrelated but well-formed RFC 9110 reference and the registry accepted it; a
tier-3 `tier_reason` of `"x"` was accepted too. I reproduced both myself.

This is the second time a mechanism of mine has failed the same way. The canon
phrase must be present and verbatim — and a condition can still cite true text
that is not about it, which is how `IAM-9-log_keys_distinct` came to cite ONB
8900–8902 instead of 8898. **Presence is mechanically checkable; aboutness is
not.** Every rule of the form "make the project write a field justifying itself,
then check the field" therefore fails, and adding an eleventh such field would
fail identically.

Tier 2 was worse than the others, because it is *by construction* the set of
conditions no external consumer enforces. Nothing the project supplies can make
that set sound. So it is withdrawn rather than repaired.

**The rule is now two-valued.**

**Observed** — a real external consumer rejects a violation. The consumer's
non-zero exit or thrown rejection *is* the observation; the project states no
expectation anywhere. A candidate proves each one by emitting the artefact with
the fact violated and showing the external tool itself refuses it.

**Deferred** — everything else, by name, with the artefact that would settle it
and the open task that could produce it.

There is no third category and no citation field. `specification` is deleted,
not re-checked.

**This makes the artefact design the whole task.** Where a fact matters and no
consumer enforces it, the answer is not to assert it — it is to choose an
artefact and a consumer that do. Three worked examples, none hypothetical:

- Audit tamper-evidence is currently a project hash chain that `_audit_chain_valid`
  grades, while OpenSSL verifies only a signature over the stored terminal hash
  and so accepts an edited interior record. This task already owes C2SP
  transparency-log obligations at ONB 8896–8928. A checkpoint or signed note in
  that externally specified form, verified by an implementation of it, makes
  tamper-evidence externally enforced instead of asserted.
- Distinct role names are enforced by the Keycloak importer itself, which
  refuses a realm defining the same role twice. That is an observation; a
  predicate comparing strings is not.
- A universal-privilege role is currently rejected only by the literal spelling
  `superadmin`, so a composite role holding every other role passes. Whatever
  replaces it must reject by what the role *grants*, computed from the realm the
  importer accepted.

Where no such construction exists at this gate, defer — and say so plainly. A
smaller honest observed set is the correct outcome, with one exception that is
not negotiable: criterion 4's obligations are owed here by this Plan, so PAM
authentication, scoped and four-eyes approval, break-glass expiry, retrospective
review and immutable audit evidence must be carried by an artefact a real
verifier consumes. Deferring them to BGOW-001.09 does not implement them.

## The rule above was too strong — the correction after attempt 11

Attempt 11 applied it exactly as written and returned **1 observed, 509
deferred**. That is a reductio, and the fault is the rule's, not the attempt's.
The work it did was right and is kept: nine canon anchors corrected against
canon, the `specification` field deleted, the withdrawn assertion machinery
removed as dead code, the ledger and mutation harness intact.

"A real external consumer must reject a violation" is too strong because it is
satisfied almost only by *format-validity* facts — an off-curve key, an
unparseable Compose file. Project obligations are precisely the facts no
general-purpose tool has an opinion about. Requiring an external refusal for
each one therefore empties the task, which is not what canon asks of it.

The real question was never "who refuses this" but **"who chooses the expected
value"**. A test is a tautology when the implementation picks both sides. It is
sound when it picks neither.

**A condition is observed when both of these hold:**

1. The artefact is parsed by a real parser for its format, so the *location* of
   the fact is fixed by the format rather than chosen by this project; and
2. the expected value is a literal appearing in **immutable canon** at a cited
   anchor, compared mechanically against what the parser returned.

Canon is `baseline/`, which this task may never modify, so the expectation is
outside the implementation's control by construction. The artefact is a real
format, so the path to the value is outside it too. Neither side is ours.

**A condition is deferred** when it is about runtime behaviour that nothing here
executes, or when canon states no literal to compare. `issuance_after:
WORKLOAD_ATTESTATION` and `MISSING_WRONG_OR_LOST_SEAL_PIN_FAILS_CLOSED_AND_
REQUIRES_WHOLE_RUN_REBUILD_WITHOUT_FALLBACK` are behaviours; `- key_class`,
`- created_at`, `cka_extractable: false` and JOSE `ES256` are literals.

Where a real consumer *does* refuse a violation, say so and prove it — that is
strictly better evidence and it is how `IAM-9-all_admin_roles_distinct` already
stands. It is simply no longer the only admissible kind.

**Why this is not attempt 10's tier 2 returning.** Tier 2 made the *format
specification* the authority through a citation the project wrote, and a citation
is free text that survived being swapped for an unrelated RFC. Here the authority
is canon, which the project cannot edit, and the anchor is a file and line whose
correctness a reader can check — review 10 checked exactly that and found nine
wrong. The residual risk is a wrong anchor: finite, enumerable and auditable,
unlike an unbounded free-text field.

**The comparison is field to canon literal, never artefact to canon phrase.**
Relocation 2 failed because a predicate compared a field against the phrase
itself while the artefact had been shaped to contain that phrase. The value
compared must be the one the format's own path yields.

## "Real parser" was not enough — the precision fix after attempt 12

Attempt 12 applied the rule above and reached 106 observed. Review found that
**73 of them read `iam-profile.json`, `key-inventory.json` and
`component-manifest.json` — structures this project invented.** They are parsed
by `json.loads`, which is a real parser, so the rule was satisfied to the letter
and defeated in substance. JSON fixes *syntax*; it fixes nothing about where
`plaintext_backup` lives. The shaping is visible: canon states one key,
`plaintext_or_token_backup: PROHIBITED` at ONB 7511, and the fixture splits it
into a convenient `plaintext_backup` field so a literal lands at a path we chose.

I conflated two different things when I wrote "a real parser for its format":

- **Syntax formats** — JSON, YAML, CBOR. They constrain encoding only. Any
  member name and nesting is ours, so both sides of the comparison are ours
  again, and this is the same tautology in a new wrapper.
- **Schema formats** — Keycloak RealmRepresentation, X.509, RFC 7517 JWKS,
  Compose, COSE_Key, ECS. Someone other than this project publishes what the
  fields are and where they sit.

**Only a schema format qualifies.** An artefact whose member names this project
chose is not an observation surface, however valid its encoding. The test is
blunt and mechanical: *is the schema published by someone other than us?* If the
answer is no, every condition reading it is deferred.

That admits the Keycloak realm, JWKS, X.509, Compose and COSE_Key observations —
about thirty — and removes the seventy-three. It is the honest capacity of this
gate, and the deferral ledger, already the larger part of this task, is its
primary deliverable rather than a shortfall.

**Also fix, as ordinary defects:** the eight conditions that synthesise an
expected value instead of comparing a canon scalar or list literally; and the
cardinality, certificate-duration, signer-mapping, PAM and retrospective-review
conditions, which are relational or behavioural and must be deferred. Range 13
binding PAM to record zero and accepting any `review` action, with the fixture
shaped to match, is not an observation.

Do not replace the deleted artefacts with differently-named project JSON.

### Consumer refusal is admissible, but structurally — the fix after attempt 13

This section superseded the earlier clause "where a real consumer does refuse a
violation, keep that and say so" without carrying it forward. That was my
drafting error, and attempt 13 kept `IAM-9-all_admin_roles_distinct` on my
instruction through a mechanism the Plan no longer sanctioned.

The observation is sound: Keycloak genuinely refuses to import a realm defining
the same role twice, and the mutation proof holds. The **gate** is not. A
project-written `authority` string routes a condition around the canon-literal
machinery by its truthiness alone, at `policy.py:282` and again at
`policy.py:557`. That is the same shape as the `specification` citation defeated
at attempt 10 — a field the project writes about itself, whose presence exempts
it — and it must not survive.

So consumer refusal remains admissible and is strictly better evidence than a
canon literal, on one structural condition: **the harness executes the real
consumer against the mutated artefact and asserts its non-zero exit.** Admission
follows from the recorded execution and exit status, never from a descriptive
string being non-empty. A condition admitted this way needs no canon literal,
because the refusal is the observation; it still needs a correct canon anchor
for the obligation it discharges.

Delete the `authority` truthiness gate. Any condition that cannot show an actual
external non-zero exit is deferred.

**Amended after attempt 14: execute, do not record.** I wrote "admission follows
from the recorded execution and exit status", and "recorded" was the loophole.
Review seeded the memoised `(identifier, exit_status)` map with a stub and both
registry validators accepted the condition with zero real Keycloak invocations.
Any stored result can be seeded by whatever can write the store, so a record of
an execution is not evidence of one.

**Admission must run the consumer at the moment it admits, and use the exit
status immediately without storing it.** There is then no record to forge,
because none exists. A cache may exist for speed only if a cache miss is
indistinguishable in outcome from a hit and admission still cannot succeed
without a real process exit in that same call.

If that cannot be done cleanly, **defer `IAM-9-all_admin_roles_distinct` and
delete the consumer-refusal mechanism entirely.** Twenty observations that are
all canon literals, with one honest deferral naming Keycloak's import refusal as
the settling artefact, is a better outcome than a mechanism that keeps producing
findings. Do not spend a further attempt defending one condition.
<!-- SECTION:PLAN:END -->

## Implementation Notes

<!-- SECTION:NOTES:BEGIN -->
Attempt: 16
Worker branch: codex/bgow-001-06-attempt-17
Verification commands: python3 -B -m unittest discover -s infra/iam/scripts/iam -p 'test_*.py' && git diff --check
<!-- SECTION:NOTES:END -->

## Final Summary

<!-- SECTION:SUMMARY:BEGIN -->
Attempt: 16
Assigned base: 8f6d6c8d49fd4590c3cdd2a7657503adbc60c412
Candidate commit: c0035cc6a743bc915ad630febb78a48b8e1d1dc7
Reviewed candidate: c0035cc6a743bc915ad630febb78a48b8e1d1dc7
Review verdict: PASS
Verification result: PASS
Integration commit: c0035cc6a743bc915ad630febb78a48b8e1d1dc7
<!-- SECTION:SUMMARY:END -->
