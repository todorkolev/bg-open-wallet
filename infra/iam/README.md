# OPS-IAM synthetic governance and non-deployable fixture gate

BGOW-001.06 has no IAM runtime entry and no OPS-KEYS fallback. The Compose
services remain non-deployable scaffolds: the referenced Dockerfiles, SPIRE
bootstrap, Guacamole configuration, realm signing material, and real typed
broker are absent. `admit_active_runtime` therefore always refuses with
`IAM-ACTIVE-OPS-KEYS-ABSENT`.

## Published-schema evidence and stable canon anchors

The immutable ledger remains 510 conditions. A condition is `OBSERVED` when a
real parser returns a value from a path fixed by a schema published outside this
project and that value is compared mechanically with a literal scalar or list
member read from its cited current canon phrase. Runtime behavior, relations,
synthesized expectations and project-invented schemas remain `DEFERRED`,
preserving the inherited two-valued registry. Their disposition is recorded
separately: 456 name a genuine open evidence owner, ten bind to an exact,
corresponding machine-enforced unresolved-qualification input, and the 24 conditions
inherited by BGOW-001.56 bind to the governance settlement artefact. No row
names a Done task as its owner.

The arithmetic is explicit: the inherited 490 rows are the 44 original open
release rows, plus the 422 rows whose Done owner required re-disposition, plus
the 24 BGOW-001.56 rows. Of the 422, 412 genuinely move to an open owner and
only ten settle by reference. BGOW-001.45 owns 447 exact-candidate component,
integration, mobile, transparency and release-admission evidence rows;
BGOW-001.47 owns nine final external threat/negative-security review rows. Four
Android and six iOS rows retain references whose external `missing_input` is
the exact physical-run, toolchain, package, signing, entitlement or key-boundary
input their condition names. Thus the resulting dispositions are 456 open + 10
unresolved-reference settlements + 24 governance settlements = 490, without
changing the inherited status count. A reference is admitted only when an
explicit identity binds the condition ID, its unchanged `artefact_needed`, and
the external row's exact `missing_input`; ledger, owner, trigger and oracle name
alone cannot establish correspondence.

Canon anchors are resolved from their exact phrase text at load time. A phrase
that is absent or occurs more than once is rejected, and stored historical line
numbers are not authority. The 20 external-format observations use only
Keycloak RealmRepresentation role names, RFC 7517 JWK Set `kid`/`alg`, or RFC
9052 COSE_Key label 3. The registry rejects any observed parser without one of
these published schema paths.

| Range | Observed | Deferred | Total |
|---:|---:|---:|---:|
| 1 | 0 | 28 | 28 |
| 2 | 7 | 28 | 35 |
| 3 | 0 | 22 | 22 |
| 4 | 0 | 147 | 147 |
| 5 | 0 | 28 | 28 |
| 6 | 0 | 50 | 50 |
| 7 | 0 | 9 | 9 |
| 8 | 0 | 7 | 7 |
| 9 | 11 | 44 | 55 |
| 10 | 0 | 46 | 46 |
| 11 | 0 | 2 | 2 |
| 12 | 2 | 47 | 49 |
| 13 | 0 | 32 | 32 |
| **Total** | **20** | **490** | **510** |

`iam-profile.json`, `key-inventory.json` and the synthesized
`component-manifest.json` are absent from the materialised image and have no
parser or mutation path. The SPIRE JSON dialect and ECS JSON Lines audit sample
remain syntax fixtures only. The 85 demotions carry overlapping
`demotion_reasons`: 73 `project_invented_schema`, eight `synthesized_expected`,
eight `relational_or_behavioral`, and four `spire_project_dialect`.

Each of the 20 observed rows has an isolated byte mutation. The public range
entry accepts the unmodified artefact, refuses the mutation under that exact
condition ID, admits it when only that condition is disabled, and refuses it
again after restoration. Format validation remains on the same public decision
path.

## Privileged-operation governance and qualification

The ECS JSON-Lines fixture is not proof of PAM authentication or retrospective
review: its producer chooses both record zero and the action vocabulary. The
`:ops-iam` module instead executes the CTR-035 approval and break-glass state
model against the committed contract fields and states. It binds every audit
record to the exact change digest and previous record, builds an RFC 6962 tree
and inclusion proofs, and constructs a signed C2SP type-0x02 P-256 checkpoint.
The checkpoint keys deliberately use IAM audit names: canon defines only
`release_transparency_*` keys, so reusing those names would falsely claim that
the release checkpoint is the IAM audit log.

These first-party checks do not impersonate missing external consumers. The
machine-readable unresolved ledger names the absent pinned Guacamole PAM proxy,
external human approvers, and independently pinned non-project RFC 6962/C2SP
verifier. Execution rows clear only on signed evidence for their own operation;
the shipped authority set is empty, so governance consumer, release and PASS
admissions fail closed. Tests prove a test-only authority can clear its exact
row and that a different key fails specifically at signature verification.

`IAM-9-all_admin_roles_distinct` is the sole externally executed settlement:
admission launches the pinned Keycloak 26.6.2 importer against a duplicate-role
realm and immediately requires its non-zero exit. No result or exit status is
cached or recorded. The other 23 settlements explicitly preserve their
unresolved external-consumer disposition.

The range verdict also rejects a universal composite privilege as an uncounted
safety boundary by computing transitive grants from the Keycloak-accepted
realm. It is not promoted into the counted observed set because canon supplies
no field literal for that relation.

## Gate coverage

The sealed `gradle check` gate executes the compiled CTR-035, RFC 6962/C2SP,
unresolved-admission and signed-evidence regressions through
`:ops-iam:opsIamTest`. The Python fixture-contract suite is not invoked by the
sealed gate; it remains the declared BGOW-001.06 command and covers the
510-condition catalogue, phrase anchors, external formats, ownership, mutation
proofs and live Keycloak import refusal. The build container has no Docker
socket, so the README does not imply that its Gradle check executes that
consumer. Neither suite claims production PAM or external-human review.

## Commands

```sh
python3 -B -m unittest discover -s infra/iam/scripts/iam -p 'test_*.py'
./gradlew :ops-iam:opsIamTest
docker compose -f infra/iam/compose.yaml config --quiet
```
