# OPS-IAM non-deployable fixture gate

BGOW-001.06 has no IAM runtime entry and no OPS-KEYS fallback. The Compose
services remain non-deployable scaffolds: the referenced Dockerfiles, SPIRE
bootstrap, Guacamole configuration, realm signing material, and real typed
broker are absent. `admit_active_runtime` therefore always refuses with
`IAM-ACTIVE-OPS-KEYS-ABSENT`.

## Attempt 13: published-schema evidence only

The immutable ledger remains 510 conditions. A condition is `OBSERVED` when a
real parser returns a value from a path fixed by a schema published outside this
project and that value is compared mechanically with a literal scalar or list
member read from its cited current canon anchor. JSON, YAML and CBOR syntax do
not publish project member names. Runtime behavior, relations, synthesized
expectations and project-invented schemas remain `DEFERRED` with the artefact
and open task that would settle them.

`IAM-9-all_admin_roles_distinct` is deferred to uncached Keycloak 26.6.2
duplicate-admin-role import-refusal evidence owned by the open BGOW-001.56
task. The consumer-refusal admission mechanism is absent: no stored exit,
catalogue or index field can claim that a process ran, and the ordinary format
validator cache cannot promote this deferral. The 20 remaining
observations use only Keycloak RealmRepresentation role names, RFC 7517 JWK Set
`kid`/`alg`, or RFC
9052 COSE_Key label 3. The condition catalogue verifies each cited byte range
against the current source before any decision is constructed, and the registry
rejects any observed parser without one of these published schema paths.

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
remain syntax fixtures only; no counted condition reads their project-chosen
members. The exact 85 demotions carry overlapping `demotion_reasons` in
`deferred-conditions.json`: 73 `project_invented_schema`, eight
`synthesized_expected`, eight `relational_or_behavioral`, and four
`spire_project_dialect`.

Each of the 20 observed rows has an isolated byte mutation. The public range
entry accepts the unmodified artefact, refuses the mutation under that exact
condition ID, admits it when only that condition is disabled, and refuses it
again after restoration. Format validation also remains on the same public
decision path.

## Privileged-operation criterion

The ECS JSON-Lines fixture is not proof of PAM authentication or retrospective
review: its producer chooses both record zero and the action vocabulary. Those
conditions and the remaining narrowly scoped approval, distinct-person,
unexpired execution, exact-change, immutability and tamper-evidence obligations
remain named deferrals owned by BGOW-001.56, which will settle all 24 through
external consumers after BGOW-001.06, BGOW-001.09 and BGOW-001.22.

Attempt 10's terminal-hash JWS is intentionally absent: OpenSSL accepted an
edited interior record when its project hash chain was recomputed. Settling the
remaining audit immutability conditions requires a real append-only
transparency artefact and verifier that recomputes its tree, while the exact
pin for this IAM family remains `PENDING`.

The range verdict also rejects a universal composite privilege as an uncounted
safety boundary by computing transitive grants from the Keycloak-accepted
realm. It is not promoted into the counted observed set because canon supplies
no field literal for that relation.

## Commands

```sh
python3 -B -m unittest discover -s infra/iam/scripts/iam -p 'test_*.py' && git diff --check
docker compose -f infra/iam/compose.yaml config --quiet
```
