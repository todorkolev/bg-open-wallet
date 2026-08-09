# OPS-OBS obligation boundary

This module materialises the manager-verified BGOW-001.07 ledger. It does not
claim that the observability runtime exists. The checked-in Compose file remains
a non-runtime scaffold: no collector, detection pipeline, audit journal,
lifecycle service, or downstream evidence service runs at this gate.

## Classification

All 87 obligations are deferred and none is observed. A row is observed only
when a publisher outside this task supplies an artefact whose value is read at
a schema-fixed path and compared directly with an immutable canon literal. No
such published artefact exists here.

Three rows marked schema-settleable by the reconciliation remain deferred at
this gate:

- `R-CTR-002`: the generated CTR-037 schema fixes three message branches, but
  there is no real-producer transcript containing all three. Reading the schema
  or its generated fixture as its own execution evidence would not observe the
  running contract.
- `R-PRF-001`: DSSE and RFC 8785 fix envelope and canonical-byte paths, but no
  audit-closure job publishes an operational-audit batch. The baseline profile
  cannot be both the artefact and its expected canon value.
- `R-PRF-002`: the predecessor's JSON key catalogue is a project-shaped
  catalogue, not a published CTR-036/JWK/X.509 key instance. Its free-form
  ownership fields cannot settle their own meaning, and no real key-create/sign
  transcript exists.

`R-VER-001` is also deferred: `baseline/versions.lock` selects the product
family while explicitly leaving the exact pin `PENDING`. The implementation
does not invent versions, alert thresholds, legal-hold states, closure markers,
direction fields, reason strings, or any other self-authored answer channel.

## Ledger checks

`condition-ledger.tsv` contains the exact 87 manager-verified identifiers, line
anchors and base64-encoded exact UTF-8 canon bytes. The compiled verifier reads
each row and byte-compares its stored canon phrase with the cited range under
`docs/`, `baseline/` or task canon.
`R-TASK-001`, `R-TASK-002` and `R-TASK-003` name line 61, where the quoted AC #3
literal appears; line 60 is the unrelated pinned-OSS criterion.
`deferrals.tsv` names one settling artefact and successor task per row.
"No deferral names this task" and owner-task existence are manager-verified and
independently reviewed outside this candidate; there is no in-candidate owner
check or identity mechanism.

The build runner bind-mounts the repository read-only at `/workspace`. The canon
verifier accepts only a relative stored source path whose normalised path remains
beneath that mount. It follows symlinks with `toRealPath`, requires the resolved
target to remain beneath the mount, and rejects either candidate-owned location:
`/workspace/infra/observability` and `/workspace/settings.gradle.kts`. Thus a
candidate-owned copy or a symlink to bytes outside the mount cannot become canon.
Moving the compiled output or changing the test working directory does not
relocate this path. It is used only for the requested byte comparison and never
to derive task identity or validate deferral ownership.

The pinned per-source counts are:

| Canon source | Deferred | Observed |
|---|---:|---:|
| `docs/requirements/cross-cutting.md` | 7 | 0 |
| `docs/requirements/services.md` | 6 | 0 |
| `docs/requirements/acceptance-criteria.md` | 29 | 0 |
| `docs/architecture/interfaces.md` | 3 | 0 |
| `docs/components/ops-obs.md` | 16 | 0 |
| `docs/delivery/operations.md` | 8 | 0 |
| `docs/architecture/implementation-technology-stack.md` | 6 | 0 |
| `docs/architecture/data-and-events.md` | 3 | 0 |
| `docs/components/ops-keys.md` | 1 | 0 |
| `baseline/test-profiles/onboarding-synthetic-v1.yaml` | 4 | 0 |
| `baseline/versions.lock` | 1 | 0 |
| BGOW-001.07 task specification | 3 | 0 |
| **Total** | **87** | **0** |

## Paths in this scope

There is one code path that accepts these administrative artefacts:
`LedgerFiles.load` reads the two fixed module-local filenames. Canon anchors are
read only by the compiled test verifier. No runtime path produces or accepts
telemetry, audit DSSE, alerts, retention/hold/deletion commands, or CTR-038
evidence.

The existing `compose.yaml` can only select its `scaffold` profile and declares
no operational image artefact. Paths outside this task that will later produce
or accept runtime artefacts are named in `deferrals.tsv` and are not reached or
modified here.

Hazards are removed rather than hidden: no placeholder runtime, fake collector,
owner-derived path, embedded status check, evidence citation, authority marker,
reason token, or project-authored observation schema was introduced.
