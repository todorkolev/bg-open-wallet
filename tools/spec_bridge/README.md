# Specification bridge

[Project home](../../README.md) · [Delivery quality gates](../../docs/delivery/quality-gates.md) ·
[Backlog boundary](../../backlog/README.md)

This package is the only machine-readable bridge from the system specification
to agent execution. It reads canonical project sources and emits an immutable,
content-addressed JSON snapshot. It does not import or invoke `automation/`.
It is an internal integrity boundary: a normal operator starts with
`automation/bin/swarm status`, and the main agent runs these commands during
foundation preparation.

Install its pinned Python verification dependency before running the repository
checks:

```bash
make install-dev
```

```bash
python3 tools/spec_bridge/export_spec_snapshot.py check

python3 tools/spec_bridge/export_spec_snapshot.py export \
  --spec-ref <40-hex-commit> \
  --baseline-ref <40-hex-commit> \
  --assurance-policy-ref <40-hex-commit>

python3 tools/spec_bridge/export_spec_snapshot.py verify \
  --snapshot-digest sha256:<64-hex>

python3 tools/spec_bridge/export_spec_snapshot.py resolve \
  --snapshot-digest sha256:<64-hex> \
  --id CAP-001

python3 tools/spec_bridge/export_spec_snapshot.py read-baseline \
  --snapshot-digest sha256:<64-hex> \
  --path baseline/versions.lock

python3 tools/spec_bridge/compile_scope.py compile \
  backlog/snapshots/<snapshot-digest>.json \
  --release-profile PILOT

python3 tools/spec_bridge/compile_scope.py export \
  backlog/snapshots/<snapshot-digest>.json \
  --release-profile PILOT

python3 tools/spec_bridge/compile_scope.py verify \
  sha256:<release-scope-digest>

python3 tools/spec_bridge/compile_bootstrap_scope.py build-plan \
  path/to/foundation-plan-input.json \
  --reviewer "Approved reviewer" \
  --reviewed-at 2026-07-20T12:00:00Z

python3 tools/spec_bridge/compile_bootstrap_scope.py store-plan \
  path/to/reviewed-bootstrap-plan.json

python3 tools/spec_bridge/compile_bootstrap_scope.py verify-plan \
  sha256:<bootstrap-plan-digest>

python3 tools/spec_bridge/compile_bootstrap_scope.py compile \
  backlog/snapshots/<snapshot-digest>.json \
  backlog/bootstrap-plans/<plan-digest>.json

python3 tools/spec_bridge/compile_bootstrap_scope.py export \
  backlog/snapshots/<snapshot-digest>.json \
  backlog/bootstrap-plans/<plan-digest>.json

python3 tools/spec_bridge/compile_bootstrap_scope.py verify \
  sha256:<bootstrap-scope-digest>
```

`check` only validates the current source shape and writes nothing. `export`
reads all inputs from the exact Git objects and writes
`backlog/snapshots/<snapshot-digest>.json`. A snapshot is an input contract,
not a run, task or implementation authorization.

`compile_scope.py compile` prints the deterministic scope result without
writing state and exits non-zero when blockers remain. `export` first requires
the canonical stored snapshot and replays its pinned Git provenance, then
stores only a blocker-free result as
`backlog/scopes/<release-scope-digest>.json`; it never stores a blocked
diagnostic. `verify` validates the scope schema and self-digest, Git-replays its
exact snapshot and requires deterministic scope replay to produce identical
canonical bytes. Scope compilation is still preparation, not activation.

`compile_bootstrap_scope.py` is a separate, narrower producer. `build-plan`
turns the small foundation-plan input into canonical reviewed bytes and computes
both digests; it records, but cannot authenticate, the supplied approval.
A reviewed plan
binds one exact Git-replayable snapshot, `WP-00`/`WP-10` preparation
obligations, frozen component ownership roots, dependencies and executable
acceptance checks. `store-plan` accepts only canonical content whose review
attestation covers the exact plan digest; this proves content binding, not the
reviewer's real-world identity. `compile` rejects unknown source IDs,
out-of-component paths, cycles and unordered overlapping ownership. `export`
stores only a blocker-free result under
`backlog/bootstrap-scopes/<bootstrap-scope-digest>.json`, and `verify` replays
both its snapshot and plan. Every such scope is `PREPARATION_ONLY` and
`authorizes_release: false`.

Schema version 2 exports normalized, deterministically parseable catalogs for
work packages, requirements, acceptance criteria, contracts, questions,
formal decisions, release-profile dispositions, capabilities, components,
integrations, risks, atomic controls, traceability rows and whole-release
gates. Every release-profile row carries explicit `disabled_acceptance_ids`.
The controlled source may populate them only through exact
`DISABLED-GATE: ACC-###` tokens on `DISABLED` rows; ordinary positive
capability acceptance criteria are never inferred or misrepresented as proof
that a feature is absent. The current source declares no such tokens, so the
arrays remain empty. Explicit integration and risk catalog blocker reasons are
also projected into the top-level blocker list. Until those blockers, negative
disablement gates and atomic traceability controls at `PLANNED` or a stronger
state are resolved, scope compilation remains blocked; the bridge does not
fabricate implementation scope.

The snapshot digest is SHA-256 over canonical JSON (UTF-8, sorted keys, compact
separators) with `snapshot_digest` excluded. Catalogs are sorted. Each quality
gate section is normalized to LF, trimmed, terminated by one LF and hashed as
raw UTF-8. Every exported ID also has a provider-neutral source locator: a ref
alias, canonical repository-relative path, stable Markdown/CSV anchor and a
digest of the exact source bytes. Component and integration dossiers and
formal decisions use whole-document locators. Consumers resolve aliases
through the exact commits in `source_refs`; they do not infer the `docs/`
layout.
The complete controlled `baseline/` tree is listed separately as sorted
repository-relative paths and content digests under `baseline_artifacts`, all
implicitly resolved through `baseline_ref`.

Repository verification replays every committed snapshot from those exact Git
objects and compares the reconstructed value and canonical bytes. A JSON file
with a valid self-digest but fabricated content or unresolved refs is rejected.
`verify`, `resolve` and `read-baseline` accept only the canonical digest-named
file in `backlog/snapshots/`; source reads reject non-canonical paths, symlink
traversal and non-regular Git entries. `resolve` returns the normalized catalog
record plus the digest-verified source fragment. `read-baseline` emits the
exact manifested bytes. There are no timestamps, absolute paths or
host-specific values.

The checked-in JSON Schema contracts are enforced by the repository's
dependency-free, closed-subset validator in addition to the semantic checks.
An unsupported future schema keyword fails closed until its behavior is
implemented and reviewed.
