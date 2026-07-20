# Specification bridge

[Project home](../../README.md) · [Delivery quality gates](../../docs/delivery/quality-gates.md) ·
[Backlog boundary](../../backlog/README.md)

This package is the only machine-readable bridge from the system specification
to agent execution. It reads canonical project sources and emits an immutable,
content-addressed JSON snapshot. It does not import or invoke `automation/`.

```bash
python3 tools/spec_bridge/export_spec_snapshot.py check

python3 tools/spec_bridge/export_spec_snapshot.py export \
  --spec-ref <40-hex-commit> \
  --baseline-ref <40-hex-commit> \
  --assurance-policy-ref <40-hex-commit>
```

`check` only validates the current source shape and writes nothing. `export`
reads all inputs from the exact Git objects and writes
`backlog/snapshots/<snapshot-digest>.json`. A snapshot is an input contract,
not a run, task or implementation authorization.

The snapshot digest is SHA-256 over canonical JSON (UTF-8, sorted keys, compact
separators) with `snapshot_digest` excluded. Catalogs are sorted. Each quality
gate section is normalized to LF, trimmed, terminated by one LF and hashed as
raw UTF-8. Every exported ID also has a provider-neutral source locator: a ref
alias, repository-relative path and stable Markdown anchor (or whole-document
locator for a decision record). Consumers resolve the alias through the exact
commit in `source_refs`; they do not infer the `docs/` layout.
The complete controlled `baseline/` tree is listed separately as sorted
repository-relative paths and content digests under `baseline_artifacts`, all
implicitly resolved through `baseline_ref`.

Repository verification replays every committed snapshot from those exact Git
objects and compares the reconstructed value and canonical bytes. A JSON file
with a valid self-digest but fabricated content or unresolved refs is rejected.
There are no timestamps, absolute paths or host-specific values.
