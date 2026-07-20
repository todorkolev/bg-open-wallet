---
{
  "schema_version": 4,
  "kind": "run",
  "manifest": {
    "run_id": "BGOW-RUN-001",
    "generation": 1,
    "campaign_branch": "campaign/BGOW-RUN-001",
    "manifest_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "scope_kind": "BOOTSTRAP",
    "release_profile_id": null,
    "spec_snapshot_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "scope_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "coverage_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "environment_qualification_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "runtime_selection_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "task_contract_digests": {"BGOW-001": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
    "readiness_record_digests": {"BGOW-001": "sha256:0000000000000000000000000000000000000000000000000000000000000000"},
    "task_ids": ["BGOW-001"],
    "required_qualification": "P0",
    "max_parallelism": 1,
    "max_attempts_total": 3,
    "max_wall_time_minutes": 60,
    "max_cost_units": 1
  },
  "execution": {
    "state": "PLANNED",
    "activated_by": null,
    "activated_at": null,
    "started_at": null,
    "finished_at": null,
    "final_commit": null,
    "attempts_used": 0,
    "cost_units_used": 0,
    "residual_tasks": [],
    "failure_class": null,
    "failure_details": null
  }
}
---

# BGOW-RUN-001 — Replace with a bounded campaign title

This template is never an R0 authorization record. After every placeholder is
replaced and the digest is correct, R0 can validate only the `PLANNED`
structure; `VALIDATED`, `ACTIVATED` and all later states remain rejected until
the reviewed activation implementation replaces the lock.

All-zero digests are schema-valid sentinels, not computed values. Every one
must be replaced with its independently computed content digest before this
example is copied into `backlog/runs/`.
