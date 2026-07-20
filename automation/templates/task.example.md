---
{
  "schema_version": 3,
  "kind": "task",
  "immutable": {
    "id": "BGOW-001",
    "run_id": "BGOW-RUN-001",
    "campaign_branch": "campaign/BGOW-RUN-001",
    "manifest_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "task_contract_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "spec_snapshot_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "release_scope_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "work_package": "WP-00",
    "obligation_ids": ["IMPLEMENT_CONTROL:CAP-001:GOV-001-C01"],
    "component_id": "PKG-TESTKIT",
    "requirement_ids": ["GOV-001"],
    "acceptance_ids": ["ACC-001"],
    "contract_ids": [],
    "control_ids": ["GOV-001-C01"],
    "whole_release_gate_ids": [],
    "enforced_disabled_capability_ids": [],
    "applicable_dor_ids": ["DOR-001"],
    "applicable_dod_ids": ["DOD-001"],
    "depends_on": [],
    "inputs": [],
    "outputs": [],
    "blocking_decisions": [],
    "owned_paths": ["REPLACE_WITH_OWNED_PATH/**"],
    "forbidden_paths": ["backlog/**"],
    "verification_commands": ["REPLACE_WITH_COMMAND"],
    "evidence_outputs": [],
    "risk_class": "L1",
    "reviewer_role": "reviewer",
    "max_attempts": 3,
    "model_ref": "REPLACE_WITH_PINNED_POLICY"
  },
  "execution": {
    "state": "PLANNED",
    "attempt": 0,
    "attempt_id": null,
    "base_commit": null,
    "branch": null,
    "candidate_commit": null,
    "review_verdict": null,
    "integration_commit": null,
    "evidence": [],
    "failure_class": null,
    "failure_details": null
  }
}
---

# BGOW-001 — Replace with a bounded task title

Describe only the task-specific objective and non-duplicated context. Refer to
canonical requirements, acceptance criteria and contracts by stable ID.

The v3 `task_contract_digest` covers the normalized Markdown body and every
immutable field except `task_contract_digest` itself and the circular
`manifest_digest` binding. In particular, it binds `campaign_branch`.

All-zero digests are schema-valid sentinels, not computed values. Every one
must be replaced before this example is copied into `backlog/tasks/`.
