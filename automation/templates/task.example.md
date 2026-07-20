---
{
  "schema_version": 4,
  "kind": "task",
  "immutable": {
    "id": "BGOW-001",
    "run_id": "BGOW-RUN-001",
    "campaign_branch": "campaign/BGOW-RUN-001",
    "manifest_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "task_contract_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "spec_snapshot_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "scope_kind": "BOOTSTRAP",
    "scope_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "work_package": "WP-00",
    "obligation_ids": ["BOOT-001"],
    "component_id": "PKG-TESTKIT",
    "referenced_ids": ["ACC-001", "GOV-001", "GOV-001-C01", "PKG-TESTKIT", "WP-00"],
    "requirement_ids": ["GOV-001"],
    "acceptance_ids": ["ACC-001"],
    "contract_ids": [],
    "control_ids": ["GOV-001-C01"],
    "whole_release_gate_ids": [],
    "enforced_disabled_capability_ids": [],
    "applicable_dor_ids": [
      "DOR-001", "DOR-002", "DOR-003", "DOR-004", "DOR-005", "DOR-006",
      "DOR-007", "DOR-008", "DOR-009", "DOR-010", "DOR-011", "DOR-012"
    ],
    "applicable_dod_ids": [
      "DOD-001", "DOD-002", "DOD-003", "DOD-004", "DOD-005", "DOD-006",
      "DOD-007", "DOD-008", "DOD-009", "DOD-010", "DOD-011"
    ],
    "depends_on": [],
    "inputs": [],
    "outputs": [],
    "blocking_decisions": [],
    "owned_paths": ["packages/testkit/**"],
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
    "readiness_record_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "evidence": [],
    "failure_class": null,
    "failure_details": null
  }
}
---

# BGOW-001 — Replace with a bounded task title

Describe only the task-specific objective and non-duplicated context. Refer to
canonical requirements, acceptance criteria and contracts by stable ID.

The v4 `task_contract_digest` covers the normalized Markdown body and every
immutable field except `task_contract_digest` itself and the circular
`manifest_digest` binding. In particular, it binds `campaign_branch` and the
generic `scope_kind` + `scope_digest` tuple.

All-zero digests are schema-valid sentinels, not computed values. Every one
must be replaced before this example is copied into `backlog/tasks/`.
