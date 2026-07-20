from __future__ import annotations

import copy
import datetime as dt
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from automation.validators import activation_authorization as validator


ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "automation/schemas/activation-authorization.schema.json"
DIGEST = "sha256:" + "1" * 64


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def run_value() -> dict:
    manifest = {
        "run_id": "BGOW-RUN-001",
        "generation": 1,
        "campaign_branch": "campaign/BGOW-RUN-001",
        "manifest_digest": "",
        "scope_kind": "RELEASE",
        "release_profile_id": "PILOT",
        "spec_snapshot_digest": DIGEST,
        "release_scope_digest": "sha256:" + "2" * 64,
        "coverage_digest": "sha256:" + "3" * 64,
        "environment_qualification_digest": "sha256:" + "4" * 64,
        "runtime_selection_digest": "sha256:" + "5" * 64,
        "task_contract_digests": {"BGOW-001": "sha256:" + "6" * 64},
        "task_ids": ["BGOW-001"],
        "required_qualification": "P0",
        "max_parallelism": 1,
        "max_attempts_total": 2,
        "max_wall_time_minutes": 60,
        "max_cost_units": 1,
    }
    manifest["manifest_digest"] = validator.canonical_digest(
        {key: value for key, value in manifest.items() if key != "manifest_digest"}
    )
    return {
        "schema_version": 3,
        "kind": "run",
        "manifest": manifest,
        "execution": {
            "state": "PLANNED",
            "activated_by": None,
            "activated_at": None,
            "started_at": None,
            "finished_at": None,
            "final_commit": None,
            "attempts_used": 0,
            "cost_units_used": 0,
            "residual_tasks": [],
            "failure_class": None,
            "failure_details": None,
        },
    }


def markdown_run(value: dict) -> str:
    return "---\n" + json.dumps(value, indent=2, sort_keys=True) + "\n---\n\n# Run\n"


class ActivationAuthorizationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name)
        git(self.repo, "init", "-q")
        git(self.repo, "config", "user.email", "qualification@example.invalid")
        git(self.repo, "config", "user.name", "Qualification Test")
        (self.repo / "backlog/runs").mkdir(parents=True)
        self.run = run_value()
        (self.repo / "backlog/runs/BGOW-RUN-001.md").write_text(
            markdown_run(self.run), encoding="utf-8"
        )
        git(self.repo, "add", "backlog/runs/BGOW-RUN-001.md")
        git(self.repo, "commit", "-q", "-m", "test: add planned run")
        self.commit = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "branch", "campaign/BGOW-RUN-001")
        manifest = self.run["manifest"]
        self.authorization = {
            "schema_version": 1,
            "kind": "activation-authorization",
            "authorization_digest": "",
            "authorization_id": "BGOW-AUTH-001",
            "run_id": manifest["run_id"],
            "manifest_digest": manifest["manifest_digest"],
            "manifest_commit": self.commit,
            "campaign_branch": manifest["campaign_branch"],
            "scope_kind": manifest["scope_kind"],
            "scope_digest": manifest["release_scope_digest"],
            "spec_snapshot_digest": manifest["spec_snapshot_digest"],
            "environment_qualification_digest": manifest["environment_qualification_digest"],
            "runtime_selection_digest": manifest["runtime_selection_digest"],
            "required_qualification": manifest["required_qualification"],
            "authorized_by": "human-owner",
            "authorized_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-12-31T00:00:00Z",
            "decision": "AUTHORIZED",
            "reason": "bounded supervised qualification pilot",
        }
        self.rehash()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def rehash(self) -> None:
        material = {
            key: value
            for key, value in self.authorization.items()
            if key not in {"$schema", "authorization_digest"}
        }
        self.authorization["authorization_digest"] = validator.canonical_digest(material)

    def validate(self, *, unlocked: bool = False) -> dict:
        lock = {
            "status": "UNLOCKED" if unlocked else "LOCKED",
            "unlock_implementation": "IMPLEMENTED" if unlocked else "NOT_IMPLEMENTED",
        }
        return validator.validate_authorization(
            self.authorization,
            self.run,
            repo=self.repo,
            now=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc),
            schema_path=SCHEMA,
            activation_lock=lock,
            require_remote_branch=False,
        )

    def test_valid_authorization_does_not_bypass_r0_lock(self) -> None:
        report = self.validate()
        self.assertEqual(report["status"], "AUTHORIZATION_VALID")
        self.assertFalse(report["activation_authorized"])
        self.assertEqual(report["manifest_commit"], self.commit)

    def test_even_unlocked_marker_does_not_implement_activation(self) -> None:
        report = self.validate(unlocked=True)
        self.assertTrue(report["activation_lock_allows_future_gate"])
        self.assertFalse(report["activation_authorized"])

    def test_rejects_digest_forgery(self) -> None:
        self.authorization["reason"] = "changed after review"
        with self.assertRaisesRegex(validator.AuthorizationError, "authorization_digest"):
            self.validate()

    def test_rejects_run_binding_mismatch(self) -> None:
        self.authorization["scope_digest"] = "sha256:" + "9" * 64
        self.rehash()
        with self.assertRaisesRegex(validator.AuthorizationError, "scope_digest differs"):
            self.validate()

    def test_rejects_expired_authorization(self) -> None:
        self.authorization["expires_at"] = "2026-02-01T00:00:00Z"
        self.rehash()
        with self.assertRaisesRegex(validator.AuthorizationError, "expired"):
            self.validate()

    def test_rejects_commit_without_exact_manifest(self) -> None:
        mutated = copy.deepcopy(self.run)
        mutated["manifest"]["max_attempts_total"] = 9
        mutated["manifest"]["manifest_digest"] = validator.canonical_digest(
            {
                key: value
                for key, value in mutated["manifest"].items()
                if key != "manifest_digest"
            }
        )
        self.run = mutated
        self.authorization["manifest_digest"] = mutated["manifest"]["manifest_digest"]
        self.rehash()
        with self.assertRaisesRegex(validator.AuthorizationError, "exact authorized manifest"):
            self.validate()

    def test_rejects_placeholder_authority_even_when_rehashed(self) -> None:
        self.authorization["authorized_by"] = "REPLACE_WITH_HUMAN_AUTHORITY"
        self.rehash()
        with self.assertRaisesRegex(validator.AuthorizationError, "authorized_by"):
            self.validate()

    def test_rejects_self_consistent_authorization_over_forged_manifest_digest(self) -> None:
        self.run["manifest"]["max_attempts_total"] = 9
        # Keep the old manifest digest and bind the authorization to that same
        # forged value. Exact binding alone must not replace digest replay.
        self.rehash()
        with self.assertRaisesRegex(validator.AuthorizationError, "manifest_digest"):
            self.validate()

    def test_fake_remote_tracking_ref_is_not_remote_proof(self) -> None:
        git(
            self.repo,
            "update-ref",
            "refs/remotes/origin/campaign/BGOW-RUN-001",
            self.commit,
        )
        lock = {"status": "LOCKED", "unlock_implementation": "NOT_IMPLEMENTED"}
        with self.assertRaisesRegex(validator.AuthorizationError, "at origin"):
            validator.validate_authorization(
                self.authorization,
                self.run,
                repo=self.repo,
                now=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc),
                schema_path=SCHEMA,
                activation_lock=lock,
            )

    def test_exact_branch_head_is_resolved_from_origin(self) -> None:
        origin = self.repo / ".test-origin.git"
        subprocess.run(
            ["git", "init", "--bare", "-q", str(origin)],
            check=True,
            capture_output=True,
            text=True,
        )
        git(self.repo, "remote", "add", "origin", str(origin))
        git(
            self.repo,
            "push",
            "-q",
            "origin",
            "campaign/BGOW-RUN-001:campaign/BGOW-RUN-001",
        )
        lock = {"status": "LOCKED", "unlock_implementation": "NOT_IMPLEMENTED"}

        report = validator.validate_authorization(
            self.authorization,
            self.run,
            repo=self.repo,
            now=dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc),
            schema_path=SCHEMA,
            activation_lock=lock,
        )

        self.assertEqual(report["campaign_branch_head"], self.commit)
        self.assertFalse(report["activation_authorized"])

    def test_manifest_git_replay_ignores_replace_refs(self) -> None:
        replacement = copy.deepcopy(self.run)
        replacement["manifest"]["max_attempts_total"] = 9
        replacement["manifest"]["manifest_digest"] = validator.canonical_digest(
            {
                key: value
                for key, value in replacement["manifest"].items()
                if key != "manifest_digest"
            }
        )
        (self.repo / "backlog/runs/BGOW-RUN-001.md").write_text(
            markdown_run(replacement), encoding="utf-8"
        )
        git(self.repo, "add", "backlog/runs/BGOW-RUN-001.md")
        git(self.repo, "commit", "-q", "-m", "test: replacement manifest")
        replacement_commit = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "replace", self.commit, replacement_commit)
        ordinary = git(self.repo, "show", f"{self.commit}:backlog/runs/BGOW-RUN-001.md")
        self.assertIn('"max_attempts_total": 9', ordinary)

        report = self.validate()

        self.assertEqual(report["manifest_commit"], self.commit)
        self.assertFalse(report["activation_authorized"])


if __name__ == "__main__":
    unittest.main()
