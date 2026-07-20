#!/usr/bin/env python3
"""Validate one human activation authorization without activating a run.

The authorization is bound to the exact immutable run manifest and to the Git
commit that contained the reviewed PLANNED run.  This module is deliberately
read-only.  A valid authorization is reported as structurally valid but never
as permission to activate; a separate reviewed state-mutation gate is required
even after a future lock change.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import json_schema as checked_json_schema  # noqa: E402


class AuthorizationError(ValueError):
    """The proposed authorization is malformed, stale, or not Git-bound."""


PLACEHOLDER_TEXT = {"TBD", "TODO", "UNKNOWN", "N/A", "NONE"}


def strict_json_loads(text: str) -> object:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        value: dict[str, object] = {}
        for key, item in pairs:
            if key in value:
                raise AuthorizationError(f"duplicate JSON object key: {key!r}")
            value[key] = item
        return value

    def reject_constant(token: str) -> object:
        raise AuthorizationError(f"non-finite JSON number is not allowed: {token}")

    try:
        return json.loads(
            text,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise AuthorizationError(f"invalid JSON: {exc}") from exc


def canonical_digest(value: object) -> str:
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise AuthorizationError(f"value is not canonical JSON: {exc}") from exc
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def parse_front_matter(text: str, label: str) -> dict[str, Any]:
    if not text.startswith("---\n") or "\n---\n" not in text[4:]:
        raise AuthorizationError(f"{label} has invalid JSON front matter")
    raw, _ = text[4:].split("\n---\n", 1)
    value = strict_json_loads(raw)
    if not isinstance(value, dict):
        raise AuthorizationError(f"{label} front matter must be an object")
    return value


def load_run(path: Path) -> dict[str, Any]:
    try:
        return parse_front_matter(path.read_text(encoding="utf-8"), str(path))
    except OSError as exc:
        raise AuthorizationError(f"cannot read run {path}: {exc}") from exc


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = strict_json_loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise AuthorizationError(f"cannot read {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise AuthorizationError(f"{path} must contain a JSON object")
    return value


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("GIT_CONFIG_")
        and key
        not in {
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_COMMON_DIR",
            "GIT_CONFIG",
            "GIT_CEILING_DIRECTORIES",
            "GIT_DISCOVERY_ACROSS_FILESYSTEM",
            "GIT_DIR",
            "GIT_EXEC_PATH",
            "GIT_GLOB_PATHSPECS",
            "GIT_GRAFT_FILE",
            "GIT_ICASE_PATHSPECS",
            "GIT_INDEX_FILE",
            "GIT_LITERAL_PATHSPECS",
            "GIT_NAMESPACE",
            "GIT_NOGLOB_PATHSPECS",
            "GIT_OBJECT_DIRECTORY",
            "GIT_PREFIX",
            "GIT_REPLACE_REF_BASE",
            "GIT_SHALLOW_FILE",
            "GIT_WORK_TREE",
        }
    }
    environment.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_GRAFT_FILE": os.devnull,
            "GIT_LITERAL_PATHSPECS": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GCM_INTERACTIVE": "never",
            "LC_ALL": "C",
        }
    )
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=False,
        capture_output=True,
        text=True,
        env=environment,
    )
    if check and result.returncode:
        detail = (result.stderr or result.stdout).strip()
        raise AuthorizationError(
            f"Git command failed: git {' '.join(args)}"
            + (f": {detail}" if detail else "")
        )
    return result


def _parse_timestamp(value: object, label: str) -> dt.datetime:
    if not isinstance(value, str):
        raise AuthorizationError(f"{label} must be an RFC3339 UTC timestamp")
    try:
        parsed = dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=dt.timezone.utc
        )
    except ValueError as exc:
        raise AuthorizationError(f"{label} must be an RFC3339 UTC timestamp") from exc
    return parsed


def _scope_digest(manifest: dict[str, Any]) -> object:
    if "scope_digest" in manifest:
        return manifest.get("scope_digest")
    return manifest.get("release_scope_digest")


def _require_reviewed_text(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or value != value.strip()
        or value.upper() in PLACEHOLDER_TEXT
        or value.startswith("REPLACE_WITH_")
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise AuthorizationError(f"{label} must be non-placeholder reviewed text")
    return value


def _validate_schema(value: dict[str, Any], schema_path: Path) -> None:
    try:
        schema = strict_json_loads(schema_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise AuthorizationError(f"cannot read authorization schema: {exc}") from exc
    try:
        issues = checked_json_schema.validate(value, schema)
    except checked_json_schema.SchemaError as exc:
        raise AuthorizationError(f"authorization schema is unsupported: {exc}") from exc
    if issues:
        raise AuthorizationError(
            "authorization schema validation failed: "
            + "; ".join(str(issue) for issue in issues)
        )


def validate_authorization(
    authorization: dict[str, Any],
    run: dict[str, Any],
    *,
    repo: Path = ROOT,
    now: dt.datetime | None = None,
    schema_path: Path | None = None,
    activation_lock: dict[str, Any] | None = None,
    require_remote_branch: bool = True,
) -> dict[str, Any]:
    """Validate exact bindings and return a non-mutating authorization report."""

    repo = repo.resolve()
    top_level = Path(_git(repo, "rev-parse", "--show-toplevel").stdout.strip()).resolve()
    if top_level != repo:
        raise AuthorizationError("repo must be the exact Git repository top level")
    schema_path = schema_path or repo / "automation/schemas/activation-authorization.schema.json"
    _validate_schema(authorization, schema_path)

    material = {
        key: value
        for key, value in authorization.items()
        if key not in {"$schema", "authorization_digest"}
    }
    expected_digest = canonical_digest(material)
    if authorization.get("authorization_digest") != expected_digest:
        raise AuthorizationError("authorization_digest does not match canonical authorization")

    manifest = run.get("manifest")
    execution = run.get("execution")
    if (
        run.get("schema_version") not in {3, 4}
        or run.get("kind") != "run"
        or not isinstance(manifest, dict)
        or not isinstance(execution, dict)
    ):
        raise AuthorizationError("run must contain manifest and execution objects")
    if execution.get("state") not in {"PLANNED", "VALIDATED"}:
        raise AuthorizationError("authorization may bind only a PLANNED or VALIDATED run")

    bindings = {
        "run_id": manifest.get("run_id"),
        "manifest_digest": manifest.get("manifest_digest"),
        "campaign_branch": manifest.get("campaign_branch"),
        "scope_kind": manifest.get("scope_kind"),
        "scope_digest": _scope_digest(manifest),
        "spec_snapshot_digest": manifest.get("spec_snapshot_digest"),
        "environment_qualification_digest": manifest.get("environment_qualification_digest"),
        "runtime_selection_digest": manifest.get("runtime_selection_digest"),
        "required_qualification": manifest.get("required_qualification"),
    }
    for key, expected in bindings.items():
        if authorization.get(key) != expected:
            raise AuthorizationError(f"authorization {key} differs from immutable run manifest")

    manifest_digest = canonical_digest(
        {key: value for key, value in manifest.items() if key != "manifest_digest"}
    )
    if manifest.get("manifest_digest") != manifest_digest:
        raise AuthorizationError("run manifest_digest does not match canonical manifest content")

    _require_reviewed_text(authorization.get("authorized_by"), "authorized_by")
    _require_reviewed_text(authorization.get("reason"), "reason")

    authorized_at = _parse_timestamp(authorization.get("authorized_at"), "authorized_at")
    expires_at = _parse_timestamp(authorization.get("expires_at"), "expires_at")
    if expires_at <= authorized_at:
        raise AuthorizationError("expires_at must be after authorized_at")
    current_time = now or dt.datetime.now(dt.timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=dt.timezone.utc)
    current_time = current_time.astimezone(dt.timezone.utc)
    if current_time < authorized_at:
        raise AuthorizationError("authorization is not yet valid")
    if current_time >= expires_at:
        raise AuthorizationError("authorization has expired")

    commit = authorization["manifest_commit"]
    commit_type = _git(repo, "cat-file", "-t", commit).stdout.strip()
    if commit_type != "commit":
        raise AuthorizationError("manifest_commit is not a Git commit object")
    run_id = authorization["run_id"]
    run_path = f"backlog/runs/{run_id}.md"
    reviewed_text = _git(repo, "show", f"{commit}:{run_path}").stdout
    reviewed_run = parse_front_matter(reviewed_text, f"{commit}:{run_path}")
    reviewed_manifest = reviewed_run.get("manifest")
    reviewed_execution = reviewed_run.get("execution")
    if reviewed_manifest != manifest:
        raise AuthorizationError("manifest_commit does not contain the exact authorized manifest")
    if not isinstance(reviewed_execution, dict) or reviewed_execution.get("state") != "PLANNED":
        raise AuthorizationError("manifest_commit must contain the run in PLANNED state")

    branch = authorization["campaign_branch"]
    if _git(repo, "check-ref-format", f"refs/heads/{branch}", check=False).returncode:
        raise AuthorizationError("campaign_branch is not a canonical Git branch")
    if require_remote_branch:
        remote = _git(repo, "config", "--get", "remote.origin.url", check=False)
        remote_url = remote.stdout.strip()
        if (
            remote.returncode
            or not remote_url
            or remote_url.startswith("-")
            or remote_url.startswith("ext::")
            or any(ord(character) < 32 or ord(character) == 127 for character in remote_url)
        ):
            raise AuthorizationError("campaign branch is not available at origin")
        branch_ref = f"refs/heads/{branch}"
        branch_result = _git(
            repo,
            "ls-remote",
            "--exit-code",
            remote_url,
            branch_ref,
            check=False,
        )
        remote_rows = [
            row.split("\t", 1)
            for row in branch_result.stdout.splitlines()
            if "\t" in row
        ]
        if (
            branch_result.returncode
            or len(remote_rows) != 1
            or remote_rows[0][1] != branch_ref
            or not re.fullmatch(r"[0-9a-f]{40}", remote_rows[0][0])
        ):
            raise AuthorizationError("campaign branch is not available at origin")
        branch_head = remote_rows[0][0]
    else:
        branch_ref = f"refs/heads/{branch}"
        branch_result = _git(repo, "rev-parse", "--verify", branch_ref, check=False)
        if branch_result.returncode:
            branch_ref = f"refs/remotes/origin/{branch}"
            branch_result = _git(repo, "rev-parse", "--verify", branch_ref, check=False)
        if branch_result.returncode:
            raise AuthorizationError("campaign branch is not available locally or at origin")
        branch_head = branch_result.stdout.strip()
    if _git(repo, "merge-base", "--is-ancestor", commit, branch_head, check=False).returncode:
        raise AuthorizationError("manifest_commit is not an ancestor of the campaign branch")

    if activation_lock is None:
        activation_lock = load_json(repo / "automation/environment/activation-lock.json")
    locked = not (
        activation_lock.get("status") == "UNLOCKED"
        and activation_lock.get("unlock_implementation") == "IMPLEMENTED"
    )
    return {
        "status": "AUTHORIZATION_VALID",
        "authorization_valid": True,
        "authorization_digest": expected_digest,
        "run_id": run_id,
        "manifest_commit": commit,
        "campaign_branch_head": branch_head,
        "expires_at": authorization["expires_at"],
        # This module is evidence validation, not the separately reviewed
        # activation/state-mutation implementation.  Even an injected future
        # unlock marker cannot turn this read-only report into authority.
        "activation_authorized": False,
        "activation_lock_allows_future_gate": not locked,
        "activation_lock_status": activation_lock.get("status"),
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("authorization", type=Path)
    parser.add_argument("run", type=Path)
    parser.add_argument("--repo", type=Path, default=ROOT)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        report = validate_authorization(
            load_json(args.authorization),
            load_run(args.run),
            repo=args.repo,
        )
    except (AuthorizationError, OSError, ValueError) as exc:
        print(f"activation-authorization: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
    if not report["activation_authorized"]:
        print("Activation remains locked; no run or Git state was changed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
