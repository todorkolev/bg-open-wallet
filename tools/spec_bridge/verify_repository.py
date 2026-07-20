#!/usr/bin/env python3
"""Validate repository wiring shared by docs, spec bridge and automation."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.spec_bridge import compile_bootstrap_scope as bootstrap_compiler  # noqa: E402
from tools.spec_bridge import compile_scope as scope_compiler  # noqa: E402
from tools.spec_bridge import export_spec_snapshot as exporter  # noqa: E402


WORKFLOW_DIRECTORY = ROOT / ".github/workflows"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
INSTRUCTION_SYSTEM_SOURCE_RE = re.compile(r"(?<![A-Za-z0-9_.-])(?:docs|baseline)/")
DIRECT_SYSTEM_SOURCE_PATTERNS = (
    re.compile(r'''\bROOT\s*/\s*["'](?:docs|baseline)(?:/|["'])'''),
    re.compile(r'''\bROOT\.joinpath\(\s*["'](?:docs|baseline)(?:/|["'])'''),
    re.compile(r'''\bPath\(\s*["'](?:docs|baseline)(?:/|["'])'''),
    re.compile(r'''["']git["'][^\n]*(?:["'](?:docs|baseline)(?:/|["']))'''),
)


def contains_direct_system_source_reference(text: str) -> bool:
    return any(pattern.search(text) for pattern in DIRECT_SYSTEM_SOURCE_PATTERNS)


def normalized_repository_url(value: str) -> str:
    return value.removesuffix(".git").rstrip("/")


def workflow_uses(path: Path, errors: list[str]) -> list[str] | None:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        yaml = None

    if yaml is not None:
        try:
            root = yaml.safe_load(path.read_text(encoding="utf-8"))
        except OSError as exc:
            errors.append(f"{path.relative_to(ROOT)}: {exc}")
            return None
        except yaml.YAMLError as exc:
            detail = str(exc).strip().splitlines()
            errors.append(
                f"{path.relative_to(ROOT)}: invalid YAML: "
                + (detail[-1] if detail else "unknown YAML parser error")
            )
            return None

        uses: list[str] = []

        def walk(node: object) -> None:
            if isinstance(node, dict):
                for key, value in node.items():
                    if str(key) == "uses":
                        if isinstance(value, str):
                            uses.append(value)
                        else:
                            errors.append(
                                f"{path.relative_to(ROOT)}: invalid YAML: "
                                "'uses' value must be a string"
                            )
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)

        walk(root)
        return uses

    reader = (
        "require 'yaml'; begin; content=File.read(ARGV.fetch(0)); begin; "
        "root=YAML.safe_load(content, aliases: true); rescue ArgumentError; "
        "root=YAML.safe_load(content, [], [], true); end; rescue Psych::SyntaxError => error; "
        "warn(error.message); exit(2); end; "
        "walk=nil; walk=lambda do |node|; case node; when Hash; "
        "node.each { |key,value| puts(value) if key.to_s == 'uses'; walk.call(value) }; "
        "when Array; node.each { |value| walk.call(value) }; end; end; walk.call(root)"
    )
    try:
        result = subprocess.run(
            ["ruby", "-e", reader, str(path)],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        errors.append(f"workflow YAML parser is unavailable: {exc}")
        return None
    if result.returncode:
        detail = (result.stderr or result.stdout).strip().splitlines()
        errors.append(
            f"{path.relative_to(ROOT)}: invalid YAML: "
            + (detail[-1] if detail else "unknown YAML parser error")
        )
        return None
    return result.stdout.splitlines()


def validate_workflows(errors: list[str]) -> None:
    try:
        lock = tomllib.loads((ROOT / "baseline/versions.lock").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        errors.append(f"baseline/versions.lock: {exc}")
        return
    tooling = lock.get("tooling")
    if not isinstance(tooling, list):
        errors.append("baseline/versions.lock: tooling must be an array")
        return
    controlled: dict[str, str] = {}
    for item in tooling:
        if not isinstance(item, dict):
            errors.append("baseline/versions.lock: tooling row must be an object")
            continue
        repository = item.get("repository")
        commit = item.get("commit")
        if not isinstance(repository, str) or not isinstance(commit, str):
            continue
        normalized = normalized_repository_url(repository)
        if normalized.startswith("https://github.com/"):
            controlled[normalized.removeprefix("https://github.com/")] = commit

    workflow_paths = sorted(
        set(WORKFLOW_DIRECTORY.rglob("*.yml"))
        | set(WORKFLOW_DIRECTORY.rglob("*.yaml"))
    )
    if not workflow_paths:
        errors.append(".github/workflows: no workflows found")
        return
    used: Counter[str] = Counter()
    parser_failed = False
    for path in workflow_paths:
        tokens = workflow_uses(path, errors)
        if tokens is None:
            parser_failed = True
            continue
        for token in tokens:
            location = str(path.relative_to(ROOT))
            if token.startswith("./"):
                if not (ROOT / token).exists():
                    errors.append(f"{location}: missing local action/workflow {token!r}")
                continue
            match = re.fullmatch(r"([^@\s]+)@([^@\s]+)", token)
            if match is None:
                errors.append(f"{location}: malformed or unpinned uses entry {token!r}")
                continue
            action_path, commit = match.groups()
            repository = "/".join(action_path.split("/")[:2])
            expected = controlled.get(repository)
            if expected is None:
                errors.append(f"baseline/versions.lock: workflow action {repository!r} is not controlled")
                continue
            used[repository] += 1
            if not SHA_RE.fullmatch(commit):
                errors.append(f"{location}: {repository!r} is not pinned by full SHA")
            elif commit != expected:
                errors.append(f"{location}: action pin for {repository!r} differs from baseline/versions.lock")
    if not parser_failed:
        for repository in sorted(set(controlled) - set(used)):
            errors.append(f".github/workflows: controlled action {repository!r} is unused")

    verification_path = ROOT / ".github/workflows/docs.yml"
    try:
        text = verification_path.read_text(encoding="utf-8")
    except OSError as exc:
        errors.append(f"{verification_path.relative_to(ROOT)}: {exc}")
        return
    if re.search(r"^\s+paths:\s*$", text, re.MULTILINE):
        errors.append(".github/workflows/docs.yml: verification workflow must not use path filters")
    for command in ("make verify-docs", "make verify-spec-bridge", "make verify-automation"):
        if len(re.findall(rf"^\s*run:\s*{re.escape(command)}\s*$", text, re.MULTILINE)) != 1:
            errors.append(f".github/workflows/docs.yml: expected one independent `{command}` job")
    if re.search(r"^\s+needs:\s*", text, re.MULTILINE):
        errors.append(".github/workflows/docs.yml: leaf verification jobs must not depend on each other")


def validate_package_boundary(errors: list[str]) -> None:
    executable_paths = sorted((ROOT / "automation").rglob("*.py"))
    executable_paths.extend(
        path for path in (ROOT / "automation/bin").rglob("*") if path.is_file()
    )
    for path in executable_paths:
        text = path.read_text(encoding="utf-8")
        if contains_direct_system_source_reference(text):
            errors.append(
                f"{path.relative_to(ROOT)}: automation executable contains a direct docs/baseline source literal; use snapshot sources"
            )
    instruction_paths = sorted((ROOT / "automation/roles").glob("*.md"))
    instruction_paths.extend(sorted((ROOT / "automation/skills").glob("*/SKILL.md")))
    for path in instruction_paths:
        if INSTRUCTION_SYSTEM_SOURCE_RE.search(path.read_text(encoding="utf-8")):
            errors.append(
                f"{path.relative_to(ROOT)}: canonical agent instructions hard-code docs/baseline layout; use snapshot sources"
            )
    exporter_text = (ROOT / "tools/spec_bridge/export_spec_snapshot.py").read_text(encoding="utf-8")
    if re.search(r"(?:from|import)\s+automation", exporter_text):
        errors.append("tools/spec_bridge: producer must not import the automation consumer")


def validate_shared_assets(errors: list[str]) -> None:
    schema_path = ROOT / "backlog/schemas/spec-snapshot.schema.json"
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"{schema_path.relative_to(ROOT)}: {exc}")
        return
    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        errors.append("backlog/schemas/spec-snapshot.schema.json: expected JSON Schema 2020-12")
    properties = schema.get("properties")
    version = properties.get("schema_version") if isinstance(properties, dict) else None
    if not isinstance(version, dict) or version.get("const") != 2:
        errors.append("backlog/schemas/spec-snapshot.schema.json: expected snapshot schema_version 2")
        return
    expected_top_level = {
        "schema_version", "kind", "snapshot_digest", "source_refs", "catalogs",
        "blockers", "baseline_artifacts", "sources", "quality_gates",
    }
    if set(schema.get("required", [])) != expected_top_level:
        errors.append("backlog/schemas/spec-snapshot.schema.json: v2 top-level required keys differ")
    catalogs = properties.get("catalogs")
    expected_catalogs = {
        "work_packages", "requirements", "acceptance_criteria", "contracts",
        "questions", "decisions", "release_profiles", "capabilities",
        "components", "integrations", "risks", "controls", "traceability",
        "whole_release_gates",
    }
    if not isinstance(catalogs, dict) or set(catalogs.get("required", [])) != expected_catalogs:
        errors.append("backlog/schemas/spec-snapshot.schema.json: v2 catalog contract differs")
    definitions = schema.get("$defs")
    profile = definitions.get("releaseProfile") if isinstance(definitions, dict) else None
    if not isinstance(profile, dict) or "disabled_acceptance_ids" not in profile.get("required", []):
        errors.append(
            "backlog/schemas/spec-snapshot.schema.json: release profiles require disabled_acceptance_ids"
        )

    bootstrap_contracts = {
        "bootstrap-plan.schema.json": {
            "schema_version", "kind", "scope_class", "authorizes_release",
            "spec_snapshot_digest", "allowed_work_packages", "obligations",
            "plan_content_digest", "review", "bootstrap_plan_digest",
        },
        "bootstrap-scope.schema.json": {
            "schema_version", "kind", "status", "scope_class",
            "authorizes_release", "bootstrap_scope_digest",
            "bootstrap_plan_digest", "spec_snapshot_digest",
            "allowed_work_packages", "obligations", "blockers",
        },
    }
    for filename, expected_required in bootstrap_contracts.items():
        bootstrap_path = ROOT / "backlog/schemas" / filename
        try:
            bootstrap_schema = json.loads(bootstrap_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{bootstrap_path.relative_to(ROOT)}: {exc}")
            continue
        if bootstrap_schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            errors.append(f"backlog/schemas/{filename}: expected JSON Schema 2020-12")
        if set(bootstrap_schema.get("required", [])) != expected_required:
            errors.append(f"backlog/schemas/{filename}: top-level required keys differ")


def validate_stored_snapshots(errors: list[str]) -> None:
    reader = exporter.GitReader(ROOT)
    try:
        directory = exporter.strict_worktree_path(
            ROOT, "backlog/snapshots", require_file=False
        )
    except ValueError as exc:
        errors.append(f"backlog/snapshots: {exc}")
        return
    if directory.exists() and not directory.is_dir():
        errors.append("backlog/snapshots: canonical snapshot location must be a directory")
        return
    for path in sorted(directory.glob("*.json")):
        try:
            exporter.validate_snapshot_file(path, reader)
        except ValueError as exc:
            errors.append(f"{path.relative_to(ROOT)}: {exc}")


def validate_stored_scopes(errors: list[str]) -> None:
    """Deterministically replay every durable scope from its Git-pinned snapshot."""

    reader = exporter.GitReader(ROOT)
    try:
        directory = exporter.strict_worktree_path(
            ROOT, "backlog/scopes", require_file=False
        )
        snapshot_directory = exporter.strict_worktree_path(
            ROOT, "backlog/snapshots", require_file=False
        )
    except ValueError as exc:
        errors.append(f"backlog/scopes: {exc}")
        return
    if directory.exists() and not directory.is_dir():
        errors.append("backlog/scopes: canonical scope location must be a directory")
        return
    for path in sorted(directory.glob("*.json")):
        try:
            scope_compiler.validate_scope_file(
                path,
                snapshot_directory=snapshot_directory,
                snapshot_reader=reader,
            )
        except ValueError as exc:
            errors.append(f"{path.relative_to(ROOT)}: {exc}")


def validate_stored_bootstrap_artifacts(errors: list[str]) -> None:
    """Replay every durable reviewed bootstrap plan and READY bootstrap scope."""

    reader = exporter.GitReader(ROOT)
    try:
        plan_directory = exporter.strict_worktree_path(
            ROOT, "backlog/bootstrap-plans", require_file=False
        )
        scope_directory = exporter.strict_worktree_path(
            ROOT, "backlog/bootstrap-scopes", require_file=False
        )
        snapshot_directory = exporter.strict_worktree_path(
            ROOT, "backlog/snapshots", require_file=False
        )
    except ValueError as exc:
        errors.append(f"backlog/bootstrap-scopes: {exc}")
        return
    for directory, label in (
        (plan_directory, "backlog/bootstrap-plans"),
        (scope_directory, "backlog/bootstrap-scopes"),
    ):
        if directory.exists() and not directory.is_dir():
            errors.append(f"{label}: canonical location must be a directory")
            return
    for path in sorted(plan_directory.glob("*.json")):
        try:
            plan = bootstrap_compiler.validate_plan_file(path)
            snapshot_digest = str(plan["spec_snapshot_digest"])
            snapshot_path = snapshot_directory / (
                snapshot_digest.removeprefix("sha256:") + ".json"
            )
            snapshot = exporter.validate_snapshot_file(snapshot_path, reader)
            if snapshot.get("snapshot_digest") != snapshot_digest:
                raise ValueError(
                    "reviewed bootstrap plan is bound to a different snapshot"
                )
        except ValueError as exc:
            errors.append(f"{path.relative_to(ROOT)}: {exc}")
    for path in sorted(scope_directory.glob("*.json")):
        try:
            bootstrap_compiler.validate_scope_file(
                path,
                snapshot_directory=snapshot_directory,
                plan_directory=plan_directory,
                snapshot_reader=reader,
            )
        except ValueError as exc:
            errors.append(f"{path.relative_to(ROOT)}: {exc}")


def validate_diff(errors: list[str]) -> None:
    for args in (("diff", "--check"), ("diff", "--cached", "--check")):
        result = subprocess.run(
            ["git", "-C", str(ROOT), *args],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode:
            errors.extend(line for line in (result.stdout or result.stderr).splitlines() if line)


def main() -> int:
    errors: list[str] = []
    validate_workflows(errors)
    validate_package_boundary(errors)
    validate_shared_assets(errors)
    validate_stored_snapshots(errors)
    validate_stored_scopes(errors)
    validate_stored_bootstrap_artifacts(errors)
    validate_diff(errors)
    if errors:
        for item in errors:
            print(f"ERROR: {item}", file=sys.stderr)
        print(f"Repository bridge validation failed with {len(errors)} error(s).", file=sys.stderr)
        return 1
    print("Validated spec bridge and repository verification wiring.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
