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


def workflow_uses(path: Path, errors: list[str]) -> list[str]:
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
        return []
    if result.returncode:
        detail = (result.stderr or result.stdout).strip().splitlines()
        errors.append(
            f"{path.relative_to(ROOT)}: invalid YAML: "
            + (detail[-1] if detail else "unknown YAML parser error")
        )
        return []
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
    for path in workflow_paths:
        for token in workflow_uses(path, errors):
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


def validate_stored_snapshots(errors: list[str]) -> None:
    reader = exporter.GitReader(ROOT)
    for path in sorted((ROOT / "backlog/snapshots").glob("*.json")):
        try:
            exporter.validate_snapshot_file(path, reader)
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
