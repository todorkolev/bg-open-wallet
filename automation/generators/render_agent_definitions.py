#!/usr/bin/env python3
"""Render provider-native agent definitions from canonical role Markdown."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
AUTOMATION = ROOT / "automation"
GENERATOR_VERSION = "1"
GENERATED_MARKER = "GENERATED FILE. DO NOT EDIT."
EXPECTED_OUTPUT_DIRECTORIES = {
    "codex": Path(".codex/agents"),
    "claude": Path(".claude/agents"),
}


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def load_role(role_id: str) -> tuple[dict, str, bytes]:
    path = AUTOMATION / "roles" / f"{role_id}.md"
    raw = path.read_bytes()
    text = raw.decode("utf-8")
    if not text.startswith("---\n"):
        raise ValueError(f"{path.relative_to(ROOT)}: missing JSON front matter")
    try:
        metadata_text, body = text[4:].split("\n---\n", 1)
    except ValueError as exc:
        raise ValueError(
            f"{path.relative_to(ROOT)}: unterminated JSON front matter"
        ) from exc
    metadata = json.loads(metadata_text)
    if metadata.get("id") != role_id:
        raise ValueError(f"{path.relative_to(ROOT)}: role id mismatch")
    return metadata, body.strip() + "\n", raw


def source_digest(raw_role: bytes, mapping: dict) -> str:
    canonical_mapping = json.dumps(
        mapping, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(raw_role + b"\0" + canonical_mapping).hexdigest()


def render_codex(role_id: str, metadata: dict, body: str, mapping: dict, digest: str) -> str:
    skill_path = f"automation/skills/{mapping['skill']}/SKILL.md"
    instructions = (
        body.rstrip()
        + "\n\nBefore task actions, read and follow the canonical skill at "
        + f"`{skill_path}`.\n"
    )
    if "'''" in instructions:
        raise ValueError(f"{role_id}: role body cannot contain triple single quotes")
    return (
        f"# {GENERATED_MARKER}\n"
        f"# source: automation/roles/{role_id}.md\n"
        f"# render-input-sha256: {digest}\n"
        f"# generator-version: {GENERATOR_VERSION}\n\n"
        f"name = {json.dumps(mapping['name'], ensure_ascii=False)}\n"
        f"description = {json.dumps(metadata['description'], ensure_ascii=False)}\n"
        "developer_instructions = '''\n"
        f"{instructions}'''\n"
    )


def render_claude(role_id: str, metadata: dict, body: str, mapping: dict, digest: str) -> str:
    return (
        "---\n"
        f"# {GENERATED_MARKER}\n"
        f"# source: automation/roles/{role_id}.md\n"
        f"# render-input-sha256: {digest}\n"
        f"# generator-version: {GENERATOR_VERSION}\n"
        f"name: {mapping['name']}\n"
        f"description: {json.dumps(metadata['description'], ensure_ascii=False)}\n"
        "skills:\n"
        f"  - {mapping['skill']}\n"
        "---\n\n"
        f"{body}"
    )


def expected_outputs() -> dict[Path, str]:
    outputs: dict[Path, str] = {}
    for provider_path in sorted((AUTOMATION / "providers").glob("*.json")):
        provider = load_json(provider_path)
        provider_name = provider["provider"]
        expected_directory = EXPECTED_OUTPUT_DIRECTORIES.get(provider_name)
        if expected_directory is None:
            raise ValueError(f"unsupported provider: {provider_name}")
        if Path(provider["output_directory"]) != expected_directory:
            raise ValueError(
                f"{provider_path.relative_to(ROOT)}: output_directory must be "
                f"{expected_directory}"
            )
        output_directory = ROOT / expected_directory
        for role_id, mapping in sorted(provider["roles"].items()):
            filename = mapping["filename"]
            if Path(filename).name != filename:
                raise ValueError(
                    f"{provider_path.relative_to(ROOT)}: {role_id} filename must be a basename"
                )
            metadata, body, raw = load_role(role_id)
            if metadata["skill"] != mapping["skill"]:
                raise ValueError(
                    f"{provider_path.relative_to(ROOT)}: {role_id} skill differs from role"
                )
            digest = source_digest(raw, mapping)
            if provider_name == "codex":
                rendered = render_codex(role_id, metadata, body, mapping, digest)
            elif provider_name == "claude":
                rendered = render_claude(role_id, metadata, body, mapping, digest)
            outputs[output_directory / filename] = rendered
    return outputs


def check(outputs: dict[Path, str]) -> list[str]:
    errors: list[str] = []
    for path, expected in outputs.items():
        if not path.is_file():
            errors.append(f"missing generated adapter: {path.relative_to(ROOT)}")
        elif path.read_text(encoding="utf-8") != expected:
            errors.append(f"generated adapter drift: {path.relative_to(ROOT)}")

    expected_paths = set(outputs)
    for directory in {path.parent for path in outputs}:
        if not directory.exists():
            continue
        for path in directory.iterdir():
            if not path.is_file() or path in expected_paths:
                continue
            try:
                prefix = path.read_text(encoding="utf-8")[:300]
            except UnicodeDecodeError:
                continue
            if GENERATED_MARKER in prefix:
                errors.append(f"stale generated adapter: {path.relative_to(ROOT)}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    try:
        outputs = expected_outputs()
        if args.check:
            errors = check(outputs)
            if errors:
                for error in errors:
                    print(f"ERROR: {error}", file=sys.stderr)
                return 1
            print(f"Generated agent definitions are current ({len(outputs)} files).")
            return 0

        for path, content in outputs.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            print(f"Rendered {path.relative_to(ROOT)}")
        return 0
    except (KeyError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
