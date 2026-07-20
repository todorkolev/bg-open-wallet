#!/usr/bin/env python3
"""Validate the R0 agent-delivery scaffold and Markdown/Git state offline."""

from __future__ import annotations

import hashlib
import json
import math
import re
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIRECTORY = ROOT / "tools"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(TOOLS_DIRECTORY) not in sys.path:
    # Keep direct execution from ``automation/validators`` independent of the
    # caller's PYTHONPATH.
    sys.path.insert(0, str(TOOLS_DIRECTORY))

import json_schema as checked_json_schema  # noqa: E402
import bootstrap_coverage
import readiness
import scope_coverage
from spec_bridge import compile_bootstrap_scope


AUTOMATION = ROOT / "automation"
BACKLOG = ROOT / "backlog"
ROLE_IDS = {"manager", "worker", "reviewer", "security-reviewer"}
SKILL_NAMES = {
    "manage-campaign",
    "implement-task",
    "review-task",
    "recover-run",
    "verify-completion",
}
ACTIVE_RUN_STATES = {"ACTIVATED", "RUNNING", "FINAL_VERIFYING"}
R0_ALLOWED_RUN_STATES = {"PLANNED"}
R0_ALLOWED_TASK_STATES = {"PLANNED", "BLOCKED"}
TASK_STATES = {"PLANNED", "READY", "RUNNING", "VERIFYING", "REWORK", "BLOCKED", "DONE"}
RUN_STATES = {"PLANNED", "VALIDATED", "ACTIVATED", "RUNNING", "FINAL_VERIFYING", "COMPLETE", "BLOCKED", "ABORTED"}
TASK_IMMUTABLE_KEYS = {
    "id", "run_id", "campaign_branch", "manifest_digest", "task_contract_digest",
    "spec_snapshot_digest", "scope_kind", "scope_digest", "work_package",
    "obligation_ids", "component_id", "referenced_ids", "requirement_ids", "acceptance_ids",
    "contract_ids", "control_ids", "whole_release_gate_ids",
    "enforced_disabled_capability_ids", "applicable_dor_ids",
    "applicable_dod_ids", "depends_on",
    "inputs", "outputs", "blocking_decisions", "owned_paths", "forbidden_paths",
    "verification_commands", "evidence_outputs", "risk_class", "reviewer_role",
    "max_attempts", "model_ref",
}
TASK_EXECUTION_KEYS = {
    "state", "attempt", "attempt_id", "base_commit", "branch", "candidate_commit",
    "review_verdict", "integration_commit", "readiness_record_digest", "evidence",
    "failure_class", "failure_details",
}
RUN_MANIFEST_KEYS = {
    "run_id", "generation", "campaign_branch", "manifest_digest",
    "scope_kind", "release_profile_id", "spec_snapshot_digest",
    "scope_digest", "coverage_digest",
    "environment_qualification_digest", "runtime_selection_digest",
    "task_contract_digests", "readiness_record_digests", "task_ids",
    "required_qualification", "max_parallelism", "max_attempts_total",
    "max_wall_time_minutes", "max_cost_units",
}
RUN_EXECUTION_KEYS = {
    "state", "activated_by", "activated_at", "started_at", "finished_at",
    "final_commit", "attempts_used", "cost_units_used", "residual_tasks",
    "failure_class", "failure_details",
}
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
TASK_ID_RE = re.compile(r"^BGOW-[0-9]{3,}$")
RUN_ID_RE = re.compile(r"^BGOW-RUN-[0-9]{3,}$")
CAPABILITY_ID_RE = re.compile(r"^CAP-[0-9]{3}$")
COMPONENT_ID_RE = re.compile(r"^(?:APP|SVC|ADP|PKG|OPS)-[A-Z0-9-]+$")
CONTROL_ID_RE = re.compile(
    r"^(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}-C[0-9]{2,3}$"
)
ACCEPTANCE_ID_RE = re.compile(r"^ACC-[0-9]{3}$")
CONTRACT_ID_RE = re.compile(r"^CTR-[0-9]{3}$")
DECISION_ID_RE = re.compile(r"^DEC-[0-9]{3}$")
RELEASE_PROFILE_ID_RE = re.compile(r"^[A-Z][A-Z0-9-]{1,63}$")
DOR_ID_RE = re.compile(r"^DOR-[0-9]{3}$")
DOD_ID_RE = re.compile(r"^DOD-[0-9]{3}$")
OBLIGATION_KINDS = {
    "IMPLEMENT_CONTROL",
    "VERIFY_ACCEPTANCE",
    "ENFORCE_DISABLED",
    "WHOLE_RELEASE_GATE",
}
PROTECTED_OWNED_SCOPES = {
    ".git/**",
    ".github/**",
    ".agents/**",
    ".claude/**",
    ".codex/**",
    ".gitignore",
    ".gitmodules",
    "AGENTS.md",
    "CLAUDE.md",
    "Makefile",
    "README.md",
    "automation/**",
    "backlog/**",
    "baseline/**",
    "docs/**",
    "scripts/**",
    "tools/spec_bridge/**",
    "upstream/**",
}


def error(errors: list[str], path: Path | str, message: str) -> None:
    if isinstance(path, Path):
        try:
            label = str(path.relative_to(ROOT))
        except ValueError:
            label = str(path)
    else:
        label = path
    errors.append(f"{label}: {message}")


def strict_json_loads(text: str) -> object:
    """Parse the JSON subset used for durable state.

    Python's default decoder accepts duplicate object names and non-finite
    numeric constants.  Neither has a deterministic JSON meaning, so both are
    rejected before any lifecycle validation is attempted.
    """

    def object_without_duplicates(pairs: list[tuple[str, object]]) -> dict:
        value: dict[str, object] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError(f"duplicate object key {key!r}")
            value[key] = item
        return value

    def reject_non_finite(token: str) -> object:
        raise ValueError(f"non-finite number {token!r} is not valid durable JSON")

    return json.loads(
        text,
        object_pairs_hook=object_without_duplicates,
        parse_constant=reject_non_finite,
    )


def require_regular_file(path: Path, errors: list[str]) -> bool:
    try:
        relative = path.relative_to(ROOT)
    except ValueError:
        error(errors, path, "canonical file must remain inside the repository")
        return False
    cursor = ROOT
    for part in relative.parts[:-1]:
        cursor /= part
        if cursor.is_symlink():
            error(errors, path, f"canonical file parent must not be a symlink: {cursor}")
            return False
    try:
        mode = path.lstat().st_mode
    except OSError as exc:
        error(errors, path, f"cannot inspect canonical file: {exc}")
        return False
    if path.is_symlink() or not stat.S_ISREG(mode):
        error(errors, path, "canonical state must be a regular file, not a symlink or special file")
        return False
    return True


def load_json(path: Path, errors: list[str]) -> dict | None:
    if not require_regular_file(path, errors):
        return None
    try:
        value = strict_json_loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        error(errors, path, f"invalid JSON: {exc}")
        return None
    if not isinstance(value, dict):
        error(errors, path, "top-level value must be an object")
        return None
    return value


def load_json_front_matter(path: Path, errors: list[str]) -> tuple[dict, str] | None:
    if not require_regular_file(path, errors):
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        error(errors, path, str(exc))
        return None
    if not text.startswith("---\n"):
        error(errors, path, "missing front matter")
        return None
    try:
        front, body = text[4:].split("\n---\n", 1)
        value = strict_json_loads(front)
    except ValueError as exc:
        error(errors, path, f"front matter must be one JSON object: {exc}")
        return None
    if not isinstance(value, dict):
        error(errors, path, "front matter must be an object")
        return None
    return value, body


_CHECKED_SCHEMA_CACHE: dict[Path, object] = {}


def load_checked_schema(path: Path, errors: list[str]) -> object | None:
    """Load and audit a schema once; unsupported schema evolution fails closed."""

    cached = _CHECKED_SCHEMA_CACHE.get(path)
    if cached is not None:
        return cached
    schema = load_json(path, errors)
    if schema is None:
        return None
    try:
        checked_json_schema.check_schema(schema)
    except checked_json_schema.SchemaError as exc:
        error(errors, path, f"unsupported or invalid checked-in schema: {exc}")
        return None
    _CHECKED_SCHEMA_CACHE[path] = schema
    return schema


def validate_schema_instance(
    value: object,
    schema_path: Path,
    instance_path: Path,
    errors: list[str],
) -> bool:
    """Append deterministic, path-rich schema findings without crashing."""

    schema = load_checked_schema(schema_path, errors)
    if schema is None:
        return False
    try:
        issues = checked_json_schema.validate(value, schema)
    except checked_json_schema.SchemaError as exc:
        # The schema was audited above, but retain a fail-closed boundary if a
        # future reference interaction reaches an unsupported form.
        error(errors, schema_path, f"unsupported or invalid checked-in schema: {exc}")
        return False
    try:
        schema_label = str(schema_path.relative_to(ROOT))
    except ValueError:
        schema_label = str(schema_path)
    for issue in issues:
        error(
            errors,
            instance_path,
            f"schema {schema_label}: {issue}",
        )
    return not issues


def canonical_digest(value: dict) -> str:
    encoded = json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def checked_canonical_digest(
    value: dict,
    errors: list[str],
    path: Path,
    label: str,
) -> str | None:
    try:
        return canonical_digest(value)
    except (TypeError, ValueError) as exc:
        error(errors, path, f"{label} is not canonical JSON: {exc}")
        return None


def is_finite_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def valid_git_branch(value: object, prefix: str | None = None) -> bool:
    if not isinstance(value, str) or not value or (prefix and not value.startswith(prefix)):
        return False
    try:
        result = subprocess.run(
            ["git", "check-ref-format", "--branch", value],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError:
        return False
    return result.returncode == 0


def parse_scope(value: object) -> tuple[tuple[str, ...], bool] | None:
    """Parse the only two accepted scope forms: exact/path or exact/path/**."""

    if not isinstance(value, str) or not value or value.startswith(("/", "~")):
        return None
    if "\\" in value or "\x00" in value or value.endswith("/"):
        return None
    parts = value.split("/")
    if any(not part or part in {".", ".."} for part in parts):
        return None
    recursive = parts[-1] == "**"
    literals = parts[:-1] if recursive else parts
    if not literals or any(any(token in part for token in ("*", "?", "[", "]")) for part in literals):
        return None
    return tuple(literals), recursive


def required_keys(errors: list[str], path: Path, value: dict, keys: set[str]) -> None:
    missing = keys - set(value)
    extra = set(value) - keys
    if missing:
        error(errors, path, f"missing keys: {', '.join(sorted(missing))}")
    if extra:
        error(errors, path, f"unexpected keys: {', '.join(sorted(extra))}")


def validate_roles(errors: list[str]) -> dict[str, dict]:
    roles: dict[str, dict] = {}
    policy_text = (AUTOMATION / "spec/roles-and-authority.md").read_text(encoding="utf-8")
    for path in sorted((AUTOMATION / "roles").glob("*.md")):
        if path.name == "README.md":
            continue
        loaded = load_json_front_matter(path, errors)
        if loaded is None:
            continue
        metadata, body = loaded
        validate_schema_instance(
            metadata,
            AUTOMATION / "schemas/role.schema.json",
            path,
            errors,
        )
        required_keys(
            errors,
            path,
            metadata,
            {"schema_version", "id", "description", "skill", "policy_refs"},
        )
        role_id = metadata.get("id")
        if role_id not in ROLE_IDS:
            error(errors, path, f"unknown role id: {role_id!r}")
            continue
        if path.stem != role_id:
            error(errors, path, "filename and role id differ")
        if role_id in roles:
            error(errors, path, "duplicate role id")
        roles[role_id] = metadata
        if metadata.get("schema_version") != 1:
            error(errors, path, "schema_version must be 1")
        if metadata.get("skill") not in SKILL_NAMES:
            error(errors, path, "role references an unknown skill")
        refs = metadata.get("policy_refs")
        if not isinstance(refs, list) or not refs:
            error(errors, path, "policy_refs must be a non-empty list")
        else:
            for ref in refs:
                if not isinstance(ref, str) or f"`{ref}`" not in policy_text:
                    error(errors, path, f"unknown authority policy ref: {ref!r}")
        if len(body.strip()) < 100 or "TODO" in body:
            error(errors, path, "role body is incomplete")
    if set(roles) != ROLE_IDS:
        error(errors, "automation/roles", f"expected roles {sorted(ROLE_IDS)}, found {sorted(roles)}")
    return roles


def parse_skill_front_matter(path: Path, errors: list[str]) -> dict[str, str] | None:
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        error(errors, path, "missing YAML front matter")
        return None
    try:
        front, body = text[4:].split("\n---\n", 1)
    except ValueError:
        error(errors, path, "unterminated YAML front matter")
        return None
    metadata: dict[str, str] = {}
    for line in front.splitlines():
        if not line.strip():
            continue
        if ":" not in line:
            error(errors, path, f"unsupported front-matter line: {line!r}")
            return None
        key, value = line.split(":", 1)
        metadata[key.strip()] = value.strip()
    if set(metadata) != {"name", "description"}:
        error(errors, path, "skill front matter must contain only name and description")
    if "TODO" in text or len(body.strip()) < 100:
        error(errors, path, "skill body is incomplete")
    return metadata


def validate_skills(errors: list[str]) -> None:
    found: set[str] = set()
    for directory in sorted((AUTOMATION / "skills").iterdir()):
        if not directory.is_dir():
            continue
        path = directory / "SKILL.md"
        if not path.is_file():
            error(errors, directory, "missing SKILL.md")
            continue
        metadata = parse_skill_front_matter(path, errors)
        if metadata is None:
            continue
        name = metadata.get("name")
        if name != directory.name:
            error(errors, path, "skill name and directory differ")
        found.add(directory.name)
        if len(metadata.get("description", "")) < 40:
            error(errors, path, "description is not specific enough")
        openai_yaml = directory / "agents/openai.yaml"
        if not openai_yaml.is_file():
            error(errors, directory, "missing agents/openai.yaml")
        else:
            metadata_text = openai_yaml.read_text(encoding="utf-8")
            if f"${name}" not in metadata_text:
                error(errors, openai_yaml, "default prompt must explicitly name the skill")
    if found != SKILL_NAMES:
        error(errors, "automation/skills", f"expected {sorted(SKILL_NAMES)}, found {sorted(found)}")


def validate_providers(errors: list[str], roles: dict[str, dict]) -> None:
    providers: set[str] = set()
    for path in sorted((AUTOMATION / "providers").glob("*.json")):
        value = load_json(path, errors)
        if value is None:
            continue
        validate_schema_instance(
            value,
            AUTOMATION / "schemas/provider.schema.json",
            path,
            errors,
        )
        provider = value.get("provider")
        if not isinstance(provider, str) or provider not in {"codex", "claude"}:
            error(errors, path, f"unsupported provider: {provider!r}")
            continue
        providers.add(provider)
        expected_keys = {"$schema", "schema_version", "provider", "output_directory", "roles"}
        if provider == "claude":
            expected_keys.add("minimum_client_version")
        required_keys(errors, path, value, expected_keys)
        if value.get("schema_version") != 1:
            error(errors, path, "schema_version must be 1")
        expected_output = ".codex/agents" if provider == "codex" else ".claude/agents"
        if value.get("output_directory") != expected_output:
            error(errors, path, f"output_directory must be {expected_output}")
        if provider == "claude" and value.get("minimum_client_version") != "2.1.203":
            error(errors, path, "Claude symlink discovery requires minimum client 2.1.203")
        mappings = value.get("roles")
        if not isinstance(mappings, dict) or set(mappings) != ROLE_IDS - {"manager"}:
            error(errors, path, "must map worker, reviewer and security-reviewer only")
            continue
        filenames: set[str] = set()
        names: set[str] = set()
        for role_id, mapping in mappings.items():
            if not isinstance(mapping, dict):
                error(errors, path, f"{role_id} mapping must be an object")
                continue
            required_keys(errors, path, mapping, {"name", "filename", "skill"})
            if mapping.get("skill") != roles.get(role_id, {}).get("skill"):
                error(errors, path, f"{role_id} skill differs from canonical role")
            filename = mapping.get("filename")
            if not isinstance(filename, str) or Path(filename).name != filename:
                error(errors, path, f"{role_id} filename must be a basename")
            filenames.add(str(mapping.get("filename")))
            names.add(str(mapping.get("name")))
        if len(filenames) != len(mappings) or len(names) != len(mappings):
            error(errors, path, "native names and filenames must be unique")
    if providers != {"codex", "claude"}:
        error(errors, "automation/providers", "both codex and claude mappings are required")


def validate_json_assets(errors: list[str]) -> None:
    for directory in (AUTOMATION / "schemas", AUTOMATION / "templates", AUTOMATION / "environment"):
        for path in sorted(directory.rglob("*.json")):
            if path.name.endswith(".schema.json"):
                load_checked_schema(path, errors)
            else:
                load_json(path, errors)

    for name in (
        "result",
        "review",
        "evidence",
        "task-done-gate",
        "readiness-assessment",
        "activation-authorization",
    ):
        schema_path = AUTOMATION / "schemas" / f"{name}.schema.json"
        example_path = AUTOMATION / "templates" / f"{name}.example.json"
        schema = load_json(schema_path, errors)
        example = load_json(example_path, errors)
        if schema is None or example is None:
            continue
        validate_schema_instance(example, schema_path, example_path, errors)
        properties = schema.get("properties")
        required = schema.get("required")
        if not isinstance(properties, dict) or not isinstance(required, list):
            error(errors, schema_path, "schema must declare top-level properties and required")
            continue
        missing = set(required) - set(example)
        extra = set(example) - set(properties)
        if missing:
            error(errors, example_path, f"missing schema keys: {', '.join(sorted(missing))}")
        if schema.get("additionalProperties") is False and extra:
            error(errors, example_path, f"keys are not allowed by schema: {', '.join(sorted(extra))}")

    structured = {
        "task": ("immutable", TASK_IMMUTABLE_KEYS, "execution", TASK_EXECUTION_KEYS),
        "run": ("manifest", RUN_MANIFEST_KEYS, "execution", RUN_EXECUTION_KEYS),
    }
    for name, (immutable_name, immutable_keys, execution_name, execution_keys) in structured.items():
        schema_path = AUTOMATION / "schemas" / f"{name}.schema.json"
        template_path = AUTOMATION / "templates" / f"{name}.example.md"
        schema = load_json(schema_path, errors)
        loaded = load_json_front_matter(template_path, errors)
        if schema is None or loaded is None:
            continue
        validate_schema_instance(loaded[0], schema_path, template_path, errors)
        properties = schema.get("properties", {})
        if properties.get("schema_version", {}).get("const") != 4:
            error(errors, schema_path, "task/run schema_version must be 4")
        schema_immutable = properties.get(immutable_name, {})
        schema_execution = properties.get(execution_name, {})
        if set(schema_immutable.get("required", [])) != immutable_keys:
            error(errors, schema_path, f"{immutable_name} required keys differ from validator")
        if set(schema_execution.get("required", [])) != execution_keys:
            error(errors, schema_path, f"{execution_name} required keys differ from validator")
        metadata = loaded[0]
        if metadata.get("schema_version") != 4:
            error(errors, template_path, "task/run template schema_version must be 4")
        if set(metadata.get(immutable_name, {})) != immutable_keys:
            error(errors, template_path, f"{immutable_name} keys differ from validator")
        if set(metadata.get(execution_name, {})) != execution_keys:
            error(errors, template_path, f"{execution_name} keys differ from validator")


def validate_records(errors: list[str]) -> int:
    """Validate every durable readiness/result/review/evidence/DoD record."""

    markers = {
        "result": "requested_outcome",
        "review": "verdict",
        "evidence": "record_id",
    }
    count = 0
    evidence_ids: dict[str, Path] = {}
    result_tuples: dict[tuple[object, ...], Path] = {}
    review_tuples: dict[tuple[object, ...], Path] = {}
    done_gate_tuples: dict[tuple[object, ...], Path] = {}
    for path in sorted((BACKLOG / "records").glob("*.json")):
        value = load_json(path, errors)
        if value is None:
            continue
        if value.get("kind") in {"readiness-assessment", "task-done-gate"}:
            matches = [str(value["kind"])]
        else:
            matches = sorted(name for name, marker in markers.items() if marker in value)
        if len(matches) != 1:
            error(
                errors,
                path,
                "record must unambiguously match result, review, evidence, task-done-gate or readiness-assessment",
            )
            continue
        validate_schema_instance(
            value,
            AUTOMATION / f"schemas/{matches[0]}.schema.json",
            path,
            errors,
        )
        if matches[0] == "evidence":
            record_id = value.get("record_id")
            if isinstance(record_id, str):
                previous = evidence_ids.get(record_id)
                if previous is not None:
                    error(errors, path, f"duplicate evidence record_id {record_id}; first seen in {previous}")
                else:
                    evidence_ids[record_id] = path
        elif matches[0] == "result":
            identity = (
                value.get("run_id"),
                value.get("task_id"),
                value.get("attempt_id"),
                value.get("candidate_commit"),
            )
            previous = result_tuples.get(identity)
            if previous is not None:
                error(errors, path, f"duplicate result binding tuple; first seen in {previous}")
            else:
                result_tuples[identity] = path
        elif matches[0] == "review":
            identity = (
                value.get("run_id"),
                value.get("task_id"),
                value.get("attempt_id"),
                value.get("candidate_commit"),
                value.get("reviewer_role"),
            )
            previous = review_tuples.get(identity)
            if previous is not None:
                error(errors, path, f"duplicate review binding tuple; first seen in {previous}")
            else:
                review_tuples[identity] = path
        elif matches[0] == "task-done-gate":
            identity = (
                value.get("run_id"),
                value.get("task_id"),
                value.get("attempt_id"),
                value.get("candidate_commit"),
                value.get("gate_id"),
            )
            previous = done_gate_tuples.get(identity)
            if previous is not None:
                error(errors, path, f"duplicate task DoD gate binding tuple; first seen in {previous}")
            else:
                done_gate_tuples[identity] = path
        if matches[0] == "readiness-assessment":
            try:
                expected_digest = readiness.record_digest(value)
            except readiness.ReadinessError as exc:
                error(errors, path, f"readiness record is not canonical JSON: {exc}")
            else:
                if value.get("readiness_record_digest") != expected_digest:
                    error(errors, path, "readiness_record_digest does not match canonical record content")
                expected_name = expected_digest.removeprefix("sha256:") + ".readiness.json"
                if path.name != expected_name:
                    error(errors, path, f"readiness record filename must be {expected_name}")
        count += 1
    return count


def load_readiness_records(errors: list[str]) -> dict[str, dict]:
    """Load only canonical content-addressed readiness assessments."""

    records: dict[str, dict] = {}
    schema_path = AUTOMATION / "schemas/readiness-assessment.schema.json"
    for path in sorted((BACKLOG / "records").glob("*.readiness.json")):
        value = load_json(path, errors)
        if value is None or value.get("kind") != "readiness-assessment":
            continue
        if not validate_schema_instance(value, schema_path, path, errors):
            continue
        try:
            digest = readiness.record_digest(value)
        except readiness.ReadinessError as exc:
            error(errors, path, f"readiness record is not canonical JSON: {exc}")
            continue
        if value.get("readiness_record_digest") != digest:
            continue
        if path.name != digest.removeprefix("sha256:") + ".readiness.json":
            continue
        if digest in records:
            error(errors, path, f"duplicate readiness record digest {digest}")
            continue
        records[digest] = value
    return records


def validate_environment_state(errors: list[str]) -> None:
    qualification_path = AUTOMATION / "environment/qualification.json"
    qualification = load_json(qualification_path, errors)
    if qualification is not None:
        required_keys(
            errors,
            qualification_path,
            qualification,
            {"schema_version", "status", "level", "environment_ref", "qualified_at", "evidence", "reason"},
        )
        if qualification.get("schema_version") != 1:
            error(errors, qualification_path, "schema_version must be 1")
        if qualification.get("status") != "UNQUALIFIED":
            error(errors, qualification_path, "R0 only permits UNQUALIFIED; qualification execution is not implemented")
        if any(qualification.get(key) not in (None, []) for key in ("level", "environment_ref", "qualified_at", "evidence")):
            error(errors, qualification_path, "R0 qualification claims and evidence must remain empty")

    runtime_path = AUTOMATION / "environment/runtime-selection.json"
    runtime = load_json(runtime_path, errors)
    if runtime is not None:
        required_keys(
            errors,
            runtime_path,
            runtime,
            {"schema_version", "status", "provider", "client_version", "model_policy_ref", "invocation_policy_ref", "reason"},
        )
        if runtime.get("schema_version") != 1:
            error(errors, runtime_path, "schema_version must be 1")
        if runtime.get("status") != "UNSELECTED":
            error(errors, runtime_path, "R0 only permits UNSELECTED; runtime qualification is not implemented")
        if any(runtime.get(key) is not None for key in ("provider", "client_version", "model_policy_ref", "invocation_policy_ref")):
            error(errors, runtime_path, "R0 runtime selection fields must remain empty")

    lock_path = AUTOMATION / "environment/activation-lock.json"
    lock = load_json(lock_path, errors)
    if lock is not None:
        required_keys(
            errors,
            lock_path,
            lock,
            {"schema_version", "status", "unlock_implementation", "reason"},
        )
        if (
            lock.get("schema_version") != 1
            or lock.get("status") != "LOCKED"
            or lock.get("unlock_implementation") != "NOT_IMPLEMENTED"
        ):
            error(errors, lock_path, "R0 activation lock must remain LOCKED / NOT_IMPLEMENTED")


def validate_string_catalog(
    path: Path,
    label: str,
    value: object,
    pattern: re.Pattern[str],
    errors: list[str],
) -> set[str]:
    if not isinstance(value, list) or not value or not all(isinstance(item, str) for item in value):
        error(errors, path, f"snapshot {label} must be a non-empty string list")
        return set()
    if value != sorted(value) or len(value) != len(set(value)):
        error(errors, path, f"snapshot {label} must be sorted and unique")
    invalid = [item for item in value if not pattern.fullmatch(item)]
    if invalid:
        error(errors, path, f"snapshot {label} contains invalid ids: {invalid}")
    return set(value)


def validate_object_catalog(
    path: Path,
    label: str,
    value: object,
    keys: set[str],
    identifier_pattern: re.Pattern[str],
    errors: list[str],
    *,
    allow_empty: bool = False,
) -> tuple[list[dict], list[str]]:
    if not isinstance(value, list) or (not value and not allow_empty):
        error(errors, path, f"snapshot {label} must be {'a' if allow_empty else 'a non-empty'} object list")
        return [], []
    rows: list[dict] = []
    identifiers: list[str] = []
    for row in value:
        if not isinstance(row, dict):
            error(errors, path, f"snapshot {label} row must be an object")
            continue
        required_keys(errors, path, row, keys)
        identifier = row.get("id")
        if not isinstance(identifier, str) or not identifier_pattern.fullmatch(identifier):
            error(errors, path, f"snapshot {label} row has an invalid id: {identifier!r}")
            continue
        rows.append(row)
        identifiers.append(identifier)
    if identifiers != sorted(identifiers) or len(identifiers) != len(set(identifiers)):
        error(errors, path, f"snapshot {label} must be sorted and unique by id")
    return rows, identifiers


def safe_repo_file_path(value: object, *, suffix: str | None = None) -> bool:
    parsed = parse_scope(value)
    if parsed is None or parsed[1]:
        return False
    return suffix is None or (isinstance(value, str) and value.endswith(suffix))


def validate_spec_snapshot_v2(path: Path, value: dict, errors: list[str]) -> dict | None:
    """Validate the bridge-owned v2 consumer contract without reading docs."""

    initial_error_count = len(errors)
    validate_schema_instance(
        value,
        BACKLOG / "schemas/spec-snapshot.schema.json",
        path,
        errors,
    )
    required_keys(
        errors,
        path,
        value,
        {
            "schema_version", "kind", "snapshot_digest", "source_refs",
            "catalogs", "blockers", "baseline_artifacts", "sources",
            "quality_gates",
        },
    )
    if value.get("schema_version") != 2 or value.get("kind") != "spec-snapshot":
        error(errors, path, "expected schema_version 2 and kind spec-snapshot")
    digest = value.get("snapshot_digest")
    material = {key: item for key, item in value.items() if key != "snapshot_digest"}
    expected_digest = checked_canonical_digest(material, errors, path, "specification snapshot")
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        error(errors, path, "snapshot_digest must be a sha256 digest")
    elif expected_digest is not None and digest != expected_digest:
        error(errors, path, "snapshot_digest does not match canonical snapshot content")
    elif path.stem != digest.removeprefix("sha256:"):
        error(errors, path, "snapshot filename must equal its digest without the sha256 prefix")

    refs = value.get("source_refs")
    if not isinstance(refs, dict):
        error(errors, path, "source_refs must be an object")
        refs = {}
    else:
        required_keys(errors, path, refs, {"spec_ref", "baseline_ref", "assurance_policy_ref"})
        for key in ("spec_ref", "baseline_ref", "assurance_policy_ref"):
            ref = refs.get(key)
            if not isinstance(ref, str) or not SHA_RE.fullmatch(ref):
                error(errors, path, f"source_refs.{key} must be a full 40-hex commit")

    catalogs = value.get("catalogs")
    expected_catalogs = {
        "work_packages", "requirements", "acceptance_criteria", "contracts",
        "questions", "decisions", "release_profiles", "capabilities",
        "components", "integrations", "risks", "controls", "traceability",
        "whole_release_gates",
    }
    if not isinstance(catalogs, dict):
        error(errors, path, "catalogs must be an object")
        return None
    required_keys(errors, path, catalogs, expected_catalogs)
    work_packages = validate_string_catalog(
        path, "work_packages", catalogs.get("work_packages"), re.compile(r"WP-[0-9]{2}"), errors
    )
    requirements = validate_string_catalog(
        path,
        "requirements",
        catalogs.get("requirements"),
        re.compile(r"(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}"),
        errors,
    )
    acceptance_rows, acceptance_ids = validate_object_catalog(
        path,
        "acceptance_criteria",
        catalogs.get("acceptance_criteria"),
        {"id", "scenario", "expected_result"},
        re.compile(r"ACC-[0-9]{3}"),
        errors,
    )
    for row in acceptance_rows:
        for key in ("scenario", "expected_result"):
            if not isinstance(row.get(key), str) or not row[key]:
                error(errors, path, f"snapshot acceptance row {row['id']} has invalid {key}")

    contract_rows, contract_ids = validate_object_catalog(
        path,
        "contracts",
        catalogs.get("contracts"),
        {"id", "status"},
        re.compile(r"CTR-[0-9]{3}"),
        errors,
    )
    contract_statuses = {"BLOCKED", "PLANNED", "PENDING PIN", "PENDING AUTHORITY", "READY"}
    for row in contract_rows:
        status = row.get("status")
        if not isinstance(status, str) or status not in contract_statuses:
            error(errors, path, f"invalid snapshot contract status: {status!r}")

    question_rows, question_ids = validate_object_catalog(
        path,
        "questions",
        catalogs.get("questions"),
        {"id", "status", "decision_id"},
        re.compile(r"Q-[0-9]{2}"),
        errors,
    )
    linked_decisions: dict[str, str] = {}
    for row in question_rows:
        status = row.get("status")
        decision_id = row.get("decision_id")
        if not isinstance(status, str) or status not in {"OPEN", "READY", "DECIDED", "SUPERSEDED"}:
            error(errors, path, f"invalid snapshot question status: {status!r}")
        if decision_id is not None:
            if not isinstance(decision_id, str) or not re.fullmatch(r"DEC-[0-9]{3}", decision_id):
                error(errors, path, f"invalid snapshot decision link: {decision_id!r}")
            else:
                linked_decisions[decision_id] = row["id"]
        if (status == "DECIDED") != (decision_id is not None):
            error(errors, path, f"question {row['id']} decision binding differs from status")

    decision_keys = {
        "id", "question_id", "date", "owner", "consulted_parties",
        "source_labels", "norm_references", "normative_references", "decision",
        "scope", "effective_milestone", "evidence", "rejected_alternatives",
        "consequences", "required_changes", "expiry_review_date",
    }
    decision_rows, decision_ids = validate_object_catalog(
        path,
        "decisions",
        catalogs.get("decisions"),
        decision_keys,
        re.compile(r"DEC-[0-9]{3}"),
        errors,
        allow_empty=True,
    )
    for row in decision_rows:
        if any(not isinstance(row.get(key), str) or not row[key] for key in decision_keys - {"id"}):
            error(errors, path, f"snapshot decision {row['id']} has empty or non-string fields")
        if linked_decisions.get(row["id"]) != row.get("question_id"):
            error(errors, path, f"snapshot decision {row['id']} differs from its question link")
    if set(linked_decisions) != set(decision_ids):
        error(errors, path, "snapshot decisions must exactly match DECIDED question links")

    row_specs = (
        ("release_profiles", {"id", "release_profile", "target_profile", "pilot_state", "question_ids", "decision_ids", "contract_ids", "disabled_acceptance_ids", "gate_text"}, r"CAP-[0-9]{3}"),
        ("capabilities", {"id", "profile", "owner_component_id", "collaborator_component_ids", "requirement_ids", "acceptance_ids", "contract_ids", "question_ids", "decision_ids", "blocker_reasons"}, r"CAP-[0-9]{3}"),
        ("components", {"id", "kind", "target_path", "work_package", "status", "dossier_path"}, r"(?:APP|SVC|ADP|PKG|OPS)-[A-Z0-9-]+"),
        ("integrations", {"id", "component_ids", "contract_ids", "question_ids", "blocker_reasons", "dossier_path"}, r"EXT-[A-Z0-9-]+"),
        ("risks", {"id", "status", "owner", "review", "question_ids", "decision_ids", "capability_ids", "blocker_reasons"}, r"R-[0-9]{2}"),
        (
            "controls",
            {
                "id", "parent_requirement_ids", "component_ids",
                "acceptance_ids", "test_ids", "status", "row_digests",
            },
            CONTROL_ID_RE.pattern,
        ),
    )
    catalog_ids: dict[str, list[str]] = {}
    catalog_rows: dict[str, list[dict]] = {}
    for name, keys, pattern in row_specs:
        rows, identifiers = validate_object_catalog(
            path,
            name,
            catalogs.get(name),
            keys,
            re.compile(pattern),
            errors,
            allow_empty=name == "controls",
        )
        catalog_rows[name] = rows
        catalog_ids[name] = identifiers
    if catalog_ids["release_profiles"] != catalog_ids["capabilities"]:
        error(errors, path, "release_profiles must exactly cover capabilities")
    for row in catalog_rows["release_profiles"]:
        disabled_ids = row.get("disabled_acceptance_ids")
        if (
            not isinstance(disabled_ids, list)
            or not all(isinstance(item, str) and ACCEPTANCE_ID_RE.fullmatch(item) for item in disabled_ids)
            or disabled_ids != sorted(disabled_ids)
            or len(disabled_ids) != len(set(disabled_ids))
        ):
            error(errors, path, f"release profile {row['id']} disabled_acceptance_ids must be sorted unique ACC ids")
            continue
        acceptance_catalog_ids = {
            row["id"] for row in acceptance_rows if isinstance(row.get("id"), str)
        }
        if set(disabled_ids) - acceptance_catalog_ids:
            error(errors, path, f"release profile {row['id']} disabled_acceptance_ids reference unknown acceptance ids")

    whole_release_gates = validate_string_catalog(
        path,
        "whole_release_gates",
        catalogs.get("whole_release_gates"),
        re.compile(r"DOD-[0-9]{3}"),
        errors,
    )
    traceability = catalogs.get("traceability")
    if not isinstance(traceability, list) or not traceability or not all(isinstance(row, dict) for row in traceability):
        error(errors, path, "snapshot traceability must be a non-empty object list")

    blockers = value.get("blockers")
    if not isinstance(blockers, list) or not all(isinstance(row, dict) for row in blockers):
        error(errors, path, "snapshot blockers must be an object list")
    else:
        for row in blockers:
            required_keys(errors, path, row, {"code", "scope", "ids", "detail"})
            ids = row.get("ids")
            if (
                not all(isinstance(row.get(key), str) and row[key] for key in ("code", "scope", "detail"))
                or not isinstance(ids, list)
                or not all(isinstance(item, str) and item for item in ids)
                or len(ids) != len(set(ids))
            ):
                error(errors, path, "snapshot blocker has invalid fields")

    baseline_artifacts = value.get("baseline_artifacts")
    baseline_paths: list[str] = []
    if not isinstance(baseline_artifacts, list) or not baseline_artifacts:
        error(errors, path, "snapshot baseline_artifacts must be a non-empty list")
    else:
        for artifact in baseline_artifacts:
            if not isinstance(artifact, dict):
                error(errors, path, "snapshot baseline artifact must be an object")
                continue
            required_keys(errors, path, artifact, {"path", "digest"})
            artifact_path = artifact.get("path")
            if not safe_repo_file_path(artifact_path) or not str(artifact_path).startswith("baseline/"):
                error(errors, path, "snapshot baseline artifact has an unsafe path")
            else:
                baseline_paths.append(str(artifact_path))
            artifact_digest = artifact.get("digest")
            if not isinstance(artifact_digest, str) or not DIGEST_RE.fullmatch(artifact_digest):
                error(errors, path, "snapshot baseline artifact digest is invalid")
    if baseline_paths != sorted(baseline_paths) or len(baseline_paths) != len(set(baseline_paths)):
        error(errors, path, "snapshot baseline_artifacts must be sorted and unique by path")

    gate_ids: set[str] = set()
    gates = value.get("quality_gates")
    if not isinstance(gates, dict):
        error(errors, path, "quality_gates must be an object")
    else:
        required_keys(errors, path, gates, {"source_path", "definition_of_ready", "definition_of_done"})
        if not safe_repo_file_path(gates.get("source_path"), suffix=".md"):
            error(errors, path, "quality_gates source_path must be a safe repository-relative Markdown path")
        for name, prefix in (("definition_of_ready", "DOR"), ("definition_of_done", "DOD")):
            gate = gates.get(name)
            if not isinstance(gate, dict):
                error(errors, path, f"quality_gates.{name} must be an object")
                continue
            required_keys(errors, path, gate, {"digest", "ids"})
            gate_digest = gate.get("digest")
            if not isinstance(gate_digest, str) or not DIGEST_RE.fullmatch(gate_digest):
                error(errors, path, f"quality_gates.{name}.digest is invalid")
            gate_ids |= validate_string_catalog(
                path, f"quality_gates.{name}.ids", gate.get("ids"), re.compile(rf"{prefix}-[0-9]{{3}}"), errors
            )
    if whole_release_gates and isinstance(gates, dict):
        done_gate = gates.get("definition_of_done")
        done_ids = set(done_gate.get("ids", [])) if isinstance(done_gate, dict) and isinstance(done_gate.get("ids"), list) else set()
        if whole_release_gates != done_ids:
            error(errors, path, "whole_release_gates must equal definition_of_done ids")

    expected_source_ids = (
        work_packages
        | requirements
        | set(acceptance_ids)
        | set(contract_ids)
        | set(question_ids)
        | set(decision_ids)
        | set(catalog_ids["capabilities"])
        | set(catalog_ids["components"])
        | set(catalog_ids["integrations"])
        | set(catalog_ids["risks"])
        | set(catalog_ids["controls"])
        | gate_ids
    )
    control_source_anchors: dict[str, str] = {}
    for control in catalog_rows["controls"]:
        row_digests = control.get("row_digests")
        if (
            not isinstance(row_digests, list)
            or not row_digests
            or not all(
                isinstance(item, str) and DIGEST_RE.fullmatch(item)
                for item in row_digests
            )
        ):
            error(errors, path, f"control {control['id']} has invalid row_digests")
            continue
        control_source_anchors[control["id"]] = (
            "row:" + row_digests[0].removeprefix("sha256:")
        )
    sources = value.get("sources")
    if not isinstance(sources, dict):
        error(errors, path, "snapshot sources must be an object")
    else:
        if set(sources) != expected_source_ids:
            error(errors, path, "snapshot sources must exactly cover every addressable catalog and quality-gate id")
        if list(sources) != sorted(sources):
            error(errors, path, "snapshot sources must be sorted by identifier")
        whole_document_ids = set(decision_ids) | set(catalog_ids["components"]) | set(catalog_ids["integrations"])
        for identifier, locator in sources.items():
            if not isinstance(locator, dict):
                error(errors, path, f"snapshot source {identifier!r} must be an object")
                continue
            required_keys(errors, path, locator, {"ref", "path", "anchor", "content_digest"})
            ref_alias = locator.get("ref")
            if not isinstance(ref_alias, str) or ref_alias not in refs:
                error(errors, path, f"snapshot source {identifier!r} has an unknown ref alias")
            source_path = locator.get("path")
            if not safe_repo_file_path(source_path):
                error(errors, path, f"snapshot source {identifier!r} has an unsafe path")
            elif identifier in control_source_anchors and not str(source_path).endswith(".csv"):
                error(errors, path, f"snapshot control source {identifier!r} must be a CSV path")
            expected_anchor = control_source_anchors.get(
                identifier,
                None if identifier in whole_document_ids else str(identifier).lower(),
            )
            if locator.get("anchor") != expected_anchor:
                error(errors, path, f"snapshot source {identifier!r} has an invalid anchor")
            content_digest = locator.get("content_digest")
            if not isinstance(content_digest, str) or not DIGEST_RE.fullmatch(content_digest):
                error(errors, path, f"snapshot source {identifier!r} has an invalid content digest")
    return value if len(errors) == initial_error_count else None


def validate_spec_snapshot(path: Path, value: dict, errors: list[str]) -> dict | None:
    if value.get("schema_version") == 2:
        return validate_spec_snapshot_v2(path, value, errors)
    initial_error_count = len(errors)
    required_keys(
        errors,
        path,
        value,
        {"schema_version", "kind", "snapshot_digest", "source_refs", "catalogs", "baseline_artifacts", "sources", "quality_gates"},
    )
    if value.get("schema_version") != 1 or value.get("kind") != "spec-snapshot":
        error(errors, path, "expected schema_version 1 and kind spec-snapshot")
    digest = value.get("snapshot_digest")
    material = {key: item for key, item in value.items() if key != "snapshot_digest"}
    expected_digest = checked_canonical_digest(material, errors, path, "specification snapshot")
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        error(errors, path, "snapshot_digest must be a sha256 digest")
    elif expected_digest is not None and digest != expected_digest:
        error(errors, path, "snapshot_digest does not match canonical snapshot content")
    elif path.stem != digest.removeprefix("sha256:"):
        error(errors, path, "snapshot filename must equal its digest without the sha256 prefix")

    refs = value.get("source_refs")
    if not isinstance(refs, dict):
        error(errors, path, "source_refs must be an object")
    else:
        required_keys(errors, path, refs, {"spec_ref", "baseline_ref", "assurance_policy_ref"})
        for key in ("spec_ref", "baseline_ref", "assurance_policy_ref"):
            if not isinstance(refs.get(key), str) or not SHA_RE.fullmatch(refs[key]):
                error(errors, path, f"source_refs.{key} must be a full 40-hex commit")

    catalogs = value.get("catalogs")
    if not isinstance(catalogs, dict):
        error(errors, path, "catalogs must be an object")
        return None
    required_keys(
        errors,
        path,
        catalogs,
        {"work_packages", "requirements", "acceptance_criteria", "contracts", "questions", "decisions"},
    )
    validate_string_catalog(path, "work_packages", catalogs.get("work_packages"), re.compile(r"WP-[0-9]{2}"), errors)
    validate_string_catalog(
        path,
        "requirements",
        catalogs.get("requirements"),
        re.compile(r"(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}"),
        errors,
    )
    validate_string_catalog(path, "acceptance_criteria", catalogs.get("acceptance_criteria"), re.compile(r"ACC-[0-9]{3}"), errors)
    decision_values = catalogs.get("decisions")
    if not isinstance(decision_values, list) or not all(isinstance(item, str) for item in decision_values):
        error(errors, path, "snapshot decisions must be a string list")
        decisions: set[str] = set()
    else:
        if decision_values != sorted(decision_values) or len(decision_values) != len(set(decision_values)):
            error(errors, path, "snapshot decisions must be sorted and unique")
        if any(not re.fullmatch(r"DEC-[0-9]{3}", item) for item in decision_values):
            error(errors, path, "snapshot decisions contains an invalid id")
        decisions = set(decision_values)
    contracts = catalogs.get("contracts")
    if not isinstance(contracts, list) or not contracts:
        error(errors, path, "snapshot contracts must be a non-empty list")
        contracts = []
    contract_ids: list[str] = []
    for row in contracts:
        if not isinstance(row, dict):
            error(errors, path, "snapshot contract row must be an object")
            continue
        required_keys(errors, path, row, {"id", "status"})
        identifier = row.get("id")
        if not isinstance(identifier, str) or not re.fullmatch(r"CTR-[0-9]{3}", identifier):
            error(errors, path, f"invalid snapshot contract id: {identifier!r}")
        else:
            contract_ids.append(identifier)
        status = row.get("status")
        if not isinstance(status, str) or status not in {"BLOCKED", "PLANNED", "PENDING PIN", "PENDING AUTHORITY", "READY"}:
            error(errors, path, f"invalid snapshot contract status: {status!r}")
    if contract_ids != sorted(contract_ids) or len(contract_ids) != len(set(contract_ids)):
        error(errors, path, "snapshot contracts must be sorted and unique by id")

    questions = catalogs.get("questions")
    if not isinstance(questions, list) or not questions:
        error(errors, path, "snapshot questions must be a non-empty list")
        questions = []
    question_ids: list[str] = []
    linked_decisions: set[str] = set()
    for row in questions:
        if not isinstance(row, dict):
            error(errors, path, "snapshot question row must be an object")
            continue
        required_keys(errors, path, row, {"id", "status", "decision_id"})
        identifier = row.get("id")
        status = row.get("status")
        decision_id = row.get("decision_id")
        if not isinstance(identifier, str) or not re.fullmatch(r"Q-[0-9]{2}", identifier):
            error(errors, path, f"invalid snapshot question id: {identifier!r}")
        else:
            question_ids.append(identifier)
        if not isinstance(status, str) or status not in {"OPEN", "READY", "DECIDED", "SUPERSEDED"}:
            error(errors, path, f"invalid snapshot question status: {status!r}")
        if decision_id is not None:
            if not isinstance(decision_id, str) or not re.fullmatch(r"DEC-[0-9]{3}", decision_id):
                error(errors, path, f"invalid snapshot decision link: {decision_id!r}")
            else:
                linked_decisions.add(decision_id)
        if (status == "DECIDED") != (decision_id is not None):
            error(errors, path, f"question {identifier!r} decision binding differs from status")
    if question_ids != sorted(question_ids) or len(question_ids) != len(set(question_ids)):
        error(errors, path, "snapshot questions must be sorted and unique by id")
    if linked_decisions != decisions:
        error(errors, path, "snapshot decisions must exactly match DECIDED question links")

    baseline_artifacts = value.get("baseline_artifacts")
    if not isinstance(baseline_artifacts, list) or not baseline_artifacts:
        error(errors, path, "snapshot baseline_artifacts must be a non-empty list")
        baseline_artifacts = []
    baseline_paths: list[str] = []
    for artifact in baseline_artifacts:
        if not isinstance(artifact, dict):
            error(errors, path, "snapshot baseline artifact must be an object")
            continue
        required_keys(errors, path, artifact, {"path", "digest"})
        artifact_path = artifact.get("path")
        if (
            not isinstance(artifact_path, str)
            or not artifact_path.startswith("baseline/")
            or ".." in Path(artifact_path).parts
        ):
            error(errors, path, "snapshot baseline artifact has an unsafe path")
        else:
            baseline_paths.append(artifact_path)
        if not isinstance(artifact.get("digest"), str) or not DIGEST_RE.fullmatch(artifact["digest"]):
            error(errors, path, "snapshot baseline artifact digest is invalid")
    if baseline_paths != sorted(baseline_paths) or len(baseline_paths) != len(set(baseline_paths)):
        error(errors, path, "snapshot baseline_artifacts must be sorted and unique by path")

    gate_ids: set[str] = set()
    gates = value.get("quality_gates")
    if not isinstance(gates, dict):
        error(errors, path, "quality_gates must be an object")
    else:
        required_keys(errors, path, gates, {"source_path", "definition_of_ready", "definition_of_done"})
        source_path = gates.get("source_path")
        if not isinstance(source_path, str) or not source_path or source_path.startswith(("/", "~")) or ".." in Path(source_path).parts:
            error(errors, path, "quality_gates source_path must be a safe repository-relative path")
        for name, prefix in (("definition_of_ready", "DOR"), ("definition_of_done", "DOD")):
            gate = gates.get(name)
            if not isinstance(gate, dict):
                error(errors, path, f"quality_gates.{name} must be an object")
                continue
            required_keys(errors, path, gate, {"digest", "ids"})
            if not isinstance(gate.get("digest"), str) or not DIGEST_RE.fullmatch(gate["digest"]):
                error(errors, path, f"quality_gates.{name}.digest is invalid")
            gate_ids |= validate_string_catalog(
                path,
                f"quality_gates.{name}.ids",
                gate.get("ids"),
                re.compile(rf"{prefix}-[0-9]{{3}}"),
                errors,
            )

    def catalog_id_set(name: str) -> set[str]:
        items = catalogs.get(name)
        return set(items) if isinstance(items, list) and all(isinstance(item, str) for item in items) else set()

    expected_source_ids = (
        catalog_id_set("work_packages")
        | catalog_id_set("requirements")
        | catalog_id_set("acceptance_criteria")
        | set(contract_ids)
        | set(question_ids)
        | decisions
        | gate_ids
    )
    sources = value.get("sources")
    if not isinstance(sources, dict):
        error(errors, path, "snapshot sources must be an object")
    else:
        if set(sources) != expected_source_ids:
            error(errors, path, "snapshot sources must exactly cover every catalog and quality-gate id")
        if list(sources) != sorted(sources):
            error(errors, path, "snapshot sources must be sorted by identifier")
        ref_names = set(refs) if isinstance(refs, dict) else set()
        for identifier, locator in sources.items():
            if not isinstance(locator, dict):
                error(errors, path, f"snapshot source {identifier!r} must be an object")
                continue
            required_keys(errors, path, locator, {"ref", "path", "anchor"})
            ref_alias = locator.get("ref")
            if not isinstance(ref_alias, str) or ref_alias not in ref_names:
                error(errors, path, f"snapshot source {identifier!r} has an unknown ref alias")
            source_path = locator.get("path")
            if (
                not isinstance(source_path, str)
                or not source_path.endswith(".md")
                or source_path.startswith(("/", "~"))
                or ".." in Path(source_path).parts
            ):
                error(errors, path, f"snapshot source {identifier!r} has an unsafe path")
            expected_anchor = None if str(identifier).startswith("DEC-") else str(identifier).lower()
            if locator.get("anchor") != expected_anchor:
                error(errors, path, f"snapshot source {identifier!r} has an invalid anchor")
    return value if len(errors) == initial_error_count else None


def load_spec_snapshots(errors: list[str]) -> dict[str, dict]:
    snapshots: dict[str, dict] = {}
    for path in sorted((BACKLOG / "snapshots").glob("*.json")):
        value = load_json(path, errors)
        if value is None:
            continue
        validated = validate_spec_snapshot(path, value, errors)
        if validated is None:
            continue
        digest = validated.get("snapshot_digest")
        if isinstance(digest, str):
            if digest in snapshots:
                error(errors, path, f"duplicate snapshot digest {digest}")
            else:
                snapshots[digest] = validated
    return snapshots


def snapshot_catalog_ids(snapshot: dict, name: str) -> set[str]:
    catalogs = snapshot.get("catalogs")
    raw = catalogs.get(name) if isinstance(catalogs, dict) else None
    if not isinstance(raw, list):
        return set()
    return {
        item if isinstance(item, str) else item.get("id")
        for item in raw
        if isinstance(item, str) or isinstance(item, dict)
        if isinstance(item if isinstance(item, str) else item.get("id"), str)
    }


def snapshot_catalog_rows(snapshot: dict, name: str) -> dict[str, dict]:
    catalogs = snapshot.get("catalogs")
    raw = catalogs.get(name) if isinstance(catalogs, dict) else None
    if not isinstance(raw, list):
        return {}
    return {
        row["id"]: row
        for row in raw
        if isinstance(row, dict) and isinstance(row.get("id"), str)
    }


def snapshot_gate_ids(snapshot: dict, name: str) -> list[str]:
    gates = snapshot.get("quality_gates")
    gate = gates.get(name) if isinstance(gates, dict) else None
    ids = gate.get("ids") if isinstance(gate, dict) else None
    return list(ids) if isinstance(ids, list) and all(isinstance(item, str) for item in ids) else []


def validate_release_scope(
    path: Path,
    value: dict,
    snapshots: dict[str, dict],
    errors: list[str],
) -> dict | None:
    """Validate one blocker-free, content-addressed release-scope artifact."""

    initial_error_count = len(errors)
    validate_schema_instance(
        value,
        BACKLOG / "schemas/release-scope.schema.json",
        path,
        errors,
    )
    required_keys(
        errors,
        path,
        value,
        {
            "schema_version", "kind", "status", "release_scope_digest",
            "spec_snapshot_digest", "release_profile_id",
            "capability_dispositions", "obligations", "blockers",
        },
    )
    if value.get("schema_version") != 1 or value.get("kind") != "release-scope":
        error(errors, path, "expected schema_version 1 and kind release-scope")
    if value.get("status") != "READY" or value.get("blockers") != []:
        error(errors, path, "only blocker-free READY release scopes may be consumed")

    scope_digest = value.get("release_scope_digest")
    scope_material = {
        key: value.get(key)
        for key in (
            "schema_version", "spec_snapshot_digest", "release_profile_id",
            "capability_dispositions", "obligations",
        )
    }
    expected_digest = checked_canonical_digest(scope_material, errors, path, "release scope")
    if not isinstance(scope_digest, str) or not DIGEST_RE.fullmatch(scope_digest):
        error(errors, path, "release_scope_digest must be a sha256 digest")
    elif expected_digest is not None and scope_digest != expected_digest:
        error(errors, path, "release_scope_digest does not match canonical scope content")
    elif path.stem != scope_digest.removeprefix("sha256:"):
        error(errors, path, "release scope filename must equal its digest without the sha256 prefix")

    snapshot_digest = value.get("spec_snapshot_digest")
    if not isinstance(snapshot_digest, str) or not DIGEST_RE.fullmatch(snapshot_digest):
        error(errors, path, "spec_snapshot_digest must be a sha256 digest")
        snapshot = None
    else:
        snapshot = snapshots.get(snapshot_digest)
        if snapshot is None:
            error(errors, path, f"release scope references unknown snapshot {snapshot_digest}")
        elif snapshot.get("schema_version") != 2:
            error(errors, path, "release scope requires a normalized schema-version 2 snapshot")

    profile_id = value.get("release_profile_id")
    if not isinstance(profile_id, str) or not RELEASE_PROFILE_ID_RE.fullmatch(profile_id):
        error(errors, path, "release_profile_id is invalid")
        profile_id = None

    dispositions = value.get("capability_dispositions")
    disposition_map: dict[str, str] = {}
    disposition_order: list[str] = []
    if not isinstance(dispositions, list) or not dispositions:
        error(errors, path, "capability_dispositions must be a non-empty list")
    else:
        for row in dispositions:
            if not isinstance(row, dict):
                error(errors, path, "capability disposition must be an object")
                continue
            required_keys(errors, path, row, {"capability_id", "disposition"})
            capability_id = row.get("capability_id")
            disposition = row.get("disposition")
            if not isinstance(capability_id, str) or not CAPABILITY_ID_RE.fullmatch(capability_id):
                error(errors, path, f"invalid capability disposition id: {capability_id!r}")
                continue
            if disposition not in {"IMPLEMENT", "ENFORCE_DISABLED"}:
                error(errors, path, f"invalid capability disposition for {capability_id}: {disposition!r}")
                continue
            if capability_id in disposition_map:
                error(errors, path, f"duplicate capability disposition: {capability_id}")
            disposition_map[capability_id] = disposition
            disposition_order.append(capability_id)
        if disposition_order != sorted(disposition_order):
            error(errors, path, "capability_dispositions must be sorted by capability_id")

    if snapshot is not None:
        capability_ids = snapshot_catalog_ids(snapshot, "capabilities")
        if set(disposition_map) != capability_ids:
            error(errors, path, "capability_dispositions must exactly cover the snapshot capability catalog")
        profile_rows = snapshot_catalog_rows(snapshot, "release_profiles")
        selected_profile_rows = {
            identifier: row
            for identifier, row in profile_rows.items()
            if row.get("release_profile", "PILOT") == profile_id
        }
        if not selected_profile_rows:
            error(errors, path, f"release_profile_id {profile_id!r} does not exist in the snapshot")
        elif set(selected_profile_rows) != set(disposition_map):
            error(errors, path, "release scope dispositions differ from the selected release profile")
        for capability_id, disposition in disposition_map.items():
            profile = selected_profile_rows.get(capability_id)
            if profile is None:
                continue
            explicit = profile.get("disposition")
            state = profile.get("pilot_state", profile.get("state"))
            expected = explicit if isinstance(explicit, str) else {
                "ENABLED": "IMPLEMENT",
                "DISABLED": "ENFORCE_DISABLED",
            }.get(state)
            if expected is None:
                error(errors, path, f"selected release-profile disposition for {capability_id} is unresolved")
            elif disposition != expected:
                error(errors, path, f"scope disposition for {capability_id} differs from selected release profile")

    obligations = value.get("obligations")
    obligation_ids: list[str] = []
    obligation_rows: list[dict] = []
    obligation_keys = {
        "id", "kind", "capability_id", "control_id", "acceptance_id",
        "gate_id", "component_id", "work_package", "requirement_ids", "contract_ids",
        "decision_ids", "baseline_inputs",
    }
    if not isinstance(obligations, list) or not obligations:
        error(errors, path, "obligations must be a non-empty list")
    else:
        for row in obligations:
            if not isinstance(row, dict):
                error(errors, path, "release-scope obligation must be an object")
                continue
            required_keys(errors, path, row, obligation_keys)
            identifier = row.get("id")
            kind = row.get("kind")
            if not isinstance(identifier, str) or not identifier:
                error(errors, path, "release-scope obligation id must be a non-empty string")
                continue
            if kind not in OBLIGATION_KINDS:
                error(errors, path, f"release-scope obligation {identifier} has invalid kind {kind!r}")
            obligation_ids.append(identifier)
            obligation_rows.append(row)
            for key in ("requirement_ids", "contract_ids", "decision_ids", "baseline_inputs"):
                items = row.get(key)
                if (
                    not isinstance(items, list)
                    or not all(isinstance(item, str) and item for item in items)
                    or items != sorted(items)
                    or len(items) != len(set(items))
                ):
                    error(errors, path, f"obligation {identifier} {key} must be a sorted unique string list")
        if obligation_ids != sorted(obligation_ids) or len(obligation_ids) != len(set(obligation_ids)):
            error(errors, path, "release-scope obligations must be sorted and unique by id")

    if snapshot is not None:
        capabilities = snapshot_catalog_rows(snapshot, "capabilities")
        components = snapshot_catalog_rows(snapshot, "components")
        controls = snapshot_catalog_rows(snapshot, "controls")
        requirement_catalog_ids = snapshot_catalog_ids(snapshot, "requirements")
        acceptance_ids = snapshot_catalog_ids(snapshot, "acceptance_criteria")
        contract_ids = snapshot_catalog_ids(snapshot, "contracts")
        decision_ids = snapshot_catalog_ids(snapshot, "decisions")
        work_packages = snapshot_catalog_ids(snapshot, "work_packages")
        baseline_paths = {
            row.get("path")
            for row in snapshot.get("baseline_artifacts", [])
            if isinstance(row, dict) and isinstance(row.get("path"), str)
        }
        whole_release_gates = snapshot_catalog_ids(snapshot, "whole_release_gates")
        whole_obligations: set[str] = set()
        for row in obligation_rows:
            identifier = row.get("id")
            kind = row.get("kind")
            capability_id = row.get("capability_id")
            control_id = row.get("control_id")
            acceptance_id = row.get("acceptance_id")
            gate_id = row.get("gate_id")
            component_id = row.get("component_id")
            work_package = row.get("work_package")
            for field, item, known_ids in (
                ("capability_id", capability_id, set(capabilities)),
                ("control_id", control_id, set(controls)),
                ("acceptance_id", acceptance_id, acceptance_ids),
                ("gate_id", gate_id, whole_release_gates),
                ("component_id", component_id, set(components)),
                ("work_package", work_package, work_packages),
            ):
                if item is not None and (not isinstance(item, str) or item not in known_ids):
                    error(errors, path, f"obligation {identifier} {field} does not resolve in the snapshot")
            for key, known_ids in (
                ("requirement_ids", requirement_catalog_ids),
                ("contract_ids", contract_ids),
                ("decision_ids", decision_ids),
                ("baseline_inputs", baseline_paths),
            ):
                items = row.get(key)
                if isinstance(items, list) and all(isinstance(item, str) for item in items):
                    unknown = sorted(set(items) - known_ids)
                    if unknown:
                        error(errors, path, f"obligation {identifier} {key} contains unknown values: {', '.join(unknown)}")

            expected_identifier: str | None = None
            if kind == "IMPLEMENT_CONTROL":
                if not all(isinstance(item, str) for item in (capability_id, control_id, component_id, work_package)):
                    error(errors, path, f"IMPLEMENT_CONTROL obligation {identifier} lacks its semantic owner fields")
                if acceptance_id is not None or gate_id is not None:
                    error(errors, path, f"IMPLEMENT_CONTROL obligation {identifier} has unrelated semantic fields")
                if disposition_map.get(capability_id) != "IMPLEMENT":
                    error(errors, path, f"IMPLEMENT_CONTROL obligation {identifier} is outside an IMPLEMENT capability")
                control = controls.get(control_id, {})
                expected_requirements = control.get("parent_requirement_ids", [])
                if row.get("requirement_ids") != expected_requirements:
                    error(errors, path, f"IMPLEMENT_CONTROL obligation {identifier} requirement_ids differ from its control")
                expected_components = control.get("component_ids", [])
                if expected_components != [component_id]:
                    error(errors, path, f"IMPLEMENT_CONTROL obligation {identifier} component differs from its control owner")
                expected_work_package = components.get(component_id, {}).get("work_package")
                if work_package != expected_work_package:
                    error(errors, path, f"IMPLEMENT_CONTROL obligation {identifier} work_package differs from its component")
                expected_identifier = f"IMPLEMENT_CONTROL:{capability_id}:{control_id}"
            elif kind in {"VERIFY_ACCEPTANCE", "ENFORCE_DISABLED"}:
                if not all(
                    isinstance(item, str)
                    for item in (capability_id, acceptance_id, component_id, work_package)
                ):
                    error(errors, path, f"{kind} obligation {identifier} lacks capability/acceptance owner fields")
                if any(item is not None for item in (control_id, gate_id)):
                    error(errors, path, f"{kind} obligation {identifier} has unrelated semantic fields")
                expected_disposition = "IMPLEMENT" if kind == "VERIFY_ACCEPTANCE" else "ENFORCE_DISABLED"
                if disposition_map.get(capability_id) != expected_disposition:
                    error(errors, path, f"{kind} obligation {identifier} differs from capability disposition")
                capability = capabilities.get(capability_id, {})
                expected_component = capability.get("owner_component_id")
                if component_id != expected_component:
                    error(errors, path, f"{kind} obligation {identifier} component differs from its capability owner")
                expected_work_package = components.get(expected_component, {}).get("work_package")
                if work_package != expected_work_package:
                    error(errors, path, f"{kind} obligation {identifier} work_package differs from its component")
                if row.get("requirement_ids") != capability.get("requirement_ids", []):
                    error(errors, path, f"{kind} obligation {identifier} requirement_ids differ from its capability")
                if kind == "VERIFY_ACCEPTANCE":
                    expected_acceptance = capability.get(
                        "acceptance_ids", []
                    )
                    acceptance_source = "capability acceptance_ids"
                else:
                    expected_acceptance = selected_profile_rows.get(
                        capability_id, {}
                    ).get("disabled_acceptance_ids", [])
                    acceptance_source = "selected release-profile disabled_acceptance_ids"
                if not isinstance(expected_acceptance, list):
                    expected_acceptance = []
                if acceptance_id not in expected_acceptance:
                    error(
                        errors,
                        path,
                        f"obligation {identifier} acceptance is not assigned by {acceptance_source}",
                    )
                expected_identifier = f"{kind}:{capability_id}:{acceptance_id}"
            elif kind == "WHOLE_RELEASE_GATE":
                if not isinstance(gate_id, str) or any(
                    item is not None
                    for item in (capability_id, control_id, acceptance_id, component_id, work_package)
                ):
                    error(errors, path, f"WHOLE_RELEASE_GATE obligation {identifier} has invalid semantic fields")
                if row.get("requirement_ids") != []:
                    error(errors, path, f"WHOLE_RELEASE_GATE obligation {identifier} has unrelated requirement_ids")
                expected_identifier = f"WHOLE_RELEASE_GATE:{gate_id}"
                if isinstance(gate_id, str):
                    whole_obligations.add(gate_id)
            if expected_identifier is not None and identifier != expected_identifier:
                error(errors, path, f"obligation id {identifier!r} differs from its semantic identity {expected_identifier!r}")
        if whole_obligations != whole_release_gates:
            error(errors, path, "WHOLE_RELEASE_GATE obligations must exactly cover snapshot whole_release_gates")

    return value if len(errors) == initial_error_count else None


def load_release_scopes(
    snapshots: dict[str, dict],
    errors: list[str],
) -> dict[str, dict]:
    scopes: dict[str, dict] = {}
    for path in sorted((BACKLOG / "scopes").glob("*.json")):
        value = load_json(path, errors)
        if value is None:
            continue
        validated = validate_release_scope(path, value, snapshots, errors)
        if validated is None:
            continue
        digest = validated.get("release_scope_digest")
        if isinstance(digest, str):
            if digest in scopes:
                error(errors, path, f"duplicate release scope digest {digest}")
            else:
                scopes[digest] = validated
    return scopes


def load_bootstrap_scopes(
    snapshots: dict[str, dict],
    errors: list[str],
) -> dict[str, dict]:
    """Load blocker-free, content-addressed preparation scopes.

    Git/source replay remains the spec bridge's responsibility.  This
    structural layer validates the exact stored envelope and snapshot binding
    before a task or run may consume it.
    """

    scopes: dict[str, dict] = {}
    for path in sorted((BACKLOG / "bootstrap-scopes").glob("*.json")):
        value = load_json(path, errors)
        if value is None:
            continue
        try:
            validated = compile_bootstrap_scope.validate_ready_scope(value, path)
        except (OSError, TypeError, ValueError) as exc:
            error(errors, path, f"invalid READY bootstrap scope: {exc}")
            continue
        digest = validated.get("bootstrap_scope_digest")
        snapshot_digest = validated.get("spec_snapshot_digest")
        if not isinstance(snapshot_digest, str) or snapshot_digest not in snapshots:
            error(errors, path, f"bootstrap scope references unknown snapshot {snapshot_digest!r}")
            continue
        if isinstance(digest, str):
            if digest in scopes:
                error(errors, path, f"duplicate bootstrap scope digest {digest}")
            else:
                scopes[digest] = validated
    return scopes


def scopes_may_overlap(left: str, right: str) -> bool:
    left_scope = parse_scope(left)
    right_scope = parse_scope(right)
    if left_scope is None or right_scope is None:
        # Invalid scopes are rejected separately.  Treating them as overlapping
        # prevents a malformed value from weakening a safety check meanwhile.
        return True
    left_parts, left_recursive = left_scope
    right_parts, right_recursive = right_scope
    if left_parts == right_parts:
        return True
    if left_recursive and right_parts[: len(left_parts)] == left_parts:
        return True
    if right_recursive and left_parts[: len(right_parts)] == right_parts:
        return True
    return False


def validate_discovery_links(errors: list[str]) -> None:
    for discovery_root in (ROOT / ".agents/skills", ROOT / ".claude/skills"):
        for name in sorted(SKILL_NAMES):
            path = discovery_root / name
            expected = (AUTOMATION / "skills" / name).resolve()
            if not path.is_symlink():
                error(errors, path, "must be a symlink to the canonical skill")
            elif path.resolve() != expected:
                error(errors, path, f"resolves to {path.resolve()}, expected {expected}")


def validate_root_instructions(errors: list[str]) -> None:
    agents_path = ROOT / "AGENTS.md"
    claude_path = ROOT / "CLAUDE.md"
    try:
        agents_text = agents_path.read_text(encoding="utf-8")
    except OSError as exc:
        error(errors, agents_path, str(exc))
        agents_text = ""
    for required in (
        "automation/spec/",
        "automation/roles/",
        "automation/skills/",
        "backlog/**",
        "backlog/snapshots/",
        "make verify-automation",
    ):
        if required not in agents_text:
            error(errors, agents_path, f"missing canonical routing rule for {required}")
    try:
        claude_text = claude_path.read_text(encoding="utf-8")
    except OSError as exc:
        error(errors, claude_path, str(exc))
        claude_text = ""
    if not claude_text.startswith("@AGENTS.md\n"):
        error(errors, claude_path, "must import AGENTS.md instead of duplicating it")


def validate_task(
    path: Path,
    value: dict,
    body: str,
    snapshots: dict[str, dict],
    scopes: dict[str, dict],
    errors: list[str],
) -> dict | None:
    initial_error_count = len(errors)
    validate_schema_instance(
        value,
        AUTOMATION / "schemas/task.schema.json",
        path,
        errors,
    )
    required_keys(errors, path, value, {"schema_version", "kind", "immutable", "execution"})
    if value.get("schema_version") != 4 or value.get("kind") != "task":
        error(errors, path, "expected schema_version 4 and kind task")
    immutable = value.get("immutable")
    execution = value.get("execution")
    if not isinstance(immutable, dict) or not isinstance(execution, dict):
        error(errors, path, "immutable and execution must be objects")
        return None
    required_keys(errors, path, immutable, TASK_IMMUTABLE_KEYS)
    required_keys(errors, path, execution, TASK_EXECUTION_KEYS)
    task_id = immutable.get("id")
    if not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id):
        error(errors, path, "invalid task id")
    elif path.stem != task_id:
        error(errors, path, "filename must equal task id")
    run_id = immutable.get("run_id")
    if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
        error(errors, path, "invalid run id")
    snapshot_digest = immutable.get("spec_snapshot_digest")
    if not isinstance(snapshot_digest, str) or not DIGEST_RE.fullmatch(snapshot_digest):
        error(errors, path, "spec_snapshot_digest must be a sha256 digest")
        snapshot = None
    else:
        snapshot = snapshots.get(snapshot_digest)
        if snapshot is None:
            error(errors, path, f"unknown spec snapshot: {snapshot_digest}")
    scope_kind = immutable.get("scope_kind")
    if scope_kind not in {"BOOTSTRAP", "RELEASE"}:
        error(errors, path, "scope_kind must be BOOTSTRAP or RELEASE")
    scope_digest = immutable.get("scope_digest")
    if not isinstance(scope_digest, str) or not DIGEST_RE.fullmatch(scope_digest):
        error(errors, path, "scope_digest must be a sha256 digest")
        selected_scope = None
    else:
        selected_scope = scopes.get(scope_digest)
        if selected_scope is None:
            error(errors, path, f"unknown READY {scope_kind} scope: {scope_digest}")
        else:
            expected_kind = "bootstrap-scope" if scope_kind == "BOOTSTRAP" else "release-scope"
            if selected_scope.get("kind") != expected_kind:
                error(errors, path, f"scope_kind {scope_kind} differs from stored scope kind")
            if selected_scope.get("spec_snapshot_digest") != snapshot_digest:
                error(errors, path, "scope and task snapshot digests differ")
    campaign_branch = immutable.get("campaign_branch")
    if not valid_git_branch(campaign_branch, "campaign/"):
        error(errors, path, "campaign_branch must be a valid Git branch starting with campaign/")
    risk_class = immutable.get("risk_class")
    if not isinstance(risk_class, str) or risk_class not in {"L0", "L1", "L2", "L3"}:
        error(errors, path, "invalid risk_class")
    reviewer_role = immutable.get("reviewer_role")
    if not isinstance(reviewer_role, str) or reviewer_role not in {"reviewer", "security-reviewer"}:
        error(errors, path, "invalid reviewer_role")
    if not isinstance(immutable.get("work_package"), str) or not re.fullmatch(r"WP-[0-9]{2}", immutable["work_package"]):
        error(errors, path, "invalid work_package")
    if not isinstance(immutable.get("model_ref"), str) or not immutable["model_ref"]:
        error(errors, path, "model_ref is required")
    component_id = immutable.get("component_id")
    if not isinstance(component_id, str) or not COMPONENT_ID_RE.fullmatch(component_id):
        error(errors, path, "component_id must be a canonical component id")
    array_patterns = {
        "requirement_ids": re.compile(r"^(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}$"),
        "acceptance_ids": ACCEPTANCE_ID_RE,
        "contract_ids": CONTRACT_ID_RE,
        "obligation_ids": re.compile(r"^(?:BOOT-[0-9]{3}|[A-Z_]+:.+)$"),
        "control_ids": CONTROL_ID_RE,
        "whole_release_gate_ids": DOD_ID_RE,
        "enforced_disabled_capability_ids": CAPABILITY_ID_RE,
        "applicable_dor_ids": DOR_ID_RE,
        "applicable_dod_ids": DOD_ID_RE,
        "depends_on": TASK_ID_RE,
        "blocking_decisions": re.compile(r"^(?:Q-[0-9]{2}|DEC-[0-9]{3})$"),
    }
    valid_arrays: dict[str, list[str]] = {}
    for key in (
        "obligation_ids", "referenced_ids", "requirement_ids", "acceptance_ids", "contract_ids",
        "control_ids", "whole_release_gate_ids",
        "enforced_disabled_capability_ids", "applicable_dor_ids",
        "applicable_dod_ids", "depends_on", "inputs", "outputs",
        "blocking_decisions", "owned_paths",
        "forbidden_paths", "verification_commands", "evidence_outputs",
    ):
        items = immutable.get(key)
        valid_strings = isinstance(items, list) and all(isinstance(item, str) and item for item in items)
        if not valid_strings or len(items) != len(set(items)):
            error(errors, path, f"{key} must be a unique string list")
            valid_arrays[key] = []
            continue
        valid_arrays[key] = items
        pattern = array_patterns.get(key)
        if pattern and any(not pattern.fullmatch(item) for item in items):
            error(errors, path, f"{key} contains an invalid identifier")
    if not valid_arrays["owned_paths"] or not valid_arrays["verification_commands"]:
        error(errors, path, "owned_paths and verification_commands must be non-empty")
    if not valid_arrays["obligation_ids"]:
        error(errors, path, "obligation_ids must be non-empty")
    assigned_obligations: list[dict] = []
    if selected_scope is not None:
        obligations_by_id = {
            row["id"]: row
            for row in selected_scope.get("obligations", [])
            if isinstance(row, dict) and isinstance(row.get("id"), str)
        }
        for obligation_id in valid_arrays["obligation_ids"]:
            obligation = obligations_by_id.get(obligation_id)
            if obligation is None:
                error(errors, path, f"obligation_ids references unknown scope obligation {obligation_id}")
            else:
                assigned_obligations.append(obligation)
    assigned_kinds = {row.get("kind") for row in assigned_obligations}
    if scope_kind == "RELEASE" and "IMPLEMENT_CONTROL" in assigned_kinds and not valid_arrays["requirement_ids"]:
        error(errors, path, "IMPLEMENT_CONTROL obligations require non-empty requirement_ids")
    if scope_kind == "RELEASE" and assigned_kinds & {"VERIFY_ACCEPTANCE", "ENFORCE_DISABLED"} and not valid_arrays["acceptance_ids"]:
        error(errors, path, "acceptance obligations require non-empty acceptance_ids")
    if scope_kind == "RELEASE" and valid_arrays["referenced_ids"]:
        error(errors, path, "RELEASE task referenced_ids must be empty; release semantics come from obligation fields")
    if scope_kind == "BOOTSTRAP":
        authority_fields = (
            "whole_release_gate_ids", "enforced_disabled_capability_ids",
        )
        populated = [key for key in authority_fields if valid_arrays[key]]
        if populated:
            error(
                errors,
                path,
                "BOOTSTRAP task must leave release-authority fields empty: "
                + ", ".join(populated),
            )
    if snapshot is not None:
        catalogs = snapshot["catalogs"]
        acceptance_catalog = catalogs["acceptance_criteria"]
        acceptance_ids = {
            row["id"]
            for row in acceptance_catalog
            if isinstance(row, dict) and isinstance(row.get("id"), str)
        } if acceptance_catalog and isinstance(acceptance_catalog[0], dict) else set(acceptance_catalog)
        decision_catalog = catalogs["decisions"]
        decision_ids = {
            row["id"]
            for row in decision_catalog
            if isinstance(row, dict) and isinstance(row.get("id"), str)
        } if decision_catalog and isinstance(decision_catalog[0], dict) else set(decision_catalog)
        known = {
            "work_package": set(catalogs["work_packages"]),
            "requirement_ids": set(catalogs["requirements"]),
            "acceptance_ids": acceptance_ids,
            "contract_ids": {row["id"] for row in catalogs["contracts"]},
            "control_ids": snapshot_catalog_ids(snapshot, "controls"),
            "whole_release_gate_ids": snapshot_catalog_ids(snapshot, "whole_release_gates"),
            "enforced_disabled_capability_ids": snapshot_catalog_ids(snapshot, "capabilities"),
            "blocking_decisions": (
                {row["id"] for row in catalogs["questions"]}
                | decision_ids
            ),
        }
        if immutable.get("work_package") not in known["work_package"]:
            error(errors, path, f"unknown snapshot work package: {immutable.get('work_package')!r}")
        for key in (
            "requirement_ids", "acceptance_ids", "contract_ids", "control_ids",
            "whole_release_gate_ids", "enforced_disabled_capability_ids",
            "blocking_decisions",
        ):
            for item in immutable.get(key, []) if isinstance(immutable.get(key), list) else []:
                if item not in known[key]:
                    error(errors, path, f"{key} references unknown snapshot id {item}")
        if scope_kind == "BOOTSTRAP":
            sources = snapshot.get("sources")
            source_ids = set(sources) if isinstance(sources, dict) else set()
            for item in valid_arrays["referenced_ids"]:
                if item not in source_ids:
                    error(errors, path, f"referenced_ids references unknown snapshot source {item}")
        component_rows = snapshot_catalog_rows(snapshot, "components")
        if component_id not in component_rows:
            error(errors, path, f"component_id references unknown snapshot id {component_id}")
        expected_dor_ids = snapshot_gate_ids(snapshot, "definition_of_ready")
        expected_dod_ids = snapshot_gate_ids(snapshot, "definition_of_done")
        applicable_dor_ids = valid_arrays["applicable_dor_ids"]
        if not applicable_dor_ids or not set(applicable_dor_ids).issubset(expected_dor_ids):
            error(errors, path, "applicable_dor_ids must be a non-empty subset of the snapshot Definition of Ready catalog")
        missing_safety_dor = sorted({"DOR-011", "DOR-012"} - set(applicable_dor_ids))
        if missing_safety_dor:
            error(errors, path, "applicable_dor_ids must include mandatory safety gates: " + ", ".join(missing_safety_dor))
        conditional_dor_ids: set[str] = set()
        if valid_arrays["depends_on"]:
            conditional_dor_ids.add("DOR-005")
        if any(item.startswith("baseline/") for item in valid_arrays["inputs"]):
            conditional_dor_ids.add("DOR-009")
        decision_bindings = set(valid_arrays["blocking_decisions"])
        for obligation in assigned_obligations:
            for key in ("decision_ids", "referenced_ids"):
                values = obligation.get(key)
                if isinstance(values, list):
                    decision_bindings.update(
                        item
                        for item in values
                        if isinstance(item, str) and item.startswith(("Q-", "DEC-"))
                    )
        if decision_bindings:
            conditional_dor_ids.add("DOR-010")
        missing_conditional_dor = sorted(conditional_dor_ids - set(applicable_dor_ids))
        if missing_conditional_dor:
            error(
                errors,
                path,
                "applicable_dor_ids omits conditionally mandatory gates: "
                + ", ".join(missing_conditional_dor),
            )
        if valid_arrays["applicable_dod_ids"] != expected_dod_ids:
            error(errors, path, "applicable_dod_ids must exactly equal the snapshot Definition of Done catalog")
        if scope_kind == "RELEASE" and selected_scope is not None:
            dispositions = {
                row.get("capability_id"): row.get("disposition")
                for row in selected_scope.get("capability_dispositions", [])
                if isinstance(row, dict)
            }
            for capability_id in valid_arrays["enforced_disabled_capability_ids"]:
                if dispositions.get(capability_id) != "ENFORCE_DISABLED":
                    error(errors, path, f"capability {capability_id} is not ENFORCE_DISABLED in the release scope")
        baseline_paths = {artifact["path"] for artifact in snapshot["baseline_artifacts"]}
        for item in immutable.get("inputs", []) if isinstance(immutable.get("inputs"), list) else []:
            if item.startswith("baseline/") and item not in baseline_paths:
                error(errors, path, f"inputs references unknown snapshot baseline artifact {item}")
    valid_scopes: dict[str, list[str]] = {"owned_paths": [], "forbidden_paths": []}
    for key in valid_scopes:
        for item in valid_arrays[key]:
            if parse_scope(item) is None:
                error(errors, path, f"unsafe {key} entry: {item!r}; expected exact/path or exact/path/**")
            else:
                valid_scopes[key].append(item)
    for owned in valid_scopes["owned_paths"]:
        for protected in sorted(PROTECTED_OWNED_SCOPES):
            if scopes_may_overlap(owned, protected):
                error(errors, path, f"owned_paths entry overlaps protected scope {protected!r}: {owned!r}")
        if snapshot is not None and isinstance(component_id, str):
            component = snapshot_catalog_rows(snapshot, "components").get(component_id)
            target_path = component.get("target_path") if isinstance(component, dict) else None
            normalized_target = target_path.rstrip("/") if isinstance(target_path, str) else ""
            owned_scope = parse_scope(owned)
            target_scope = parse_scope(normalized_target)
            if (
                owned_scope is not None
                and target_scope is not None
                and owned_scope[0][: len(target_scope[0])] != target_scope[0]
            ):
                error(
                    errors,
                    path,
                    f"owned_paths entry is outside component {component_id} target_path "
                    f"{normalized_target!r}: {owned!r}",
                )
        for forbidden in valid_scopes["forbidden_paths"]:
            if scopes_may_overlap(owned, forbidden):
                error(errors, path, f"owned path {owned!r} overlaps forbidden path {forbidden!r}")
    digest_value = immutable.get("task_contract_digest")
    # v4 binds the campaign branch and generic scope tuple, and excludes only
    # the digest itself plus the
    # circular run-manifest binding.  The normalized Markdown body is frozen.
    immutable_material = {
        k: v
        for k, v in immutable.items()
        if k not in {"task_contract_digest", "manifest_digest"}
    }
    normalized_body = body.replace("\r\n", "\n").strip() + "\n"
    material = {"immutable": immutable_material, "body": normalized_body}
    expected_digest = checked_canonical_digest(material, errors, path, "immutable task contract")
    if expected_digest is not None and digest_value != expected_digest:
        error(errors, path, "task_contract_digest does not match immutable task contract")
    if not isinstance(immutable.get("manifest_digest"), str) or not DIGEST_RE.fullmatch(immutable["manifest_digest"]):
        error(errors, path, "invalid manifest_digest")
    state_value = execution.get("state")
    state = state_value if isinstance(state_value, str) else ""
    if state not in TASK_STATES:
        error(errors, path, f"invalid task state: {state_value!r}")
    if state in TASK_STATES and state not in R0_ALLOWED_TASK_STATES:
        error(errors, path, f"R0 activation is locked; task state {state} is not permitted")
    attempt = execution.get("attempt")
    max_attempts = immutable.get("max_attempts")
    if type(attempt) is not int or attempt < 0:
        error(errors, path, "attempt must be a non-negative integer")
    attempt_number = attempt if type(attempt) is int else -1
    if type(max_attempts) is not int or max_attempts < 1 or (attempt_number >= 0 and attempt_number > max_attempts):
        error(errors, path, "invalid or exceeded max_attempts")
    if state in {"RUNNING", "VERIFYING", "REWORK", "DONE"}:
        expected_id = f"{run_id}/{task_id}/{attempt_number}"
        if attempt_number < 1 or execution.get("attempt_id") != expected_id:
            error(errors, path, f"current attempt_id must be {expected_id}")
        if not isinstance(execution.get("base_commit"), str) or not SHA_RE.fullmatch(execution["base_commit"]):
            error(errors, path, "active/accepted task requires full base_commit")
        if not valid_git_branch(execution.get("branch")):
            error(errors, path, "active/accepted task requires a valid Git branch")
    if state in {"VERIFYING", "DONE"}:
        if not isinstance(execution.get("candidate_commit"), str) or not SHA_RE.fullmatch(execution["candidate_commit"]):
            error(errors, path, "VERIFYING/DONE requires candidate_commit")
    if state == "DONE":
        if execution.get("review_verdict") != "PASS":
            error(errors, path, "DONE requires reviewer PASS")
        if not isinstance(execution.get("integration_commit"), str) or not SHA_RE.fullmatch(execution["integration_commit"]):
            error(errors, path, "DONE requires integration_commit")
        if immutable.get("evidence_outputs") and not execution.get("evidence"):
            error(errors, path, "DONE task is missing required evidence")
    if state == "BLOCKED" and (not execution.get("failure_class") or not execution.get("failure_details")):
        error(errors, path, "BLOCKED requires failure_class and failure_details")
    if state in {"PLANNED", "READY", "BLOCKED"}:
        result_keys = (
            "attempt_id", "base_commit", "branch", "candidate_commit",
            "review_verdict", "integration_commit",
        )
        if attempt_number != 0 or any(execution.get(key) is not None for key in result_keys) or execution.get("evidence"):
            error(errors, path, f"{state} must not contain attempt/result state")
    if state in {"PLANNED", "READY"} and any(
        execution.get(key) is not None for key in ("failure_class", "failure_details")
    ):
        error(errors, path, f"{state} must not contain failure state")
    if state == "REWORK" and execution.get("review_verdict") != "REWORK":
        error(errors, path, "REWORK state requires REWORK reviewer verdict")
    optional_strings = (
        "attempt_id", "base_commit", "branch", "candidate_commit",
        "integration_commit", "failure_class", "failure_details",
    )
    for key in optional_strings:
        if execution.get(key) is not None and not isinstance(execution.get(key), str):
            error(errors, path, f"execution.{key} must be a string or null")
    readiness_record_digest = execution.get("readiness_record_digest")
    if (
        not isinstance(readiness_record_digest, str)
        or not DIGEST_RE.fullmatch(readiness_record_digest)
    ):
        error(errors, path, "execution.readiness_record_digest must be a sha256 digest")
    review_verdict = execution.get("review_verdict")
    if review_verdict is not None and (
        not isinstance(review_verdict, str)
        or review_verdict not in {"PASS", "REWORK", "BLOCKED"}
    ):
        error(errors, path, "execution.review_verdict is invalid")
    evidence = execution.get("evidence")
    if (
        not isinstance(evidence, list)
        or not all(isinstance(item, str) and item for item in evidence)
        or len(evidence) != len(set(evidence))
    ):
        error(errors, path, "execution.evidence must be a unique string list")
    return value if len(errors) == initial_error_count else None


def detect_cycle(tasks: dict[str, dict], errors: list[str]) -> None:
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(task_id: str, trail: list[str]) -> None:
        if task_id in visiting:
            error(errors, "backlog/tasks", "dependency cycle: " + " -> ".join(trail + [task_id]))
            return
        if task_id in visited:
            return
        visiting.add(task_id)
        immutable = tasks.get(task_id, {}).get("immutable", {})
        dependencies = immutable.get("depends_on", []) if isinstance(immutable, dict) else []
        for dependency in dependencies if isinstance(dependencies, list) else []:
            if dependency not in tasks:
                error(errors, "backlog/tasks", f"{task_id} references missing dependency {dependency}")
            else:
                visit(dependency, trail + [task_id])
        visiting.remove(task_id)
        visited.add(task_id)

    for task_id in sorted(tasks):
        visit(task_id, [])


def depends_transitively(tasks: dict[str, dict], task_id: str, dependency_id: str) -> bool:
    immutable = tasks.get(task_id, {}).get("immutable", {})
    dependencies = immutable.get("depends_on", []) if isinstance(immutable, dict) else []
    pending = list(dependencies) if isinstance(dependencies, list) else []
    visited: set[str] = set()
    while pending:
        current = pending.pop()
        if current == dependency_id:
            return True
        if current in visited:
            continue
        visited.add(current)
        current_immutable = tasks.get(current, {}).get("immutable", {})
        current_dependencies = (
            current_immutable.get("depends_on", [])
            if isinstance(current_immutable, dict)
            else []
        )
        if isinstance(current_dependencies, list):
            pending.extend(current_dependencies)
    return False


def validate_manifest_scopes(task_ids: list[str], tasks: dict[str, dict], errors: list[str]) -> None:
    for index, left_id in enumerate(task_ids):
        left = tasks.get(left_id)
        if left is None:
            continue
        for right_id in task_ids[index + 1:]:
            right = tasks.get(right_id)
            if right is None:
                continue
            overlaps = any(
                scopes_may_overlap(left_scope, right_scope)
                for left_scope in (
                    left.get("immutable", {}).get("owned_paths", [])
                    if isinstance(left.get("immutable"), dict)
                    and isinstance(left.get("immutable", {}).get("owned_paths"), list)
                    else []
                )
                for right_scope in (
                    right.get("immutable", {}).get("owned_paths", [])
                    if isinstance(right.get("immutable"), dict)
                    and isinstance(right.get("immutable", {}).get("owned_paths"), list)
                    else []
                )
            )
            ordered = (
                depends_transitively(tasks, left_id, right_id)
                or depends_transitively(tasks, right_id, left_id)
            )
            if overlaps and not ordered:
                error(
                    errors,
                    "backlog/tasks",
                    f"overlapping owned_paths for {left_id} and {right_id} are not dependency-ordered",
                )


def validate_run(
    path: Path,
    value: dict,
    tasks: dict[str, dict],
    snapshots: dict[str, dict],
    scopes: dict[str, dict],
    errors: list[str],
    readiness_records: dict[str, dict] | None = None,
) -> dict | None:
    initial_error_count = len(errors)
    validate_schema_instance(
        value,
        AUTOMATION / "schemas/run.schema.json",
        path,
        errors,
    )
    required_keys(errors, path, value, {"schema_version", "kind", "manifest", "execution"})
    if value.get("schema_version") != 4 or value.get("kind") != "run":
        error(errors, path, "expected schema_version 4 and kind run")
    manifest = value.get("manifest")
    execution = value.get("execution")
    if not isinstance(manifest, dict) or not isinstance(execution, dict):
        error(errors, path, "manifest and execution must be objects")
        return None
    required_keys(errors, path, manifest, RUN_MANIFEST_KEYS)
    required_keys(errors, path, execution, RUN_EXECUTION_KEYS)
    run_id = manifest.get("run_id")
    if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
        error(errors, path, "invalid run id")
    elif path.stem != run_id:
        error(errors, path, "filename must equal run id")
    digest_value = manifest.get("manifest_digest")
    material = {k: v for k, v in manifest.items() if k != "manifest_digest"}
    expected_digest = checked_canonical_digest(material, errors, path, "immutable run manifest")
    if expected_digest is not None and digest_value != expected_digest:
        error(errors, path, "manifest_digest does not match immutable manifest")
    if not valid_git_branch(manifest.get("campaign_branch"), "campaign/"):
        error(errors, path, "campaign_branch must be a valid Git branch starting with campaign/")
    scope_kind = manifest.get("scope_kind")
    if scope_kind not in {"BOOTSTRAP", "RELEASE"}:
        error(errors, path, "scope_kind must be BOOTSTRAP or RELEASE")
    release_profile_id = manifest.get("release_profile_id")
    if scope_kind == "RELEASE":
        if not isinstance(release_profile_id, str) or not RELEASE_PROFILE_ID_RE.fullmatch(release_profile_id):
            error(errors, path, "RELEASE run requires a valid release_profile_id")
    elif release_profile_id is not None:
        error(errors, path, "BOOTSTRAP run requires release_profile_id null")
    snapshot_digest = manifest.get("spec_snapshot_digest")
    if not isinstance(snapshot_digest, str) or not DIGEST_RE.fullmatch(snapshot_digest):
        error(errors, path, "spec_snapshot_digest must be a sha256 digest")
    elif snapshot_digest not in snapshots:
        error(errors, path, f"unknown spec snapshot: {snapshot_digest}")
    scope_digest = manifest.get("scope_digest")
    if not isinstance(scope_digest, str) or not DIGEST_RE.fullmatch(scope_digest):
        error(errors, path, "scope_digest must be a sha256 digest")
        selected_scope = None
    else:
        selected_scope = scopes.get(scope_digest)
        if selected_scope is None:
            error(errors, path, f"unknown READY {scope_kind} scope: {scope_digest}")
        else:
            expected_scope_kind = "bootstrap-scope" if scope_kind == "BOOTSTRAP" else "release-scope"
            if selected_scope.get("kind") != expected_scope_kind:
                error(errors, path, f"scope_kind {scope_kind} differs from stored scope kind")
            if selected_scope.get("spec_snapshot_digest") != snapshot_digest:
                error(errors, path, "run and scope snapshot digests differ")
            if scope_kind == "RELEASE" and selected_scope.get("release_profile_id") != release_profile_id:
                error(errors, path, "run and release scope profile ids differ")
    coverage_digest = manifest.get("coverage_digest")
    if not isinstance(coverage_digest, str) or not DIGEST_RE.fullmatch(coverage_digest):
        error(errors, path, "coverage_digest must be a sha256 digest")
    task_ids = manifest.get("task_ids")
    digest_map = manifest.get("task_contract_digests")
    readiness_digest_map = manifest.get("readiness_record_digests")
    valid_task_ids = (
        isinstance(task_ids, list)
        and all(isinstance(item, str) and TASK_ID_RE.fullmatch(item) for item in task_ids)
    )
    if not valid_task_ids or not task_ids or len(task_ids) != len(set(task_ids)):
        error(errors, path, "task_ids must be a non-empty unique list")
        task_ids = []
    if not isinstance(digest_map, dict) or set(digest_map) != set(task_ids):
        error(errors, path, "task_contract_digests must exactly cover task_ids")
        digest_map = {}
    elif any(
        not isinstance(task_digest, str) or not DIGEST_RE.fullmatch(task_digest)
        for task_digest in digest_map.values()
    ):
        error(errors, path, "task_contract_digests values must be sha256 digests")
    if not isinstance(readiness_digest_map, dict) or set(readiness_digest_map) != set(task_ids):
        error(errors, path, "readiness_record_digests must exactly cover task_ids")
        readiness_digest_map = {}
    elif any(
        not isinstance(readiness_digest, str) or not DIGEST_RE.fullmatch(readiness_digest)
        for readiness_digest in readiness_digest_map.values()
    ):
        error(errors, path, "readiness_record_digests values must be sha256 digests")
    elif len(set(readiness_digest_map.values())) != len(readiness_digest_map):
        error(errors, path, "readiness_record_digests must be unique per task")
    manifest_task_ids = set(task_ids)
    for task_id in task_ids:
        task = tasks.get(task_id)
        if task is None:
            error(errors, path, f"manifest references missing task {task_id}")
            continue
        immutable = task["immutable"]
        for key in (
            "run_id", "campaign_branch", "manifest_digest", "spec_snapshot_digest",
            "scope_kind", "scope_digest",
        ):
            expected = run_id if key == "run_id" else manifest.get(key)
            if immutable.get(key) != expected:
                error(errors, BACKLOG / "tasks" / f"{task_id}.md", f"{key} differs from run")
        if digest_map.get(task_id) != immutable.get("task_contract_digest"):
            error(errors, path, f"task digest mismatch for {task_id}")
        task_readiness_digest = task.get("execution", {}).get("readiness_record_digest")
        if readiness_digest_map.get(task_id) != task_readiness_digest:
            error(errors, path, f"readiness record digest mismatch for {task_id}")
        if (
            readiness_records is not None
            and isinstance(task_readiness_digest, str)
            and task_readiness_digest not in readiness_records
        ):
            error(errors, path, f"missing exact readiness record for {task_id}: {task_readiness_digest}")
        dependencies = immutable.get("depends_on", [])
        if isinstance(dependencies, list):
            outside = sorted(
                dependency
                for dependency in dependencies
                if isinstance(dependency, str) and dependency not in manifest_task_ids
            )
            if outside:
                error(
                    errors,
                    BACKLOG / "tasks" / f"{task_id}.md",
                    "dependencies outside run manifest: " + ", ".join(outside),
                )
        task_state = task.get("execution", {}).get("state")
        if isinstance(task_state, str) and task_state in TASK_STATES and task_state not in R0_ALLOWED_TASK_STATES:
            error(errors, BACKLOG / "tasks" / f"{task_id}.md", f"task state {task_state} is locked in R0")
    if selected_scope is not None and task_ids:
        exact_tasks = {
            task_id: tasks[task_id]
            for task_id in task_ids
            if task_id in tasks
        }
        if scope_kind == "BOOTSTRAP":
            coverage_report = bootstrap_coverage.validate_bootstrap_coverage(
                selected_scope,
                exact_tasks,
                expected_run_id=run_id if isinstance(run_id, str) else None,
            )
        else:
            # The release coverage oracle predates the generic schema-v4 tuple.
            # Feed it a compatibility view without changing the frozen tasks.
            release_tasks = {
                task_id: {
                    **task,
                    "immutable": {
                        **task["immutable"],
                        "release_scope_digest": task["immutable"].get("scope_digest"),
                    },
                }
                for task_id, task in exact_tasks.items()
            }
            coverage_report = scope_coverage.validate_scope_coverage(
                selected_scope,
                release_tasks,
                expected_run_id=run_id if isinstance(run_id, str) else None,
            )
        if coverage_report.get("task_ids") != sorted(task_ids):
            error(errors, path, "coverage task set does not exactly equal manifest task_ids")
        if coverage_report.get("status") != "READY":
            report_errors = coverage_report.get("errors")
            if isinstance(report_errors, list):
                for report_error in report_errors:
                    if not isinstance(report_error, dict):
                        continue
                    code = report_error.get("code", "COVERAGE_INVALID")
                    detail = report_error.get("detail", "scope coverage is invalid")
                    task_label = report_error.get("task_id")
                    obligation_label = report_error.get("obligation_id")
                    context = ", ".join(
                        item
                        for item in (
                            f"task={task_label}" if isinstance(task_label, str) else "",
                            f"obligation={obligation_label}" if isinstance(obligation_label, str) else "",
                        )
                        if item
                    )
                    suffix = f" ({context})" if context else ""
                    error(errors, path, f"scope coverage {code}: {detail}{suffix}")
            else:
                error(errors, path, "scope coverage report is not READY")
        elif coverage_report.get("coverage_digest") != coverage_digest:
            error(errors, path, "coverage_digest does not match exact READY scope coverage")
        if readiness_records is not None and snapshot_digest in snapshots:
            for task_id, task in sorted(exact_tasks.items()):
                readiness_digest = task.get("execution", {}).get("readiness_record_digest")
                record = (
                    readiness_records.get(readiness_digest)
                    if isinstance(readiness_digest, str)
                    else None
                )
                if record is None:
                    continue
                report = readiness.evaluate_readiness(
                    task,
                    snapshots[snapshot_digest],
                    selected_scope,
                    record,
                    peer_tasks=[
                        peer
                        for peer_id, peer in sorted(exact_tasks.items())
                        if peer_id != task_id
                    ],
                )
                if report.get("status") != "PASS" or report.get("readiness_valid") is not True:
                    findings = report.get("findings")
                    if isinstance(findings, list):
                        for finding in findings:
                            if not isinstance(finding, dict):
                                continue
                            code = finding.get("code", "READINESS_INVALID")
                            detail = finding.get("detail", "readiness replay failed")
                            gate_id = finding.get("gate_id")
                            suffix = f" gate={gate_id}" if isinstance(gate_id, str) else ""
                            error(
                                errors,
                                path,
                                f"readiness {task_id} {code}: {detail}{suffix}",
                            )
                    else:
                        error(errors, path, f"readiness replay failed for {task_id}")
    validate_manifest_scopes(task_ids, tasks, errors)
    state_value = execution.get("state")
    state = state_value if isinstance(state_value, str) else ""
    if state not in RUN_STATES:
        error(errors, path, f"invalid run state: {state_value!r}")
    elif state not in R0_ALLOWED_RUN_STATES:
        error(errors, path, f"R0 activation is locked; run state {state} is not permitted")
    attempts_used = execution.get("attempts_used")
    max_attempts_total = manifest.get("max_attempts_total")
    if type(attempts_used) is not int or attempts_used < 0:
        error(errors, path, "attempts_used must be a non-negative integer")
    elif type(max_attempts_total) is int and attempts_used > max_attempts_total:
        error(errors, path, "attempt budget exceeded")
    cost_used = execution.get("cost_units_used")
    max_cost = manifest.get("max_cost_units")
    if not is_finite_number(cost_used) or cost_used < 0:
        error(errors, path, "cost_units_used must be finite and non-negative")
    elif is_finite_number(max_cost) and cost_used > max_cost:
        error(errors, path, "cost budget exceeded")
    residual_tasks = execution.get("residual_tasks")
    if (
        not isinstance(residual_tasks, list)
        or not all(isinstance(item, str) and TASK_ID_RE.fullmatch(item) for item in residual_tasks)
        or len(residual_tasks) != len(set(residual_tasks))
    ):
        error(errors, path, "residual_tasks must be a unique task-id list")
    required_qualification = manifest.get("required_qualification")
    if not isinstance(required_qualification, str) or required_qualification not in {"P0", "P1", "P2", "P3"}:
        error(errors, path, "required_qualification must be P0-P3")
    for key in ("environment_qualification_digest", "runtime_selection_digest"):
        if not isinstance(manifest.get(key), str) or not DIGEST_RE.fullmatch(manifest[key]):
            error(errors, path, f"{key} must be a sha256 digest")
    environment_bindings = {
        "environment_qualification_digest": AUTOMATION / "environment/qualification.json",
        "runtime_selection_digest": AUTOMATION / "environment/runtime-selection.json",
    }
    for key, environment_path in environment_bindings.items():
        environment_value = load_json(environment_path, errors)
        if environment_value is None:
            continue
        expected_environment_digest = checked_canonical_digest(
            environment_value,
            errors,
            environment_path,
            key,
        )
        if (
            expected_environment_digest is not None
            and manifest.get(key) != expected_environment_digest
        ):
            error(
                errors,
                path,
                f"{key} does not match canonical {environment_path.name}",
            )
    for key in ("generation", "max_parallelism", "max_attempts_total", "max_wall_time_minutes"):
        value_for_key = manifest.get(key)
        if type(value_for_key) is not int or value_for_key < 1:
            error(errors, path, f"{key} must be a positive integer")
    if not is_finite_number(max_cost) or max_cost < 0:
        error(errors, path, "max_cost_units must be finite and non-negative")
    if state == "PLANNED":
        lifecycle_keys = (
            "activated_by", "activated_at", "started_at", "finished_at",
            "final_commit", "failure_class", "failure_details",
        )
        if (
            any(execution.get(key) is not None for key in lifecycle_keys)
            or attempts_used != 0
            or cost_used != 0
            or bool(residual_tasks)
        ):
            error(errors, path, "PLANNED must not contain lifecycle/result/budget state")
    if state in ACTIVE_RUN_STATES | {"COMPLETE", "BLOCKED", "ABORTED"}:
        if not execution.get("activated_by") or not execution.get("activated_at"):
            error(errors, path, f"{state} requires explicit activation authority and time")
    if state in {"RUNNING", "FINAL_VERIFYING", "COMPLETE", "BLOCKED", "ABORTED"} and not execution.get("started_at"):
        error(errors, path, f"{state} requires started_at")
    if state == "COMPLETE":
        non_done = [task_id for task_id in task_ids if tasks.get(task_id, {}).get("execution", {}).get("state") != "DONE"]
        if non_done:
            error(errors, path, f"COMPLETE run has non-DONE tasks: {', '.join(non_done)}")
        if execution.get("residual_tasks"):
            error(errors, path, "COMPLETE run has residual_tasks")
        if not isinstance(execution.get("final_commit"), str) or not SHA_RE.fullmatch(execution["final_commit"]):
            error(errors, path, "COMPLETE requires final_commit")
    if state in {"BLOCKED", "ABORTED"} and not execution.get("failure_class"):
        error(errors, path, f"{state} requires failure_class")
    optional_strings = (
        "activated_by", "activated_at", "started_at", "finished_at",
        "final_commit", "failure_class", "failure_details",
    )
    for key in optional_strings:
        if execution.get(key) is not None and not isinstance(execution.get(key), str):
            error(errors, path, f"execution.{key} must be a string or null")
    return value if len(errors) == initial_error_count else None


def validate_backlog(errors: list[str]) -> tuple[int, int, int, int, int]:
    snapshots = load_spec_snapshots(errors)
    readiness_records = load_readiness_records(errors)
    release_scopes = load_release_scopes(snapshots, errors)
    bootstrap_scopes = load_bootstrap_scopes(snapshots, errors)
    duplicate_scope_digests = set(release_scopes) & set(bootstrap_scopes)
    for digest in sorted(duplicate_scope_digests):
        error(errors, "backlog", f"scope digest is ambiguous across kinds: {digest}")
    scopes = {**release_scopes, **bootstrap_scopes}
    tasks: dict[str, dict] = {}
    for path in sorted((BACKLOG / "tasks").glob("*.md")):
        loaded = load_json_front_matter(path, errors)
        if loaded is None:
            continue
        value = validate_task(path, loaded[0], loaded[1], snapshots, scopes, errors)
        if value is not None:
            task_id = value["immutable"].get("id")
            if not isinstance(task_id, str):
                continue
            if task_id in tasks:
                error(errors, path, "duplicate task id")
            else:
                tasks[task_id] = value
    detect_cycle(tasks, errors)

    runs: dict[str, dict] = {}
    active = 0
    for path in sorted((BACKLOG / "runs").glob("*.md")):
        loaded = load_json_front_matter(path, errors)
        if loaded is None:
            continue
        value = validate_run(
            path,
            loaded[0],
            tasks,
            snapshots,
            scopes,
            errors,
            readiness_records=readiness_records,
        )
        if value is not None:
            run_id = value["manifest"].get("run_id")
            if run_id in runs:
                error(errors, path, "duplicate run id")
            elif isinstance(run_id, str):
                runs[run_id] = value
            if value["execution"].get("state") in ACTIVE_RUN_STATES:
                active += 1
    if active > 1:
        error(errors, "backlog/runs", "more than one active run")

    task_run_bindings: dict[str, list[str]] = {}
    for run_id, run in runs.items():
        for task_id in run["manifest"].get("task_ids", []):
            task_run_bindings.setdefault(task_id, []).append(run_id)
    multiply_bound = {
        task_id: run_ids
        for task_id, run_ids in task_run_bindings.items()
        if len(run_ids) != 1
    }
    for task_id, run_ids in sorted(multiply_bound.items()):
        error(errors, "backlog/runs", f"{task_id} is present in multiple runs: {', '.join(sorted(run_ids))}")
    referenced = set(task_run_bindings)
    orphaned = set(tasks) - referenced
    if orphaned:
        error(errors, "backlog/tasks", f"tasks not present in any run: {', '.join(sorted(orphaned))}")

    qualification = load_json(AUTOMATION / "environment/qualification.json", errors)
    runtime = load_json(AUTOMATION / "environment/runtime-selection.json", errors)
    if active:
        if not qualification or qualification.get("status") != "QUALIFIED":
            error(errors, "automation/environment/qualification.json", "active run requires QUALIFIED environment")
        if not runtime or runtime.get("status") != "SELECTED":
            error(errors, "automation/environment/runtime-selection.json", "active run requires selected runtime")
        if qualification and qualification.get("status") == "QUALIFIED":
            rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
            qualified_level = qualification.get("level")
            for run in runs.values():
                if run["execution"].get("state") in ACTIVE_RUN_STATES:
                    required_level = run["manifest"].get("required_qualification")
                    if qualified_level not in rank or required_level not in rank or rank[qualified_level] < rank[required_level]:
                        error(errors, "automation/environment/qualification.json", f"qualified level {qualified_level!r} is below active run requirement {required_level!r}")
    return len(snapshots), len(scopes), len(tasks), len(runs), active


def validate_generated(errors: list[str]) -> None:
    result = subprocess.run(
        [sys.executable, str(AUTOMATION / "generators/render_agent_definitions.py"), "--check"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode:
        for line in (result.stderr or result.stdout).splitlines():
            error(errors, "generated-agents", line.removeprefix("ERROR: "))

    for path in sorted((ROOT / ".codex/agents").glob("*.toml")):
        try:
            value = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            error(errors, path, f"invalid TOML: {exc}")
            continue
        for key in ("name", "description", "developer_instructions"):
            if not isinstance(value.get(key), str) or not value[key].strip():
                error(errors, path, f"missing native Codex field {key}")

    for path in sorted((ROOT / ".claude/agents").glob("*.md")):
        text = path.read_text(encoding="utf-8")
        if not text.startswith("---\n") or "\n---\n" not in text[4:]:
            error(errors, path, "invalid Claude agent front matter")
            continue
        front, body = text[4:].split("\n---\n", 1)
        for key in ("name:", "description:", "skills:"):
            if not any(line.startswith(key) for line in front.splitlines()):
                error(errors, path, f"missing native Claude field {key[:-1]}")
        if len(body.strip()) < 100:
            error(errors, path, "Claude agent prompt is incomplete")


def main() -> int:
    errors: list[str] = []
    roles = validate_roles(errors)
    validate_skills(errors)
    validate_providers(errors, roles)
    validate_json_assets(errors)
    records = validate_records(errors)
    validate_environment_state(errors)
    validate_discovery_links(errors)
    validate_root_instructions(errors)
    snapshots, scopes, tasks, runs, active = validate_backlog(errors)
    validate_generated(errors)

    if errors:
        for item in errors:
            print(f"ERROR: {item}", file=sys.stderr)
        print(f"Automation validation failed with {len(errors)} error(s).", file=sys.stderr)
        return 1
    status = "no active campaign" if active == 0 else "one active campaign"
    print(
        f"Validated automation: {len(roles)} roles, {len(SKILL_NAMES)} skills, "
        f"{snapshots} spec snapshots, {scopes} READY scopes, {records} records, "
        f"{tasks} tasks, {runs} runs; {status}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
