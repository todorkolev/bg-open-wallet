#!/usr/bin/env python3
"""Validate the R0 agent-delivery scaffold and Markdown/Git state offline."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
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
    "spec_snapshot_digest", "work_package",
    "requirement_ids", "acceptance_ids", "contract_ids", "depends_on",
    "inputs", "outputs", "blocking_decisions", "owned_paths", "forbidden_paths",
    "verification_commands", "evidence_outputs", "risk_class", "reviewer_role",
    "max_attempts", "model_ref",
}
TASK_EXECUTION_KEYS = {
    "state", "attempt", "attempt_id", "base_commit", "branch", "candidate_commit",
    "review_verdict", "integration_commit", "evidence", "failure_class", "failure_details",
}
RUN_MANIFEST_KEYS = {
    "run_id", "generation", "campaign_branch", "manifest_digest",
    "spec_snapshot_digest", "environment_qualification_digest",
    "runtime_selection_digest", "task_contract_digests", "task_ids",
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
PROTECTED_OWNED_SCOPES = {
    ".git/**",
    "backlog/**",
    ".agents/skills/**",
    ".claude/agents/**",
    ".claude/skills/**",
    ".codex/agents/**",
    "automation/providers/**",
    "automation/roles/**",
    "automation/schemas/**",
    "automation/skills/**",
    "automation/spec/**",
}


def error(errors: list[str], path: Path | str, message: str) -> None:
    label = str(path.relative_to(ROOT)) if isinstance(path, Path) else path
    errors.append(f"{label}: {message}")


def load_json(path: Path, errors: list[str]) -> dict | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        error(errors, path, f"invalid JSON: {exc}")
        return None
    if not isinstance(value, dict):
        error(errors, path, "top-level value must be an object")
        return None
    return value


def load_json_front_matter(path: Path, errors: list[str]) -> tuple[dict, str] | None:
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
        value = json.loads(front)
    except (ValueError, json.JSONDecodeError) as exc:
        error(errors, path, f"front matter must be one JSON object: {exc}")
        return None
    if not isinstance(value, dict):
        error(errors, path, "front matter must be an object")
        return None
    return value, body


def canonical_digest(value: dict) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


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
        provider = value.get("provider")
        if provider not in {"codex", "claude"}:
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
            load_json(path, errors)

    for name in ("result", "review", "evidence"):
        schema_path = AUTOMATION / "schemas" / f"{name}.schema.json"
        example_path = AUTOMATION / "templates" / f"{name}.example.json"
        schema = load_json(schema_path, errors)
        example = load_json(example_path, errors)
        if schema is None or example is None:
            continue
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
        properties = schema.get("properties", {})
        if properties.get("schema_version", {}).get("const") != 2:
            error(errors, schema_path, "task/run schema_version must be 2")
        schema_immutable = properties.get(immutable_name, {})
        schema_execution = properties.get(execution_name, {})
        if set(schema_immutable.get("required", [])) != immutable_keys:
            error(errors, schema_path, f"{immutable_name} required keys differ from validator")
        if set(schema_execution.get("required", [])) != execution_keys:
            error(errors, schema_path, f"{execution_name} required keys differ from validator")
        metadata = loaded[0]
        if metadata.get("schema_version") != 2:
            error(errors, template_path, "task/run template schema_version must be 2")
        if set(metadata.get(immutable_name, {})) != immutable_keys:
            error(errors, template_path, f"{immutable_name} keys differ from validator")
        if set(metadata.get(execution_name, {})) != execution_keys:
            error(errors, template_path, f"{execution_name} keys differ from validator")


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


def validate_spec_snapshot(path: Path, value: dict, errors: list[str]) -> dict | None:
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
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        error(errors, path, "snapshot_digest must be a sha256 digest")
    elif digest != canonical_digest(material):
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
        if row.get("status") not in {"BLOCKED", "PLANNED", "PENDING PIN", "PENDING AUTHORITY", "READY"}:
            error(errors, path, f"invalid snapshot contract status: {row.get('status')!r}")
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
        if status not in {"OPEN", "READY", "DECIDED", "SUPERSEDED"}:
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
            if locator.get("ref") not in ref_names:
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


def static_scope_prefix(pattern: str) -> tuple[str, ...]:
    parts: list[str] = []
    for part in pattern.strip("/").split("/"):
        if any(character in part for character in "*?["):
            break
        parts.append(part)
    return tuple(parts)


def scopes_may_overlap(left: str, right: str) -> bool:
    left_has_glob = any(character in left for character in "*?[")
    right_has_glob = any(character in right for character in "*?[")
    if not left_has_glob and not right_has_glob:
        return left.rstrip("/") == right.rstrip("/")
    left_prefix = static_scope_prefix(left)
    right_prefix = static_scope_prefix(right)
    limit = min(len(left_prefix), len(right_prefix))
    return not limit or left_prefix[:limit] == right_prefix[:limit]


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
    errors: list[str],
) -> dict | None:
    required_keys(errors, path, value, {"schema_version", "kind", "immutable", "execution"})
    if value.get("schema_version") != 2 or value.get("kind") != "task":
        error(errors, path, "expected schema_version 2 and kind task")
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
    campaign_branch = immutable.get("campaign_branch")
    if not isinstance(campaign_branch, str) or not campaign_branch.startswith("campaign/"):
        error(errors, path, "campaign_branch must start with campaign/")
    if immutable.get("risk_class") not in {"L0", "L1", "L2", "L3"}:
        error(errors, path, "invalid risk_class")
    if immutable.get("reviewer_role") not in {"reviewer", "security-reviewer"}:
        error(errors, path, "invalid reviewer_role")
    if not isinstance(immutable.get("work_package"), str) or not re.fullmatch(r"WP-[0-9]{2}", immutable["work_package"]):
        error(errors, path, "invalid work_package")
    if not isinstance(immutable.get("model_ref"), str) or not immutable["model_ref"]:
        error(errors, path, "model_ref is required")
    array_patterns = {
        "requirement_ids": re.compile(r"^(?:WAL|SRV|INC|GOV|DAT|SEC|SUP|OPS)-[0-9]{3}$"),
        "acceptance_ids": re.compile(r"^ACC-[0-9]{3}$"),
        "contract_ids": re.compile(r"^CTR-[0-9]{3}$"),
        "depends_on": TASK_ID_RE,
        "blocking_decisions": re.compile(r"^(?:Q-[0-9]{2}|DEC-[0-9]{3})$"),
    }
    for key in (
        "requirement_ids", "acceptance_ids", "contract_ids", "depends_on",
        "inputs", "outputs", "blocking_decisions", "owned_paths",
        "forbidden_paths", "verification_commands", "evidence_outputs",
    ):
        items = immutable.get(key)
        valid_strings = isinstance(items, list) and all(isinstance(item, str) and item for item in items)
        if not valid_strings or len(items) != len(set(items)):
            error(errors, path, f"{key} must be a unique string list")
            continue
        pattern = array_patterns.get(key)
        if pattern and any(not pattern.fullmatch(item) for item in items):
            error(errors, path, f"{key} contains an invalid identifier")
    if not immutable.get("owned_paths") or not immutable.get("verification_commands"):
        error(errors, path, "owned_paths and verification_commands must be non-empty")
    if not immutable.get("requirement_ids") or not immutable.get("acceptance_ids"):
        error(errors, path, "requirement_ids and acceptance_ids must be non-empty")
    if snapshot is not None:
        catalogs = snapshot["catalogs"]
        known = {
            "work_package": set(catalogs["work_packages"]),
            "requirement_ids": set(catalogs["requirements"]),
            "acceptance_ids": set(catalogs["acceptance_criteria"]),
            "contract_ids": {row["id"] for row in catalogs["contracts"]},
            "blocking_decisions": (
                {row["id"] for row in catalogs["questions"]}
                | set(catalogs["decisions"])
            ),
        }
        if immutable.get("work_package") not in known["work_package"]:
            error(errors, path, f"unknown snapshot work package: {immutable.get('work_package')!r}")
        for key in ("requirement_ids", "acceptance_ids", "contract_ids", "blocking_decisions"):
            for item in immutable.get(key, []) if isinstance(immutable.get(key), list) else []:
                if item not in known[key]:
                    error(errors, path, f"{key} references unknown snapshot id {item}")
        baseline_paths = {artifact["path"] for artifact in snapshot["baseline_artifacts"]}
        for item in immutable.get("inputs", []) if isinstance(immutable.get("inputs"), list) else []:
            if item.startswith("baseline/") and item not in baseline_paths:
                error(errors, path, f"inputs references unknown snapshot baseline artifact {item}")
    for key in ("owned_paths", "forbidden_paths"):
        for item in immutable.get(key, []) if isinstance(immutable.get(key), list) else []:
            path_without_glob = item.replace("**", "x").replace("*", "x")
            if item.startswith(("/", "~")) or ".." in Path(path_without_glob).parts:
                error(errors, path, f"unsafe {key} entry: {item!r}")
    for owned in immutable.get("owned_paths", []):
        for protected in PROTECTED_OWNED_SCOPES:
            if scopes_may_overlap(owned, protected):
                error(errors, path, f"owned_paths entry overlaps protected scope {protected!r}: {owned!r}")
        for forbidden in immutable.get("forbidden_paths", []):
            if scopes_may_overlap(owned, forbidden):
                error(errors, path, f"owned path {owned!r} overlaps forbidden path {forbidden!r}")
    digest_value = immutable.get("task_contract_digest")
    immutable_material = {k: v for k, v in immutable.items() if k not in {"task_contract_digest", "manifest_digest", "campaign_branch"}}
    normalized_body = body.replace("\r\n", "\n").strip() + "\n"
    material = {"immutable": immutable_material, "body": normalized_body}
    if digest_value != canonical_digest(material):
        error(errors, path, "task_contract_digest does not match immutable task contract")
    if not isinstance(immutable.get("manifest_digest"), str) or not DIGEST_RE.fullmatch(immutable["manifest_digest"]):
        error(errors, path, "invalid manifest_digest")
    state = execution.get("state")
    if state not in TASK_STATES:
        error(errors, path, f"invalid task state: {state!r}")
    if state in TASK_STATES and state not in R0_ALLOWED_TASK_STATES:
        error(errors, path, f"R0 activation is locked; task state {state} is not permitted")
    if state == "READY" and immutable.get("blocking_decisions"):
        error(errors, path, "READY task must not contain blocking_decisions")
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
        if not execution.get("branch"):
            error(errors, path, "active/accepted task requires branch")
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
    return value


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
        dependencies = tasks[task_id]["immutable"].get("depends_on", [])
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
    pending = list(tasks.get(task_id, {}).get("immutable", {}).get("depends_on", []))
    visited: set[str] = set()
    while pending:
        current = pending.pop()
        if current == dependency_id:
            return True
        if current in visited:
            continue
        visited.add(current)
        pending.extend(tasks.get(current, {}).get("immutable", {}).get("depends_on", []))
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
                for left_scope in left["immutable"].get("owned_paths", [])
                for right_scope in right["immutable"].get("owned_paths", [])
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
    errors: list[str],
) -> dict | None:
    required_keys(errors, path, value, {"schema_version", "kind", "manifest", "execution"})
    if value.get("schema_version") != 2 or value.get("kind") != "run":
        error(errors, path, "expected schema_version 2 and kind run")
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
    if digest_value != canonical_digest(material):
        error(errors, path, "manifest_digest does not match immutable manifest")
    snapshot_digest = manifest.get("spec_snapshot_digest")
    if not isinstance(snapshot_digest, str) or not DIGEST_RE.fullmatch(snapshot_digest):
        error(errors, path, "spec_snapshot_digest must be a sha256 digest")
    elif snapshot_digest not in snapshots:
        error(errors, path, f"unknown spec snapshot: {snapshot_digest}")
    task_ids = manifest.get("task_ids")
    digest_map = manifest.get("task_contract_digests")
    valid_task_ids = isinstance(task_ids, list) and all(isinstance(item, str) for item in task_ids)
    if not valid_task_ids or not task_ids or len(task_ids) != len(set(task_ids)):
        error(errors, path, "task_ids must be a non-empty unique list")
        task_ids = []
    if not isinstance(digest_map, dict) or set(digest_map) != set(task_ids):
        error(errors, path, "task_contract_digests must exactly cover task_ids")
        digest_map = {}
    for task_id in task_ids:
        task = tasks.get(task_id)
        if task is None:
            error(errors, path, f"manifest references missing task {task_id}")
            continue
        immutable = task["immutable"]
        for key in (
            "run_id", "campaign_branch", "manifest_digest", "spec_snapshot_digest",
        ):
            expected = run_id if key == "run_id" else manifest.get(key)
            if immutable.get(key) != expected:
                error(errors, BACKLOG / "tasks" / f"{task_id}.md", f"{key} differs from run")
        if digest_map.get(task_id) != immutable.get("task_contract_digest"):
            error(errors, path, f"task digest mismatch for {task_id}")
        task_state = task.get("execution", {}).get("state")
        if task_state in TASK_STATES and task_state not in R0_ALLOWED_TASK_STATES:
            error(errors, BACKLOG / "tasks" / f"{task_id}.md", f"task state {task_state} is locked in R0")
        if task_state == "READY":
            incomplete = [
                dependency
                for dependency in immutable.get("depends_on", [])
                if tasks.get(dependency, {}).get("execution", {}).get("state") != "DONE"
            ]
            if incomplete:
                error(errors, BACKLOG / "tasks" / f"{task_id}.md", f"READY task has non-DONE dependencies: {', '.join(incomplete)}")
    validate_manifest_scopes(task_ids, tasks, errors)
    state = execution.get("state")
    if state not in RUN_STATES:
        error(errors, path, f"invalid run state: {state!r}")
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
    if not isinstance(cost_used, (int, float)) or isinstance(cost_used, bool) or cost_used < 0:
        error(errors, path, "cost_units_used must be non-negative")
    elif isinstance(max_cost, (int, float)) and not isinstance(max_cost, bool) and cost_used > max_cost:
        error(errors, path, "cost budget exceeded")
    residual_tasks = execution.get("residual_tasks")
    if (
        not isinstance(residual_tasks, list)
        or not all(isinstance(item, str) and TASK_ID_RE.fullmatch(item) for item in residual_tasks)
        or len(residual_tasks) != len(set(residual_tasks))
    ):
        error(errors, path, "residual_tasks must be a unique task-id list")
    if manifest.get("required_qualification") not in {"P0", "P1", "P2", "P3"}:
        error(errors, path, "required_qualification must be P0-P3")
    for key in ("environment_qualification_digest", "runtime_selection_digest"):
        if not isinstance(manifest.get(key), str) or not DIGEST_RE.fullmatch(manifest[key]):
            error(errors, path, f"{key} must be a sha256 digest")
    for key in ("generation", "max_parallelism", "max_attempts_total", "max_wall_time_minutes"):
        value_for_key = manifest.get(key)
        if type(value_for_key) is not int or value_for_key < 1:
            error(errors, path, f"{key} must be a positive integer")
    if not isinstance(max_cost, (int, float)) or isinstance(max_cost, bool) or max_cost < 0:
        error(errors, path, "max_cost_units must be non-negative")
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
    return value


def validate_backlog(errors: list[str]) -> tuple[int, int, int, int]:
    snapshots = load_spec_snapshots(errors)
    tasks: dict[str, dict] = {}
    for path in sorted((BACKLOG / "tasks").glob("*.md")):
        loaded = load_json_front_matter(path, errors)
        if loaded is None:
            continue
        value = validate_task(path, loaded[0], loaded[1], snapshots, errors)
        if value is not None:
            task_id = value["immutable"].get("id")
            if task_id in tasks:
                error(errors, path, "duplicate task id")
            elif isinstance(task_id, str):
                tasks[task_id] = value
    detect_cycle(tasks, errors)

    runs: dict[str, dict] = {}
    active = 0
    for path in sorted((BACKLOG / "runs").glob("*.md")):
        loaded = load_json_front_matter(path, errors)
        if loaded is None:
            continue
        value = validate_run(path, loaded[0], tasks, snapshots, errors)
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

    referenced = {task_id for run in runs.values() for task_id in run["manifest"].get("task_ids", [])}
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
    return len(snapshots), len(tasks), len(runs), active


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
    validate_environment_state(errors)
    validate_discovery_links(errors)
    validate_root_instructions(errors)
    snapshots, tasks, runs, active = validate_backlog(errors)
    validate_generated(errors)

    if errors:
        for item in errors:
            print(f"ERROR: {item}", file=sys.stderr)
        print(f"Automation validation failed with {len(errors)} error(s).", file=sys.stderr)
        return 1
    status = "no active campaign" if active == 0 else "one active campaign"
    print(
        f"Validated automation: {len(roles)} roles, {len(SKILL_NAMES)} skills, "
        f"{snapshots} spec snapshots, "
        f"{tasks} tasks, {runs} runs; {status}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
