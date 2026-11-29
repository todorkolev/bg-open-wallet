#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" \
  || exit 1
readonly script_dir
repository_root="$(cd -- "$script_dir/../.." && pwd)" || exit 1
readonly repository_root
readonly workflow="$repository_root/.github/workflows/implementation.yml"
readonly runner="$script_dir/run-target.sh"

export PYTHONDONTWRITEBYTECODE=1

fail() {
  printf >&2 'build security error: %s\n' "$1"
  exit 1
}

[[ -f "$workflow" && ! -L "$workflow" ]] || fail "implementation workflow is missing or non-regular"

python3 -B - "$repository_root" <<'PY'
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml


root = Path(sys.argv[1])
workflow_path = root / ".github/workflows/implementation.yml"
text = workflow_path.read_text(encoding="utf-8")


def fail(message: str) -> None:
    raise SystemExit(f"build security error: {message}")


top_level_keys = re.findall(r"(?m)^([A-Za-z][A-Za-z0-9_-]*):", text)
if top_level_keys != ["name", "on", "permissions", "jobs"]:
    fail("workflow must contain exact, unique literal top-level keys")
try:
    workflow = yaml.safe_load(text)
except yaml.YAMLError as error:
    fail(f"cannot parse implementation workflow: {error}")
if not isinstance(workflow, dict) or set(workflow) != {"name", True, "permissions", "jobs"}:
    fail("workflow top-level contract changed")
if workflow["name"] != "Implementation verification":
    fail("workflow name changed")
if workflow[True] != {"pull_request": None, "push": {"branches": ["main"]}}:
    fail("workflow triggers changed")
if workflow["permissions"] != {"contents": "read"}:
    fail("implementation CI must have only read-only contents permission")

jobs = workflow["jobs"]
if not isinstance(jobs, dict) or set(jobs) != {"build-foundation"}:
    fail("workflow must contain exactly one build-foundation job")
job = jobs["build-foundation"]
if not isinstance(job, dict) or set(job) != {"runs-on", "timeout-minutes", "steps"}:
    fail("build-foundation job contains an unexpected service, container or field")
if job["runs-on"] != "ubuntu-24.04" or job["timeout-minutes"] != 180:
    fail("implementation CI runner or timeout changed")

steps = job["steps"]
if not isinstance(steps, list) or len(steps) != 8 or any(not isinstance(step, dict) for step in steps):
    fail("implementation CI must contain exactly eight controlled steps")
expected_actions = [
    (
        "actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd",
        {"fetch-depth": 0, "submodules": "recursive", "persist-credentials": False},
    ),
    (
        "actions/setup-python@a309ff8b426b58ec0e2a45f0f869d46889d02405",
        {"python-version": "3.13"},
    ),
    (
        "actions/setup-node@820762786026740c76f36085b0efc47a31fe5020",
        {"node-version": "22.22.2", "package-manager-cache": False},
    ),
]
for step, (reference, inputs) in zip(steps[:3], expected_actions, strict=True):
    if set(step) != {"name", "uses", "with"}:
        fail(f"action step fields changed: {reference}")
    if step["uses"] != reference or step["with"] != inputs:
        fail(f"action reference or inputs changed: {reference}")
    if re.fullmatch(r"[^@]+@[0-9a-f]{40}", step["uses"]) is None:
        fail(f"GitHub Action is not commit-pinned: {step['uses']}")

expected_runs = [
    'python -m venv .venv\necho "$PWD/.venv/bin" >> "$GITHUB_PATH"',
    "sudo ./scripts/build/provision-manager-runtime.sh\n./scripts/build/check-manager-runtime.sh",
    "make install-dev",
    (
        "sudo rm -rf /usr/local/lib/android /usr/share/dotnet /opt/ghc /opt/hostedtoolcache/CodeQL\n"
        'mkdir -p "$HOME/bgow-scratch"\n'
        "make provision-jvm-dependencies provision-go-dependencies\n"
        "./scripts/build/provision-android-toolchain.sh --jdk-only"
    ),
    "make verify\ngit diff --check",
]
for step, expected in zip(steps[3:], expected_runs, strict=True):
    if set(step) != {"name", "run"} or str(step["run"]).strip() != expected:
        fail(f"implementation CI command changed: expected {expected!r}")
    if "${{" in str(step["run"]):
        fail("GitHub expression interpolation is forbidden in command steps")

for dockerfile_path in (
    root / "scripts/build/Dockerfile",
    root / "scripts/build/mobile-static-assessment/Dockerfile",
):
    references = re.findall(r"(?mi)^FROM\s+([^\s]+)", dockerfile_path.read_text(encoding="utf-8"))
    if not references:
        fail(f"{dockerfile_path.relative_to(root)} has no base image")
    for reference in references:
        if re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", reference) is None:
            fail(f"container base is not exact-digest pinned: {reference}")

makefile = (root / "Makefile").read_text(encoding="utf-8")
if ".NOTPARALLEL:" not in makefile:
    fail("root Docker targets must not race over the shared build cache")
target_dependencies = {
    "bootstrap": "",
    "web-dependency-probe": "",
    "npm-additivity-probe": "",
    "format-check": "",
    "lint": "",
    "unit-test": "",
    "contract-test": "",
    "integration-test": "",
    "security-test": " verify-build-foundation",
    "sbom": "",
    "provenance": "",
}
for target, dependencies in target_dependencies.items():
    expected = f"{target}:{dependencies}\n\t$(BUILD_RUNNER) {target}\n"
    if makefile.count(expected) != 1:
        fail(f"root target does not delegate exactly once to the locked runner: {target}")
if makefile.count("verify-workload:\n\t$(BUILD_RUNNER) verify\n") != 1:
    fail("root verify workload does not delegate exactly once to the locked runner")
if makefile.count("provision-jvm-dependencies: provision-web-dependencies\n\t./scripts/build/provision-dependencies.sh\n") != 1:
    fail("JVM dependency provisioning target is missing or duplicated")
if makefile.count("provision-web-dependencies:\n\t./scripts/build/provision-web-dependencies.sh\n") != 1:
    fail("web dependency provisioning target is missing or duplicated")
if "verify: provision-jvm-dependencies" in makefile or "verify-workload: provision-jvm-dependencies" in makefile or "verify: provision-web-dependencies" in makefile:
    fail("verification must never invoke networked dependency provisioning")
if "--require-hashes --requirement scripts/build/requirements.lock" not in makefile:
    fail("manager Python dependencies are not installed from the hashed lock")
if makefile.count("npm ci --prefix automation") != 1:
    fail("manager automation dependencies are not installed with npm ci")
PY

for required in \
  '--network none' \
  '--read-only' \
  '--cap-drop ALL' \
  '--security-opt no-new-privileges' \
  '--pids-limit 512' \
  '--user 1000:1000' \
  '--tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777,size=1073741824' \
  '--tmpfs /work:rw,exec,nosuid,nodev,mode=0700,uid=1000,gid=1000,size=1073741824' \
  'dst=/workspace,readonly' \
  'dst=/workspace-tracked-paths,readonly'; do
  grep -F -- "$required" "$runner" >/dev/null || fail "workload isolation control is missing: $required"
done
grep -F -- 'dst=/dependencies/maven,readonly' "$runner" >/dev/null \
  || fail "provisioned Maven repository is not mounted read-only"
grep -F -- 'dst=/dependencies/web,readonly' "$runner" >/dev/null \
  || fail "provisioned npm/browser store is not mounted read-only"
grep -F -- 'GRADLE_USER_HOME=/work/gradle-user-home' "$script_dir/container-entrypoint.sh" >/dev/null \
  || fail "Gradle dependency resolution may reuse a persistent warm cache"
grep -F -- 'readonly dependency_verification_mode="strict"' "$script_dir/container-entrypoint.sh" >/dev/null \
  || fail "strict Gradle dependency verification is missing"
grep -F -- '"--dependency-verification=$dependency_verification_mode"' \
  "$script_dir/container-entrypoint.sh" >/dev/null \
  || fail "Gradle dependency verification mode is not passed to Gradle"
grep -F -- '--offline' "$script_dir/container-entrypoint.sh" >/dev/null \
  || fail "offline Gradle resolution is missing"
grep -F -- 'python3 -B "$work_root/scripts/build/provision_web_dependencies.py" verify' \
  "$script_dir/container-entrypoint.sh" >/dev/null \
  || fail "sealed npm/browser store verification is missing"
grep -F -- '--cache "$web_dependency_root/npm-cache" --offline' \
  "$script_dir/container-entrypoint.sh" >/dev/null \
  || fail "npm does not resolve from the verified ephemeral offline cache"
grep -F -- 'provisioned web store is missing for coordinate $web_npm_coordinate' \
  "$script_dir/container-entrypoint.sh" >/dev/null \
  || fail "missing npm/browser store does not fail closed by coordinate"
if grep -Eiq 'registry[[:space:]]*=' "$repository_root/package.json" "$repository_root/package-lock.json"; then
  fail "root npm configuration declares a remote registry"
fi
if grep -Eiq 'mavenCentral|gradlePluginPortal|https?://' "$repository_root/settings.gradle.kts"; then
  fail "settings.gradle.kts declares a remote dependency repository"
fi

for forbidden in \
  '--privileged' \
  'src=/var/run/docker.sock' \
  'source=/var/run/docker.sock' \
  '/var/run/docker.sock:/var/run/docker.sock' \
  'dst=/out' \
  'dst=/plan'; do
  if grep -F -- "$forbidden" "$runner" >/dev/null; then
    fail "forbidden workload runtime option is present: $forbidden"
  fi
done
if grep -Eq 'type=(bind|volume),[^"]*dst=/work(,|")' "$runner"; then
  fail "/work must be an anonymous tmpfs, not a host or volume mount"
fi

grep -F -- 'run_go() { (cd "$work_root/build-logic/go-foundation" && GOTMPDIR=/work "$@"); }' \
  "$script_dir/container-entrypoint.sh" >/dev/null \
  || fail "Go executable scratch is not scoped to the isolated /work tmpfs"
if grep -F -- 'ENV GOTMPDIR' "$script_dir/Dockerfile" >/dev/null \
  || grep -F -- '--env GOTMPDIR' "$runner" >/dev/null; then
  fail "GOTMPDIR must not be global to non-Go workloads"
fi

runtime_pin="$repository_root/.devcontainer/manager-runtime.pref"
[[ -f "$runtime_pin" && ! -L "$runtime_pin" ]] \
  || fail "manager runtime pin is missing or non-regular"
for required in \
  'docs/architecture/implementation-technology-stack.md' \
  'baseline/versions.lock' \
  '# BGOW-Docker-Engine-Version:' \
  '# BGOW-Buildx-Version:' \
  '# BGOW-Compose-Version:' \
  '# BGOW-Containerd-Version:' \
  '# BGOW-Runc-Version:'; do
  grep -F -- "$required" "$runtime_pin" >/dev/null \
    || fail "manager runtime pin is missing ownership or component field: $required"
done
grep -F -- '.devcontainer/manager-runtime.pref' \
  "$script_dir/check-manager-runtime.sh" >/dev/null \
  || fail "manager runtime check does not read the repository pin"
grep -F -- '.devcontainer/manager-runtime.pref' \
  "$script_dir/provision-manager-runtime.sh" >/dev/null \
  || fail "manager runtime provisioning does not read the repository pin"
for component in \
  'Docker client' \
  'Docker server' \
  'Docker Buildx' \
  'Docker Compose' \
  'containerd version' \
  'containerd commit' \
  'runc'; do
  grep -F -- "check_component \"$component\"" \
    "$script_dir/check-manager-runtime.sh" >/dev/null \
    || fail "manager runtime component check is missing: $component"
done
grep -F -- 'package-values "$pin_path" Ubuntu' \
  "$script_dir/provision-manager-runtime.sh" >/dev/null \
  || fail "runner provisioning does not consume validated Ubuntu package pins"

printf 'Build security OK: CI is pinned and workloads have no network, privilege or Docker socket.\n'
