#!/usr/bin/env python3
"""Offline contract check for the canonical development container."""

from __future__ import annotations

import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

from manager_runtime_pin import PinError, parsed_pin


ROOT = Path(__file__).resolve().parents[2]
DEVCONTAINER_DIR = ROOT / ".devcontainer"
CONFIG_PATH = DEVCONTAINER_DIR / "devcontainer.json"
LOCK_PATH = DEVCONTAINER_DIR / "devcontainer-lock.json"
DOCKERFILE_PATH = DEVCONTAINER_DIR / "Dockerfile"
RUNTIME_PIN_PATH = DEVCONTAINER_DIR / "manager-runtime.pref"
DOCKERFILE_RUNTIME_VERIFICATION = re.compile(
    r"(?m)^RUN /usr/local/bin/verify-bgow-manager-runtime-packages \\\n"
    r"^      /usr/local/share/bgow-manager-runtime\.pref \\\n"
    r"^      /usr/local/bin/bgow-manager-runtime-pin$"
)

ALLOWED_CONFIG_PROPERTIES = {
    "name",
    "build",
    "customizations",
    "features",
    "init",
    "remoteUser",
    "containerEnv",
    "mounts",
    "remoteEnv",
    "onCreateCommand",
    "postCreateCommand",
    "postStartCommand",
    "waitFor",
}
BASE_IMAGE = (
    "mcr.microsoft.com/devcontainers/python:2-3.13-bookworm@"
    "sha256:aae1ce44a694c591a6a4c3b8979aa8bf53b03f24ff319479fbca61bd91cf3192"
)
DIND_FEATURE = "ghcr.io/devcontainers/features/docker-in-docker:4.0.0"
NODE_FEATURE = "ghcr.io/devcontainers/features/node:2.1.0"
AGENT_STATE_MOUNTS = [
    "source=bgow-claude-home,target=/home/vscode/.claude,type=volume",
    "source=bgow-codex-home,target=/home/vscode/.codex,type=volume",
]
HOST_SSH_MOUNT = (
    "source=${localEnv:HOME}/.ssh,target=/home/vscode/.ssh,type=bind,readonly"
)
EXPECTED_MOUNTS = [*AGENT_STATE_MOUNTS, HOST_SSH_MOUNT]
AGENT_STATE_DIR_CREATION = re.compile(
    r"install -d -o vscode -g vscode -m 0700 \\\n"
    r"\s+/home/vscode/\.claude \\\n"
    r"\s+/home/vscode/\.codex\n"
)
CLAUDE_DEFAULTS_PATH = DEVCONTAINER_DIR / "claude-settings.default.json"
CLAUDE_DEFAULTS = {
    "permissions": {"defaultMode": "bypassPermissions"},
    "effortLevel": "max",
}
CLAUDE_DEFAULTS_SEED = re.compile(
    r"COPY --chown=vscode:vscode claude-settings\.default\.json \\\n"
    r"\s+/home/vscode/\.claude/settings\.json\n"
)
CODEX_DEFAULTS_PATH = DEVCONTAINER_DIR / "codex-config.default.toml"
CODEX_DEFAULTS = {
    "sandbox_mode": "danger-full-access",
    "approval_policy": "never",
    "model_reasoning_effort": "ultra",
}
CODEX_DEFAULTS_SEED = re.compile(
    r"COPY --chown=vscode:vscode codex-config\.default\.toml \\\n"
    r"\s+/home/vscode/\.codex/config\.toml\n"
)
SEED_MODE = re.compile(
    r"chmod 0600 \\\n"
    r"\s+/home/vscode/\.claude/settings\.json \\\n"
    r"\s+/home/vscode/\.codex/config\.toml\n"
)
FEATURE_LOCKS = {
    DIND_FEATURE: (
        "4.0.0",
        "ghcr.io/devcontainers/features/docker-in-docker@"
        "sha256:4fa87399214366e320d489991769c4f3f461e1ffe461f54eea78a41b34945bb5",
    ),
    NODE_FEATURE: (
        "2.1.0",
        "ghcr.io/devcontainers/features/node@"
        "sha256:586c9a6f7dd40bd3ba2cd41e7f2f88dcc31fbe5d1442afcbf07ffbc66b686857",
    ),
}


def fail(message: str) -> None:
    print(f"devcontainer contract error: {message}", file=sys.stderr)
    raise SystemExit(1)


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read valid JSON from {path.relative_to(ROOT)}: {error}")
    if not isinstance(value, dict):
        fail(f"{path.relative_to(ROOT)} must contain a JSON object")
    return value


def load_toml(path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        fail(f"cannot read valid TOML from {path.relative_to(ROOT)}: {error}")


def require_equal(actual: Any, expected: Any, field: str) -> None:
    if actual != expected:
        fail(f"{field} must be {expected!r}, got {actual!r}")


def main() -> None:
    config = load_json(CONFIG_PATH)
    lock = load_json(LOCK_PATH)
    try:
        runtime_pin, _ = parsed_pin(RUNTIME_PIN_PATH, consistent=True)
    except PinError as error:
        fail(str(error))

    # Dev Container properties can expose additional host paths or execute
    # commands on the host without appearing in `mounts`. ADR-002 permits only
    # the canonical configuration surface above, so fail closed when the spec
    # gains a property or this file declares any unreviewed escape hatch.
    for field in sorted(set(config) - ALLOWED_CONFIG_PROPERTIES):
        fail(f"top-level property is not allowed: {field}")

    require_equal(config.get("remoteUser"), "vscode", "remoteUser")
    require_equal(config.get("init"), True, "init")
    require_equal(
        config.get("containerEnv"),
        {
            "BGOW_DEVCONTAINER": "1",
            "CLAUDE_CONFIG_DIR": "/home/vscode/.claude",
            "CODEX_HOME": "/home/vscode/.codex",
        },
        "containerEnv",
    )
    require_equal(
        config.get("remoteEnv"),
        {
            "VIRTUAL_ENV": "${containerWorkspaceFolder}/.venv",
            "PATH": "${containerWorkspaceFolder}/.venv/bin:${containerEnv:PATH}",
        },
        "remoteEnv",
    )
    require_equal(
        config.get("build"),
        {"dockerfile": "Dockerfile", "context": "."},
        "build",
    )
    require_equal(
        config.get("onCreateCommand"),
        ["python3", "-m", "venv", ".venv"],
        "onCreateCommand",
    )
    require_equal(
        config.get("postCreateCommand"),
        ["bash", ".devcontainer/scripts/post-create.sh"],
        "postCreateCommand",
    )
    require_equal(
        config.get("postStartCommand"),
        ["bash", ".devcontainer/scripts/wait-for-docker.sh"],
        "postStartCommand",
    )
    require_equal(config.get("waitFor"), "postCreateCommand", "waitFor")

    features = config.get("features")
    if not isinstance(features, dict):
        fail("features must be an object")
    require_equal(set(features), {DIND_FEATURE, NODE_FEATURE}, "feature set")
    require_equal(
        features[DIND_FEATURE],
        {
            "version": runtime_pin["Docker-Engine-Version"],
            "moby": False,
            "dockerDashComposeVersion": "none",
            "installDockerBuildx": False,
            "installDockerComposeSwitch": False,
        },
        "Docker-in-Docker feature options",
    )
    require_equal(
        features[NODE_FEATURE],
        {
            "version": "22.22.2",
            "nodeGypDependencies": False,
            "npmVersion": "none",
            "pnpmVersion": "none",
        },
        "Node.js feature options",
    )

    # Agent CLI state (settings, credentials and session history) survives a
    # rebuild on container-scoped named volumes. ADR-002 point 7, as amended on
    # 24.07.2026, still forbids baking credentials into the image and mounting
    # personal host credential directories, with exactly one narrow exception:
    # `~/.ssh` bound read-only so git-over-SSH reaches `origin` from inside the
    # container. Every other mount must stay a named volume with a literal
    # source, because any further bind type or `${localEnv:...}` source would
    # reach into the host filesystem beyond that accepted exception.
    if "readonly" not in HOST_SSH_MOUNT.split(","):
        fail("the host SSH mount must stay read-only")
    mounts = config.get("mounts")
    require_equal(mounts, EXPECTED_MOUNTS, "mounts")
    for mount in mounts:
        if mount == HOST_SSH_MOUNT:
            continue
        if "type=volume" not in mount:
            fail(f"mount must be a named volume: {mount}")
        if "type=bind" in mount or "${localEnv:" in mount:
            fail(f"mount must not reference a host path: {mount}")

    serialized = json.dumps(config, sort_keys=True)
    forbidden = (
        "docker-outside-of-docker",
        "source=/var/run/docker.sock",
        "/var/run/docker.sock:/var/run/docker.sock",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
    )
    for value in forbidden:
        if value in serialized:
            fail(f"forbidden host-runtime or credential value present: {value}")
    for field in ("dockerComposeFile", "service", "runServices"):
        if field in config:
            fail(f"{field} is forbidden: the outer runtime has no sidecar")

    lock_features = lock.get("features")
    if not isinstance(lock_features, dict):
        fail("devcontainer lockfile must contain a features object")
    require_equal(set(lock_features), set(FEATURE_LOCKS), "locked feature set")
    for feature, (version, resolved) in FEATURE_LOCKS.items():
        record = lock_features.get(feature)
        if not isinstance(record, dict):
            fail(f"missing lock record for {feature}")
        require_equal(record.get("version"), version, f"{feature} lock version")
        require_equal(
            record.get("resolved"),
            resolved,
            f"{feature} resolved digest",
        )
        require_equal(
            record.get("integrity"),
            resolved.rsplit("@", 1)[1],
            f"{feature} integrity",
        )

    dockerfile = DOCKERFILE_PATH.read_text(encoding="utf-8")
    from_lines = [
        line.strip()
        for line in dockerfile.splitlines()
        if re.match(r"^\s*FROM\s+", line, flags=re.IGNORECASE)
    ]
    require_equal(from_lines, [f"FROM {BASE_IMAGE}"], "Dockerfile base image")

    # This offline check deliberately asserts only that the independent result
    # verification layer is enabled. Shell text cannot prove installer
    # reachability. Removing this RUN is the explicit disable step for the
    # regression proof, not behavior this textual check is expected to survive;
    # the RUN itself observes the installed result during the build.
    if DOCKERFILE_RUNTIME_VERIFICATION.search(dockerfile) is None:
        fail("Dockerfile must run the manager runtime package verification layer")

    # A named volume inherits ownership from its mount point in the image, so
    # without these directories the volumes are created root-owned and the
    # non-root remote user cannot write its own agent state.
    if not AGENT_STATE_DIR_CREATION.search(dockerfile):
        fail(
            "Dockerfile must pre-create /home/vscode/.claude and "
            "/home/vscode/.codex owned by vscode with mode 0700"
        )

    # Seeded through the same mount points, so a container started without
    # existing volumes comes up with the intended execution posture and effort
    # instead of the upstream defaults. Existing volumes are never overwritten.
    if not CLAUDE_DEFAULTS_SEED.search(dockerfile):
        fail(
            "Dockerfile must seed /home/vscode/.claude/settings.json from "
            "claude-settings.default.json"
        )
    if not CODEX_DEFAULTS_SEED.search(dockerfile):
        fail(
            "Dockerfile must seed /home/vscode/.codex/config.toml from "
            "codex-config.default.toml"
        )
    if not SEED_MODE.search(dockerfile):
        fail(
            "Dockerfile must chmod 0600 both seeded files so their mode does "
            "not depend on the checkout umask"
        )
    require_equal(
        load_json(CLAUDE_DEFAULTS_PATH),
        CLAUDE_DEFAULTS,
        "first-run Claude settings",
    )
    require_equal(
        load_toml(CODEX_DEFAULTS_PATH),
        CODEX_DEFAULTS,
        "first-run Codex settings",
    )

    print(
        "Dev container contract OK: single privileged DinD feature, "
        "no sidecar or host socket, agent state on named volumes."
    )


if __name__ == "__main__":
    main()
