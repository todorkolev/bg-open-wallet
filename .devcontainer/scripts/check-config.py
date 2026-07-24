#!/usr/bin/env python3
"""Offline contract check for the canonical development container."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
DEVCONTAINER_DIR = ROOT / ".devcontainer"
CONFIG_PATH = DEVCONTAINER_DIR / "devcontainer.json"
LOCK_PATH = DEVCONTAINER_DIR / "devcontainer-lock.json"
DOCKERFILE_PATH = DEVCONTAINER_DIR / "Dockerfile"

BASE_IMAGE = (
    "mcr.microsoft.com/devcontainers/python:2-3.13-bookworm@"
    "sha256:aae1ce44a694c591a6a4c3b8979aa8bf53b03f24ff319479fbca61bd91cf3192"
)
DIND_FEATURE = "ghcr.io/devcontainers/features/docker-in-docker:4.0.0"
NODE_FEATURE = "ghcr.io/devcontainers/features/node:2.1.0"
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


def require_equal(actual: Any, expected: Any, field: str) -> None:
    if actual != expected:
        fail(f"{field} must be {expected!r}, got {actual!r}")


def main() -> None:
    config = load_json(CONFIG_PATH)
    lock = load_json(LOCK_PATH)

    require_equal(config.get("remoteUser"), "vscode", "remoteUser")
    require_equal(config.get("init"), True, "init")
    require_equal(
        config.get("containerEnv"),
        {"BGOW_DEVCONTAINER": "1"},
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
            "version": "29.6.2",
            "moby": False,
            "dockerDashComposeVersion": "none",
            "installDockerBuildx": True,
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

    print(
        "Dev container contract OK: single privileged DinD feature, "
        "no sidecar or host socket."
    )


if __name__ == "__main__":
    main()
