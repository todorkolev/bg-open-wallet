#!/usr/bin/env bash
set -euo pipefail

fail() {
  printf >&2 'manager runtime error: %s\n' "$1"
  exit 1
}

for command_name in docker; do
  command -v "$command_name" >/dev/null 2>&1 || fail "missing command: $command_name"
done
docker info >/dev/null 2>&1 || fail "Docker daemon is unavailable"
[[ "$(docker version --format '{{.Client.Version}}/{{.Client.GitCommit}} {{.Server.Version}}/{{.Server.GitCommit}}')" == "29.6.2/dfc4efb 29.6.2/3d80467" ]] \
  || fail "Docker client/server must be exact 29.6.2 builds"
[[ "$(docker buildx version)" == "github.com/docker/buildx v0.35.0 a319e5b15052cf6557ceb666eb8ff6e32380b782" ]] \
  || fail "Docker Buildx must be exact v0.35.0/a319e5b"
[[ "$(docker compose version --short)" == "5.3.1" ]] \
  || fail "Docker Compose must be exact 5.3.1"
[[ "$(docker info --format '{{.ContainerdCommit.ID}} {{.RuncCommit.ID}}')" == "11ce9d5f3c68c941867e82890e93e815c1304f1b v1.3.6-0-g491b69ba" ]] \
  || fail "containerd/runc runtime closure drift"
printf 'Manager runtime OK: Docker 29.6.2, Buildx 0.35.0, Compose 5.3.1, containerd 2.2.6, runc 1.3.6.\n'
