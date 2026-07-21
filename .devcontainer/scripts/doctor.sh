#!/usr/bin/env bash
set -euo pipefail

readonly script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf >&2 'Required command is missing: %s\n' "$1"
    return 1
  fi
}

for command_name in git make python3 node npm docker; do
  require_command "$command_name"
done

if [[ "$(id -u)" -eq 0 ]]; then
  printf >&2 'The development shell must use the non-root remote user.\n'
  exit 1
fi

if [[ "${BGOW_DEVCONTAINER:-}" != "1" ]]; then
  printf >&2 'BGOW_DEVCONTAINER=1 is missing; run this check inside the canonical devcontainer.\n'
  exit 1
fi

if [[ -z "${VIRTUAL_ENV:-}" ]]; then
  printf >&2 'VIRTUAL_ENV is missing; the workspace virtualenv is not active.\n'
  exit 1
fi

python_prefix="$(python3 -c 'import sys; print(sys.prefix)')"
if [[ "$python_prefix" != "$VIRTUAL_ENV" ]]; then
  printf >&2 'python3 uses %s instead of workspace virtualenv %s.\n' \
    "$python_prefix" "$VIRTUAL_ENV"
  exit 1
fi

python3 -c 'import yaml'

"$script_dir/wait-for-docker.sh"

python_version="$(python3 -c 'import platform; print(platform.python_version())')"
node_version="$(node --version)"
docker_version="$(docker version --format '{{.Server.Version}}')"
docker_root="$(docker info --format '{{.DockerRootDir}}')"

[[ "$python_version" == 3.13.* ]] || {
  printf >&2 'Expected Python 3.13.x, got %s.\n' "$python_version"
  exit 1
}
[[ "$node_version" == "v22.22.2" ]] || {
  printf >&2 'Expected Node.js v22.22.2, got %s.\n' "$node_version"
  exit 1
}
[[ "$docker_version" == "29.6.2" ]] || {
  printf >&2 'Expected Docker Engine 29.6.2, got %s.\n' "$docker_version"
  exit 1
}
[[ "$docker_root" == "/var/lib/docker" ]] || {
  printf >&2 'Expected inner Docker root /var/lib/docker, got %s.\n' "$docker_root"
  exit 1
}

docker compose version
docker buildx version
printf 'Development container is ready (Python %s, Node %s, Docker %s).\n' \
  "$python_version" "$node_version" "$docker_version"
