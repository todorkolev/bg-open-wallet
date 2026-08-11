#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" \
  || exit 1
readonly script_dir
readonly claude_code_version_expected="2.1.218"
readonly codex_cli_version_expected="0.145.0"
readonly manager_runtime_check="$script_dir/../../scripts/build/check-manager-runtime.sh"

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    printf >&2 'Required command is missing: %s\n' "$1"
    return 1
  fi
}

# Agent CLI settings, credentials and session history live on named volumes so
# that they survive a devcontainer rebuild. A container built before that mount
# existed keeps the state on the container filesystem and loses it on rebuild.
require_agent_state_dir() {
  local variable="$1"
  local expected="$2"
  local actual="${3:-}"

  if [[ "$actual" != "$expected" ]]; then
    printf >&2 '%s must be %s, got %s; rebuild the devcontainer.\n' \
      "$variable" "$expected" "${actual:-<unset>}"
    return 1
  fi

  if ! awk -v target="$expected" \
    '$5 == target { found = 1 } END { exit found ? 0 : 1 }' \
    /proc/self/mountinfo; then
    printf >&2 '%s is not a mount point, so its state is lost on rebuild; rebuild the devcontainer to attach the named volume.\n' \
      "$expected"
    return 1
  fi

  if [[ ! -w "$expected" ]]; then
    printf >&2 '%s is not writable by the remote user.\n' "$expected"
    return 1
  fi
}

for command_name in git make python3 node npm docker claude codex; do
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

require_agent_state_dir CLAUDE_CONFIG_DIR /home/vscode/.claude \
  "${CLAUDE_CONFIG_DIR:-}"
require_agent_state_dir CODEX_HOME /home/vscode/.codex "${CODEX_HOME:-}"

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

bash "$script_dir/wait-for-docker.sh"

python_version="$(python3 -c 'import platform; print(platform.python_version())')"
node_version="$(node --version)"
docker_version="$(docker version --format '{{.Server.Version}}')"
docker_root="$(docker info --format '{{.DockerRootDir}}')"
claude_version_output="$(claude --version)"
codex_version_output="$(codex --version)"

if [[ "$claude_version_output" =~ ^([0-9]+\.[0-9]+\.[0-9]+)([[:space:]]|$) ]]; then
  claude_version="${BASH_REMATCH[1]}"
else
  printf >&2 'Could not parse Claude Code version from: %s\n' \
    "$claude_version_output"
  exit 1
fi

if [[ "$codex_version_output" =~ ^codex-cli[[:space:]]+([0-9]+\.[0-9]+\.[0-9]+)([[:space:]]|$) ]]; then
  codex_version="${BASH_REMATCH[1]}"
else
  printf >&2 'Could not parse Codex CLI version from: %s\n' \
    "$codex_version_output"
  exit 1
fi

[[ "$python_version" == 3.13.* ]] || {
  printf >&2 'Expected Python 3.13.x, got %s.\n' "$python_version"
  exit 1
}
[[ "$node_version" == "v22.22.2" ]] || {
  printf >&2 'Expected Node.js v22.22.2, got %s.\n' "$node_version"
  exit 1
}
bash "$manager_runtime_check"
[[ "$claude_version" == "$claude_code_version_expected" ]] || {
  printf >&2 'Expected Claude Code %s, got %s.\n' \
    "$claude_code_version_expected" "$claude_version"
  exit 1
}
[[ "$codex_version" == "$codex_cli_version_expected" ]] || {
  printf >&2 'Expected Codex CLI %s, got %s.\n' \
    "$codex_cli_version_expected" "$codex_version"
  exit 1
}
[[ "$docker_root" == "/var/lib/docker" ]] || {
  printf >&2 'Expected inner Docker root /var/lib/docker, got %s.\n' "$docker_root"
  exit 1
}

docker compose version
docker buildx version
printf 'Development container is ready (Python %s, Node %s, Docker %s, Claude Code %s, Codex CLI %s); agent state persists on %s and %s.\n' \
  "$python_version" "$node_version" "$docker_version" "$claude_version" \
  "$codex_version" "$CLAUDE_CONFIG_DIR" "$CODEX_HOME"
