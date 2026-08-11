#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" \
  || exit 1
readonly script_dir
repository_root="$(cd -- "$script_dir/../.." && pwd)" || exit 1
readonly repository_root
readonly pin_path="$repository_root/.devcontainer/manager-runtime.pref"
readonly pin_tool="$repository_root/.devcontainer/scripts/manager_runtime_pin.py"

fail() {
  printf >&2 'manager runtime error: %s\n' "$1"
  exit 1
}

check_component() {
  local component="$1"
  local expected="$2"
  local observed="$3"

  if [[ "$observed" != "$expected" ]]; then
    printf >&2 \
      'manager runtime mismatch: %s: expected %q, observed %q\n' \
      "$component" "$expected" "$observed"
    runtime_matches=false
  fi
}

[[ -f "$pin_path" && ! -L "$pin_path" ]] \
  || fail "missing or non-regular pin: ${pin_path#"$repository_root/"}"
[[ -f "$pin_tool" && ! -L "$pin_tool" ]] \
  || fail "missing or non-regular pin parser: ${pin_tool#"$repository_root/"}"
for command_name in python3 docker containerd; do
  command -v "$command_name" >/dev/null 2>&1 \
    || fail "missing command: $command_name"
done
docker info >/dev/null 2>&1 || fail "Docker daemon is unavailable"

pin_output="$(python3 -B "$pin_tool" runtime-values "$pin_path")" || exit 1
readonly pin_output
mapfile -t pin_values <<<"$pin_output"
((${#pin_values[@]} == 9)) \
  || fail "pin parser returned ${#pin_values[@]} runtime values instead of 9"
readonly docker_engine_version="${pin_values[0]}"
readonly docker_client_commit="${pin_values[1]}"
readonly docker_server_commit="${pin_values[2]}"
readonly buildx_version="${pin_values[3]}"
readonly buildx_commit="${pin_values[4]}"
readonly compose_version="${pin_values[5]}"
readonly containerd_version="${pin_values[6]}"
readonly containerd_commit="${pin_values[7]}"
readonly runc_version="${pin_values[8]}"

readonly docker_client_expected="${docker_engine_version}/${docker_client_commit}"
docker_client_observed="$(
  docker version --format '{{.Client.Version}}/{{.Client.GitCommit}}'
)" || fail "cannot observe Docker client"
readonly docker_client_observed
readonly docker_server_expected="${docker_engine_version}/${docker_server_commit}"
docker_server_observed="$(
  docker version --format '{{.Server.Version}}/{{.Server.GitCommit}}'
)" || fail "cannot observe Docker server"
readonly docker_server_observed
readonly buildx_expected="github.com/docker/buildx v${buildx_version} ${buildx_commit}"
buildx_observed="$(docker buildx version)" || fail "cannot observe Docker Buildx"
readonly buildx_observed
compose_observed="$(docker compose version --short)" \
  || fail "cannot observe Docker Compose"
readonly compose_observed
containerd_output="$(containerd --version)" || fail "cannot observe containerd"
readonly containerd_output
read -r containerd_command containerd_name containerd_version_observed \
  containerd_commit_observed containerd_extra <<<"$containerd_output"
[[ "$containerd_command" == "containerd" && "$containerd_name" == "containerd" \
  && -n "$containerd_version_observed" && -n "$containerd_commit_observed" \
  && -z "${containerd_extra:-}" ]] \
  || fail "cannot parse containerd observation: $containerd_output"
runc_observed="$(docker info --format '{{.RuncCommit.ID}}')" \
  || fail "cannot observe runc"
readonly runc_observed

runtime_matches=true
check_component "Docker client" "$docker_client_expected" "$docker_client_observed"
check_component "Docker server" "$docker_server_expected" "$docker_server_observed"
check_component "Docker Buildx" "$buildx_expected" "$buildx_observed"
check_component "Docker Compose" "$compose_version" "$compose_observed"
check_component "containerd version" "v${containerd_version}" "$containerd_version_observed"
check_component "containerd commit" "$containerd_commit" "$containerd_commit_observed"
check_component "runc" "$runc_version" "$runc_observed"
[[ "$runtime_matches" == true ]] || exit 1

printf \
  'Manager runtime OK: Docker %s, Buildx %s, Compose %s, containerd %s, runc %s.\n' \
  "$docker_engine_version" "$buildx_version" "$compose_version" \
  "$containerd_version" "${runc_version#v}"
