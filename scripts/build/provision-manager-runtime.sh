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
  printf >&2 'manager runtime provisioning error: %s\n' "$1"
  exit 1
}

[[ -f "$pin_path" && ! -L "$pin_path" ]] \
  || fail "missing or non-regular pin: ${pin_path#"$repository_root/"}"
[[ -f "$pin_tool" && ! -L "$pin_tool" ]] \
  || fail "missing or non-regular pin parser: ${pin_tool#"$repository_root/"}"
package_output="$(python3 -B "$pin_tool" package-values "$pin_path" Ubuntu)" \
  || exit 1
readonly package_output
mapfile -t package_versions <<<"$package_output"
((${#package_versions[@]} == 4)) \
  || fail "pin parser returned ${#package_versions[@]} package values instead of 4"
readonly docker_package_version="${package_versions[0]}"
readonly containerd_package_version="${package_versions[1]}"
readonly buildx_package_version="${package_versions[2]}"
readonly compose_package_version="${package_versions[3]}"

if "$script_dir/check-manager-runtime.sh" >/dev/null 2>&1 \
  && docker info --format '{{.DriverStatus}}' 2>/dev/null \
    | grep -F -- 'io.containerd.snapshotter.v1' >/dev/null; then
  "$script_dir/check-manager-runtime.sh"
  exit 0
fi

[[ "$(id -u)" -eq 0 ]] || {
  printf >&2 'manager runtime provisioning must run as root\n'
  exit 1
}
command -v apt-get >/dev/null 2>&1 || {
  printf >&2 'locked provisioning supports the GitHub ubuntu-24.04 runner only\n'
  exit 1
}

readonly expected_docker_gpg_fpr="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
command -v gpg >/dev/null 2>&1 || fail "gpg is required to verify Docker APT signing key"
docker_gpg_tmp="$(mktemp)"
cleanup_docker_gpg() {
  rm -f -- "${docker_gpg_tmp:-}"
}
trap cleanup_docker_gpg EXIT
curl --fail --location --proto '=https' --tlsv1.2 \
  https://download.docker.com/linux/ubuntu/gpg \
  --output "$docker_gpg_tmp"
actual_docker_gpg_fprs="$(
  gpg --batch --show-keys --with-colons --with-fingerprint "$docker_gpg_tmp" \
    | awk -F: '$1 == "pub" { want_fpr = 1; next } $1 == "fpr" && want_fpr { print $10; want_fpr = 0 } $1 == "sub" { want_fpr = 0 }'
)"
[[ "$actual_docker_gpg_fprs" == "$expected_docker_gpg_fpr" ]] \
  || fail "Docker APT GPG primary key fingerprint mismatch: got '${actual_docker_gpg_fprs:-<none>}'"
install -m 0755 -d /etc/apt/keyrings
install -m 0444 "$docker_gpg_tmp" /etc/apt/keyrings/docker.asc
printf '%s\n' \
  'deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable' \
  > /etc/apt/sources.list.d/docker.list
apt-get update
apt-get install --yes --allow-downgrades --no-install-recommends \
  "docker-ce=${docker_package_version}" \
  "docker-ce-cli=${docker_package_version}" \
  "containerd.io=${containerd_package_version}" \
  "docker-buildx-plugin=${buildx_package_version}" \
  "docker-compose-plugin=${compose_package_version}"
python3 - <<'PY'
import json
from pathlib import Path

daemon_path = Path("/etc/docker/daemon.json")
daemon_path.parent.mkdir(parents=True, exist_ok=True)
raw = daemon_path.read_text(encoding="utf-8").strip() if daemon_path.exists() else ""
data = json.loads(raw) if raw else {}
if data.get("storage-driver") == "overlay2":
    data.pop("storage-driver", None)
features = data.setdefault("features", {})
features["containerd-snapshotter"] = True
daemon_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
PY
systemctl restart docker
docker info --format '{{.DriverStatus}}' \
  | grep -F -- 'io.containerd.snapshotter.v1' >/dev/null \
  || fail "Docker daemon did not activate io.containerd.snapshotter.v1"
"$script_dir/check-manager-runtime.sh"
