#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" \
  || exit 1
readonly script_dir
repository_root="$(cd -- "$script_dir/../.." && pwd)" || exit 1
readonly repository_root

export PYTHONDONTWRITEBYTECODE=1

fail() {
  printf >&2 'build foundation error: %s\n' "$1"
  exit 1
}

required_files=(
  "$repository_root/Makefile"
  "$repository_root/.github/workflows/implementation.yml"
  "$repository_root/.devcontainer/manager-runtime.pref"
  "$repository_root/.devcontainer/scripts/manager_runtime_pin.py"
  "$repository_root/.devcontainer/scripts/verify-manager-runtime-packages.sh"
  "$script_dir/Dockerfile"
  "$script_dir/Dockerfile.dockerignore"
  "$script_dir/check-manager-runtime.sh"
  "$script_dir/component_compose.py"
  "$script_dir/component_registry.py"
  "$script_dir/container-entrypoint.sh"
  "$script_dir/dependency-probe.init.gradle"
  "$script_dir/provision-dependencies.sh"
  "$script_dir/provision-web-dependencies.sh"
  "$script_dir/provision_dependencies.py"
  "$script_dir/provision_web_dependencies.py"
  "$script_dir/provision-manager-runtime.sh"
  "$script_dir/run-target.sh"
  "$script_dir/smoke_full_topology.py"
  "$script_dir/test-manager-runtime-pin.sh"
  "$script_dir/test-reproducibility.sh"
  "$script_dir/toolchains.lock.json"
  "$script_dir/web-dependencies.manifest.json"
  "$script_dir/verify-mobile-static-image.py"
  "$script_dir/verify-mobile-static-image.sh"
  "$script_dir/verify-security.sh"
  "$script_dir/verify_lock.py"
)
for path in "${required_files[@]}"; do
  [[ -f "$path" && ! -L "$path" ]] || fail "missing or non-regular input: ${path#"$repository_root/"}"
done

while IFS= read -r shell_script; do
  bash -n "$shell_script"
done < <(find "$script_dir" -type f -name '*.sh' -print | LC_ALL=C sort)

python3 -B "$script_dir/verify_lock.py"
python3 -B "$script_dir/component_registry.py"
python3 -B "$script_dir/component_compose.py"
python3 -B "$script_dir/smoke_full_topology.py"
python3 -B -m unittest discover -s "$script_dir" -p 'test_*.py'
bash "$script_dir/verify-security.sh"
bash "$script_dir/check-manager-runtime.sh"
bash "$script_dir/test-manager-runtime-pin.sh"
bash "$script_dir/verify-mobile-static-image.sh"

printf 'B10 build-foundation structural, registry, compose-profile, FULL topology smoke, lock, security and OCI-closure checks passed.\n'
