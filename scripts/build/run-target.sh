#!/usr/bin/env bash
set -euo pipefail

readonly script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly repository_root="$(cd -- "$script_dir/../.." && pwd)"
readonly target="${1:-}"
readonly required_targets="bootstrap dependency-probe web-dependency-probe npm-additivity-probe format-check lint unit-test contract-test integration-test security-test sbom provenance verify"
readonly toolchain_lock_sha256="$(sha256sum "$script_dir/toolchains.lock.json" | awk '{print $1}')"
readonly scratch_root="${BGOW_DEPENDENCY_SCRATCH_ROOT:-$HOME/bgow-scratch}"
readonly expected_android_toolchain_root="$scratch_root/copies/BGOW-001.82/toolchain-${toolchain_lock_sha256:0:24}"
android_toolchain_root="${BGOW_ANDROID_TOOLCHAIN_ROOT:-$expected_android_toolchain_root}"
if [[ -z "${BGOW_ANDROID_TOOLCHAIN_ROOT:-}" && ! -e "$android_toolchain_root" ]]; then
  # These prior locks use the same JDK tree. The container re-verifies that
  # tree against the current lock before any workload can run it.
  for retained_lock in 686ccb1a3425d97bd9b4a5b3 0bd5bed71141a9769d12b999; do
    retained_root="$scratch_root/copies/BGOW-001.82/toolchain-$retained_lock"
    if [[ -d "$retained_root" ]]; then
      android_toolchain_root="$retained_root"
      break
    fi
  done
fi
readonly android_toolchain_root

cd "$repository_root"
export PYTHONDONTWRITEBYTECODE=1

fail() {
  printf >&2 'build runner error: %s\n' "$1"
  exit 1
}

case " $required_targets " in
  *" $target "*) ;;
  *) fail "unknown target '$target'" ;;
esac

for command_name in docker git mktemp python3 realpath sha256sum; do
  command -v "$command_name" >/dev/null 2>&1 || fail "required command is missing: $command_name"
done
"$script_dir/check-manager-runtime.sh"
python3 -B "$script_dir/verify_lock.py"
python3 -B "$script_dir/component_registry.py"
[[ -d "$android_toolchain_root/jdk" && ! -L "$android_toolchain_root/jdk" ]] \
  || fail "accepted BGOW-001.82 JDK 21 tree absent: $android_toolchain_root/jdk"

mapfile -t image_references < <(awk 'toupper($1) == "FROM" { print $2 }' "$script_dir/Dockerfile" | LC_ALL=C sort -u)
[[ "${#image_references[@]}" -gt 0 ]] || fail "no build image inputs declared"
for image_reference in "${image_references[@]}"; do
  [[ "$image_reference" =~ ^[a-z0-9._/-]+@sha256:[0-9a-f]{64}$ ]] \
    || fail "build image input is not pinned by digest: $image_reference"
done
for image_reference in "${image_references[@]}"; do
  if ! docker image inspect "$image_reference" >/dev/null 2>&1; then
    printf 'Pulling exact build input %s\n' "$image_reference"
    docker pull --platform linux/amd64 "$image_reference"
  fi
done

image_input_digest="$({
  sha256sum \
    scripts/build/Dockerfile \
    scripts/build/Dockerfile.dockerignore \
    scripts/build/container-entrypoint.sh \
    scripts/build/toolchains.lock.json
} | sha256sum | awk '{print $1}')"
image_tag="${BGOW_BUILD_IMAGE_TAG:-bgow-build-foundation:${image_input_digest:0:24}}"
cache_key="$(printf '%s' "$repository_root" | sha256sum | awk '{print substr($1, 1, 16)}')"
cache_name="${BGOW_BUILD_CACHE_NAME:-bgow-b10-cache-$cache_key}"
dependency_manifest_digest="$({
  printf 'libs.versions.toml\0'
  cat gradle/libs.versions.toml
  printf '\0verification-metadata.xml\0'
  cat gradle/verification-metadata.xml
  printf '\0'
} | sha256sum | awk '{print $1}')"
dependency_volume="${BGOW_JVM_DEPENDENCY_VOLUME:-bgow-b10-maven-${dependency_manifest_digest:0:24}}"
web_dependency_manifest_digest="$(
  python3 -B "$script_dir/provision_web_dependencies.py" manifest-digest \
    --manifest "$script_dir/web-dependencies.manifest.json" \
    --package-lock "$repository_root/package-lock.json"
)"
web_dependency_volume="${BGOW_WEB_DEPENDENCY_VOLUME:-bgow-b10-web-${web_dependency_manifest_digest:0:24}}"
go_dependency_manifest_digest="$(
  python3 -B "$script_dir/provision_go_dependencies.py" manifest-digest --workspace "$repository_root"
)"
go_dependency_volume="${BGOW_GO_DEPENDENCY_VOLUME:-bgow-b10-go-${go_dependency_manifest_digest:0:24}}"
output_dir="$(mktemp -d /tmp/bgow-b10-output.XXXXXXXX)"
metadata_file="$output_dir/build-metadata.json"
# The workspace is bound read-only, but a linked worktree's .git is a file
# pointing at a common Git directory outside it, so nothing inside the sealed
# lane can tell a tracked file from a stray one. Derive the tracked inventory
# here, where Git resolves that indirection, and hand it in as its own
# read-only input. NUL separated because tracked paths may contain spaces.
tracked_paths_file="$output_dir/tracked-paths"

cleanup() {
  if [[ "$output_dir" =~ ^/tmp/bgow-b10-output\.[A-Za-z0-9]{8}$ ]]; then
    rm -r "$output_dir"
  fi
}
trap cleanup EXIT

[[ "$image_tag" =~ ^bgow-build-foundation:[a-z0-9_.-]+$ ]] || fail "unsafe image tag: $image_tag"
[[ "$cache_name" =~ ^bgow-b10-[a-z0-9_.-]+$ ]] || fail "unsafe cache volume name: $cache_name"
[[ "$dependency_volume" =~ ^bgow-b10-maven-[a-z0-9][a-z0-9_.-]*$ ]] \
  || fail "unsafe dependency volume name: $dependency_volume"
[[ "$web_dependency_manifest_digest" =~ ^[0-9a-f]{64}$ ]] \
  || fail "invalid web dependency manifest digest"
[[ "$web_dependency_volume" =~ ^bgow-b10-web-[a-z0-9][a-z0-9_.-]*$ ]] \
  || fail "unsafe web dependency volume name: $web_dependency_volume"
[[ "$go_dependency_manifest_digest" =~ ^[0-9a-f]{64}$ ]] \
  || fail "invalid Go dependency manifest digest"
[[ "$go_dependency_volume" =~ ^bgow-b10-go-[a-z0-9][a-z0-9_.-]*$ ]] \
  || fail "unsafe Go dependency volume name: $go_dependency_volume"
[[ "$(realpath --canonicalize-existing "$output_dir/..")" == "/tmp" ]] || fail "output path is outside /tmp"

git -C "$repository_root" ls-files -z >"$tracked_paths_file" \
  || fail "cannot derive the tracked path inventory"
[[ -s "$tracked_paths_file" ]] || fail "tracked path inventory is empty"

build_arguments=(
  --build-arg "BUILD_INPUT_SHA256=$image_input_digest"
  --build-arg SOURCE_DATE_EPOCH=0
  --file "$script_dir/Dockerfile"
  --network none
  --output type=image,rewrite-timestamp=true,unpack=false
  --platform linux/amd64
  --provenance=false
  --sbom=false
  --tag "$image_tag"
  --metadata-file "$metadata_file"
)
if [[ "${BGOW_FORCE_REBUILD:-0}" == "1" ]]; then
  build_arguments+=(--no-cache)
fi
BUILDX_METADATA_PROVENANCE=disabled docker buildx build "${build_arguments[@]}" "$repository_root"
image_digest="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$metadata_file")"
config_digest="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["containerimage.config.digest"])' "$metadata_file")"
[[ "$image_digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "invalid built image manifest digest"
[[ "$config_digest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "invalid built image config digest"
[[ "$(docker image inspect --format '{{.Descriptor.digest}}' "$image_tag")" == "$image_digest" ]] || fail "loaded image descriptor drift"
[[ "$(docker image inspect --format '{{.Config.User}}' "$image_tag")" == "1000:1000" ]] || fail "foundation image user drift"
[[ "$(docker image inspect --format '{{json .Config.Entrypoint}}' "$image_tag")" == '["/opt/bgow/bin/build-entrypoint"]' ]] || fail "foundation image entrypoint drift"
[[ "$(docker image inspect --format '{{index .Config.Labels "bgow.build.input-sha256"}}' "$image_tag")" == "$image_input_digest" ]] || fail "foundation image input binding drift"

docker volume inspect "$cache_name" >/dev/null 2>&1 \
  || docker volume create --label bgow.owner=build-foundation "$cache_name" >/dev/null
printf 'build_image=%s image_digest=%s config_digest=%s cache_volume=%s\n' \
  "$image_tag" "$image_digest" "$config_digest" "$cache_name"

dependency_mount=()
if docker volume inspect "$dependency_volume" >/dev/null 2>&1; then
  dependency_mount=(--mount "type=volume,src=$dependency_volume,dst=/dependencies/maven,readonly")
  printf 'dependency_repository=mounted volume=%s manifest_sha256=%s\n' \
    "$dependency_volume" "$dependency_manifest_digest"
else
  printf 'dependency_repository=absent expected_volume=%s manifest_sha256=%s\n' \
    "$dependency_volume" "$dependency_manifest_digest"
fi

web_dependency_mount=()
if docker volume inspect "$web_dependency_volume" >/dev/null 2>&1; then
  web_dependency_mount=(--mount "type=volume,src=$web_dependency_volume,dst=/dependencies/web,readonly")
  printf 'web_dependency_store=mounted volume=%s manifest_sha256=%s\n' \
    "$web_dependency_volume" "$web_dependency_manifest_digest"
else
  printf 'web_dependency_store=absent expected_volume=%s manifest_sha256=%s\n' \
    "$web_dependency_volume" "$web_dependency_manifest_digest"
fi

go_dependency_mount=()
if docker volume inspect "$go_dependency_volume" >/dev/null 2>&1; then
  go_dependency_mount=(--mount "type=volume,src=$go_dependency_volume,dst=/dependencies/go,readonly")
  printf 'go_dependency_store=mounted volume=%s manifest_sha256=%s\n' \
    "$go_dependency_volume" "$go_dependency_manifest_digest"
else
  printf 'go_dependency_store=absent expected_volume=%s manifest_sha256=%s\n' \
    "$go_dependency_volume" "$go_dependency_manifest_digest"
fi

docker run \
  --rm \
  --platform linux/amd64 \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --pids-limit 512 \
  --user 1000:1000 \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777,size=1073741824 \
  --tmpfs /work:rw,exec,nosuid,nodev,mode=0700,uid=1000,gid=1000,size=1073741824 \
  --mount "type=bind,src=$repository_root,dst=/workspace,readonly" \
  --mount "type=bind,src=$tracked_paths_file,dst=/workspace-tracked-paths,readonly" \
  --mount "type=bind,src=$android_toolchain_root/jdk,dst=/toolchains/keycloak-jdk21,readonly" \
  --mount "type=volume,src=$cache_name,dst=/cache" \
  "${dependency_mount[@]}" \
  "${web_dependency_mount[@]}" \
  "${go_dependency_mount[@]}" \
  "$image_tag" "$target"

if [[ "$target" == "sbom" || "$target" == "provenance" ]]; then
  evidence_dir="$output_dir/evidence"
  python3 -B "$script_dir/generate_evidence.py" \
    --output "$evidence_dir" --image-digest "$image_digest" --config-digest "$config_digest"
  python3 -B "$script_dir/generate_evidence.py" \
    --output "$evidence_dir" --image-digest "$image_digest" --config-digest "$config_digest" --check
fi
