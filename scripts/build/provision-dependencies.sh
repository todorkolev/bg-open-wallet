#!/usr/bin/env bash
set -euo pipefail

readonly script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly repository_root="$(cd -- "$script_dir/../.." && pwd)"
readonly catalog="$repository_root/gradle/libs.versions.toml"
readonly metadata="$repository_root/gradle/verification-metadata.xml"
readonly gradle_image="docker.io/library/gradle@sha256:03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6"
readonly scratch_root="${BGOW_DEPENDENCY_SCRATCH_ROOT:-$HOME/bgow-scratch}"

fail() {
  printf >&2 'dependency provisioning error: %s\n' "$1"
  exit 1
}

for command_name in docker mktemp python3; do
  command -v "$command_name" >/dev/null 2>&1 || fail "required command is missing: $command_name"
done
[[ -d "$scratch_root" && ! -L "$scratch_root" ]] \
  || fail "scratch root must already exist as a regular directory: $scratch_root"

requested_coordinate=""
volume_name=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --coordinate)
      [[ $# -ge 2 ]] || fail "--coordinate requires a value"
      requested_coordinate="$2"
      shift 2
      ;;
    --volume)
      [[ $# -ge 2 ]] || fail "--volume requires a value"
      volume_name="$2"
      shift 2
      ;;
    *) fail "unknown argument: $1" ;;
  esac
done

python_arguments=(
  --catalog "$catalog"
  --metadata "$metadata"
)
if [[ -n "$requested_coordinate" ]]; then
  python_arguments+=(--coordinate "$requested_coordinate")
fi
manifest_digest="$(python3 -B "$script_dir/provision_dependencies.py" manifest-digest "${python_arguments[@]}")"
[[ "$manifest_digest" =~ ^[0-9a-f]{64}$ ]] || fail "invalid dependency manifest digest"
if [[ -z "$volume_name" ]]; then
  volume_name="bgow-b10-maven-${manifest_digest:0:24}"
fi
[[ "$volume_name" =~ ^bgow-b10-maven-[a-z0-9][a-z0-9_.-]*$ ]] \
  || fail "unsafe dependency volume name: $volume_name"

verify_volume() {
  local -a verify_arguments=(
    -B /workspace/scripts/build/provision_dependencies.py verify
    --catalog /workspace/gradle/libs.versions.toml
    --metadata /workspace/gradle/verification-metadata.xml
    --repository /dependencies/maven
  )
  if [[ -n "$requested_coordinate" ]]; then
    verify_arguments+=(--coordinate "$requested_coordinate")
  fi
  docker run \
    --rm \
    --network none \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --user 1000:1000 \
    --mount "type=bind,src=$repository_root,dst=/workspace,readonly" \
    --mount "type=volume,src=$volume_name,dst=/dependencies/maven,readonly" \
    --entrypoint python3 \
    "$gradle_image" \
    "${verify_arguments[@]}"
}

if docker volume inspect "$volume_name" >/dev/null 2>&1; then
  verify_volume
  printf 'dependency_volume=%s state=existing manifest_sha256=%s\n' "$volume_name" "$manifest_digest"
  exit 0
fi

staging_dir="$(mktemp -d "$scratch_root/bgow-jvm-dependencies.XXXXXXXX")"
created_volume=0
provisioned=0
cleanup() {
  if [[ "$staging_dir" == "$scratch_root"/bgow-jvm-dependencies.* && -d "$staging_dir" ]]; then
    rm -r -- "$staging_dir"
  fi
  if [[ "$created_volume" == "1" && "$provisioned" != "1" ]]; then
    docker volume rm "$volume_name" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

python3 -B "$script_dir/provision_dependencies.py" fetch \
  "${python_arguments[@]}" --repository "$staging_dir/repository"
chmod -R a+rX "$staging_dir"

docker volume create --label bgow.owner=verified-jvm-dependencies "$volume_name" >/dev/null
created_volume=1
docker run \
  --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --user 0:0 \
  --tmpfs /work:rw,noexec,nosuid,nodev,mode=0700,uid=1000,gid=1000,size=16777216 \
  --mount "type=bind,src=$staging_dir/repository,dst=/staged,readonly" \
  --mount "type=volume,src=$volume_name,dst=/dependencies/maven" \
  --entrypoint /bin/sh \
  "$gradle_image" \
  -eu -c 'cp -R /staged/. /dependencies/maven/'

verify_volume
provisioned=1
printf 'dependency_volume=%s state=provisioned manifest_sha256=%s\n' "$volume_name" "$manifest_digest"
