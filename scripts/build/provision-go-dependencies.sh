#!/usr/bin/env bash
set -euo pipefail

readonly script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly repository_root="$(cd -- "$script_dir/../.." && pwd)"
readonly go_image="docker.io/library/golang@sha256:b305420a68d0f229d91eb3b3ed9e519fcf2cf5461da4bef997bf927e8c0bfd2b"
readonly scratch_root="${BGOW_DEPENDENCY_SCRATCH_ROOT:-$HOME/bgow-scratch}"

fail() {
  printf >&2 'Go dependency provisioning error: %s\n' "$1"
  exit 1
}

for command_name in docker mktemp python3; do
  command -v "$command_name" >/dev/null 2>&1 || fail "required command is missing: $command_name"
done
[[ -d "$scratch_root" && ! -L "$scratch_root" ]] \
  || fail "scratch root must already exist as a regular directory: $scratch_root"

volume_name=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --volume)
      [[ $# -ge 2 ]] || fail "--volume requires a value"
      volume_name="$2"
      shift 2
      ;;
    *) fail "unknown argument: $1" ;;
  esac
done

manifest_digest="$(
  python3 -B "$script_dir/provision_go_dependencies.py" manifest-digest --workspace "$repository_root"
)"
[[ "$manifest_digest" =~ ^[0-9a-f]{64}$ ]] || fail "invalid Go dependency manifest digest"
if [[ -z "$volume_name" ]]; then
  volume_name="bgow-b10-go-${manifest_digest:0:24}"
fi
[[ "$volume_name" =~ ^bgow-b10-go-[a-z0-9][a-z0-9_.-]*$ ]] \
  || fail "unsafe Go dependency volume name: $volume_name"

verify_volume() {
  docker run \
    --rm \
    --network none \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --user 1000:1000 \
    --mount "type=bind,src=$repository_root,dst=/workspace,readonly" \
    --mount "type=volume,src=$volume_name,dst=/dependencies/go,readonly" \
    --entrypoint python3 \
    "$go_image" \
    -B /workspace/scripts/build/provision_go_dependencies.py verify \
    --workspace /workspace --repository /dependencies/go
}

if docker volume inspect "$volume_name" >/dev/null 2>&1; then
  verify_volume
  printf 'go_dependency_volume=%s state=existing manifest_sha256=%s\n' "$volume_name" "$manifest_digest"
  exit 0
fi

staging_dir="$(mktemp -d "$scratch_root/bgow-go-dependencies.XXXXXXXX")"
created_volume=0
provisioned=0
cleanup() {
  if [[ "$staging_dir" == "$scratch_root"/bgow-go-dependencies.* && -d "$staging_dir" ]]; then
    chmod -R u+w -- "$staging_dir" 2>/dev/null || true
    rm -r -- "$staging_dir"
  fi
  if [[ "$created_volume" == "1" && "$provisioned" != "1" ]]; then
    docker volume rm "$volume_name" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# Only the workspace descriptors are copied out: the fetch resolves the module
# graph the committed checksum files already pin, and it must not be able to
# write a new pin back into the repository.
mkdir -p "$staging_dir/source"
cp "$repository_root/go.work" "$staging_dir/source/"
[[ ! -f "$repository_root/go.work.sum" ]] || cp "$repository_root/go.work.sum" "$staging_dir/source/"
while IFS= read -r module_relative; do
  mkdir -p "$staging_dir/source/$module_relative"
  cp "$repository_root/$module_relative/go.mod" "$staging_dir/source/$module_relative/"
  [[ ! -f "$repository_root/$module_relative/go.sum" ]] \
    || cp "$repository_root/$module_relative/go.sum" "$staging_dir/source/$module_relative/"
done < <(sed -nE 's#^[[:space:]]*\./([^[:space:]]+)[[:space:]]*$#\1#p' "$repository_root/go.work")

docker run \
  --rm \
  --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$staging_dir,dst=/stage" \
  --workdir /stage/source \
  --env GOMODCACHE=/stage/modcache \
  --env GOCACHE=/stage/gocache \
  --env GOFLAGS= \
  --env GOTOOLCHAIN=local \
  --env HOME=/stage \
  --entrypoint bash \
  "$go_image" \
  -euo pipefail -c '
    # Fetch exactly the module archives the committed go.sum files and the
    # root go.work.sum already record, then resolve the workspace so the graph
    # go.mod files go.work.sum records are fetched too. Downloading "all" would
    # pull archives no repository-owned checksum admits, and the store
    # verification refuses those rather than silently widening the closure.
    set -f
    while IFS= read -r module; do
      [ -n "$module" ] && [ -f "$module/go.sum" ] || continue
      mapfile -t coordinates < <(awk '\''NF == 3 && $2 !~ /\/go\.mod$/ { print $1 "@" $2 }'\'' "$module/go.sum")
      ((${#coordinates[@]} > 0)) || continue
      (cd "$module" && GOWORK=off go mod download -- "${coordinates[@]}")
    done < <(sed -nE '\''s#^[[:space:]]*\./([^[:space:]]+)[[:space:]]*$#\1#p'\'' go.work)
    if [ -f go.work.sum ]; then
      mapfile -t workspace_coordinates < <(awk '\''NF == 3 && $2 !~ /\/go\.mod$/ { print $1 "@" $2 }'\'' go.work.sum)
      ((${#workspace_coordinates[@]} == 0)) || go mod download -- "${workspace_coordinates[@]}"
    fi
    go list -m all >/dev/null
  '

# Project exactly the proxy objects a GOPROXY=file:// store serves. The sum
# database material, mutable version lists and cache lock files are deliberately
# left behind: the committed go.sum/go.work.sum digests are the only admission.
mkdir -p "$staging_dir/repository"
(
  cd "$staging_dir/modcache/cache/download"
  find . -type f \( -name '*.info' -o -name '*.mod' -o -name '*.zip' \) \
    -exec cp --parents -- {} "$staging_dir/repository/" \;
)
chmod -R a+rX "$staging_dir/repository"
python3 -B "$script_dir/provision_go_dependencies.py" verify \
  --workspace "$repository_root" --repository "$staging_dir/repository"

docker volume create --label bgow.owner=verified-go-dependencies "$volume_name" >/dev/null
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
  --mount "type=volume,src=$volume_name,dst=/dependencies/go" \
  --entrypoint /bin/sh \
  "$go_image" \
  -eu -c 'cp -R /staged/. /dependencies/go/'

verify_volume
provisioned=1
printf 'go_dependency_volume=%s state=provisioned manifest_sha256=%s\n' "$volume_name" "$manifest_digest"
