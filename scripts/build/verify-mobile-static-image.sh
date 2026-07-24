#!/usr/bin/env bash
set -euo pipefail

readonly script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly repository_root="$(cd -- "$script_dir/../.." && pwd)"
readonly dockerfile="$script_dir/mobile-static-assessment/Dockerfile"
readonly verifier="$script_dir/verify-mobile-static-image.py"
readonly output_root="$(mktemp -d /tmp/bgow-mobile-static-image.XXXXXXXX)"
readonly archive="$output_root/mobsf-linux-amd64.oci.tar"
readonly metadata="$output_root/build-metadata.json"

fail() {
  printf >&2 'mobile-static image build failed: %s\n' "$1"
  exit 1
}

cleanup() {
  if [[ "$output_root" =~ ^/tmp/bgow-mobile-static-image\.[A-Za-z0-9]{8}$ ]]; then
    rm -r -- "$output_root"
  fi
}
trap cleanup EXIT

for command_name in docker python3 realpath; do
  command -v "$command_name" >/dev/null 2>&1 \
    || fail "required command is missing: $command_name"
done
[[ "$(realpath --canonicalize-existing "$output_root/..")" == /tmp ]] \
  || fail "temporary output directory is outside /tmp"
[[ -f "$dockerfile" && ! -L "$dockerfile" ]] || fail "Dockerfile is not a regular file"
[[ -f "$verifier" && ! -L "$verifier" ]] || fail "closure verifier is not a regular file"

mapfile -t parent_rows < <(sed -n 's/^FROM[[:space:]]\+//p' "$dockerfile")
[[ "${#parent_rows[@]}" == 1 ]] || fail "Dockerfile must contain exactly one FROM row"
readonly parent_reference="${parent_rows[0]}"
[[ "$parent_reference" =~ ^docker\.io/opensecurity/mobile-security-framework-mobsf@sha256:[0-9a-f]{64}$ ]] \
  || fail "Dockerfile parent is not the exact official MobSF linux/amd64 image"

# Fetching is restricted to this one explicit immutable input. The build itself
# remains no-pull and network-none, so no Dockerfile step or implicit resolver
# can acquire a different dependency.
if ! docker image inspect "$parent_reference" >/dev/null 2>&1; then
  docker pull --platform linux/amd64 "$parent_reference"
fi
[[ "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$parent_reference")" == linux/amd64 ]] \
  || fail "preloaded MobSF parent is not linux/amd64"
readonly parent_descriptor="$(docker image inspect --format '{{.Descriptor.digest}}' "$parent_reference")"
[[ "$parent_descriptor" == "${parent_reference##*@}" ]] \
  || fail "preloaded MobSF parent descriptor differs from Dockerfile pin"

cd "$repository_root"
export BUILDX_METADATA_PROVENANCE=disabled
export PYTHONDONTWRITEBYTECODE=1

docker buildx build \
  --build-arg SOURCE_DATE_EPOCH=0 \
  --file "$dockerfile" \
  --metadata-file "$metadata" \
  --network none \
  --no-cache \
  --output "type=oci,dest=$archive,oci-mediatypes=true,rewrite-timestamp=true" \
  --platform linux/amd64 \
  --provenance=false \
  --pull=false \
  --sbom=false \
  "$repository_root"

readonly candidate_manifest="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["containerimage.digest"])' "$metadata")"
readonly candidate_config="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["containerimage.config.digest"])' "$metadata")"
[[ "$candidate_manifest" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "buildx emitted an invalid manifest digest"
[[ "$candidate_config" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "buildx emitted an invalid config digest"
printf 'mobile-static rebuilt candidate: manifest=%s config=%s\n' \
  "$candidate_manifest" "$candidate_config"

python3 -B "$verifier" \
  --archive "$archive" \
  --metadata "$metadata" \
  --repository-root "$repository_root"
