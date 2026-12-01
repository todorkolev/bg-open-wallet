#!/usr/bin/env bash
set -euo pipefail

readonly script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly repository_root="$(cd -- "$script_dir/../.." && pwd)"
readonly image_input_digest="$(
  cd "$repository_root"
  sha256sum scripts/build/Dockerfile scripts/build/Dockerfile.dockerignore scripts/build/container-entrypoint.sh scripts/build/toolchains.lock.json \
    | sha256sum | awk '{print $1}'
)"
readonly test_id="$(printf '%s' "$repository_root-$$" | sha256sum | awk '{print substr($1, 1, 16)}')"
readonly cache_name="bgow-b10-repro-$test_id"
readonly output_root="$(mktemp -d /tmp/bgow-b10-repro.XXXXXXXX)"
readonly first_log="$output_root/first.log"
readonly second_log="$output_root/second.log"
readonly rebuild_log="$output_root/rebuild.log"
readonly alternate_context="$output_root/alternate-context-$image_input_digest"
readonly alternate_tag="bgow-build-foundation:alternate-$test_id"
readonly alternate_metadata="$output_root/alternate-metadata.json"
readonly source_lock_sha256="$(sha256sum "$script_dir/toolchains.lock.json" | awk '{print $1}')"
readonly source_entrypoint_sha256="$(sha256sum "$script_dir/container-entrypoint.sh" | awk '{print $1}')"

cleanup() {
  if [[ "$cache_name" =~ ^bgow-b10-repro-[0-9a-f]{16}$ ]]; then
    docker volume rm "$cache_name" >/dev/null 2>&1 || true
  fi
  if [[ "$alternate_tag" =~ ^bgow-build-foundation:alternate-[0-9a-f]{16}$ ]]; then
    docker image rm "$alternate_tag" >/dev/null 2>&1 || true
  fi
  if [[ "$output_root" =~ ^/tmp/bgow-b10-repro\.[A-Za-z0-9]{8}$ && -d "$output_root" ]]; then
    rm -r -- "$output_root"
  fi
}
trap cleanup EXIT

grep -F -- 'RUN --mount=type=bind,source=scripts/build/toolchains.lock.json,target=/tmp/bgow-toolchains.lock.json,ro \' \
  "$script_dir/Dockerfile" >/dev/null
grep -F -- '    --mount=type=bind,source=scripts/build/container-entrypoint.sh,target=/tmp/bgow-build-entrypoint,ro \' \
  "$script_dir/Dockerfile" >/dev/null
grep -F -- '    install -o 0 -g 0 -m 0444 /tmp/bgow-toolchains.lock.json /opt/bgow/toolchains.lock.json \' \
  "$script_dir/Dockerfile" >/dev/null
grep -F -- '    && install -o 0 -g 0 -m 0555 /tmp/bgow-build-entrypoint /opt/bgow/bin/build-entrypoint \' \
  "$script_dir/Dockerfile" >/dev/null
grep -F -- '    && touch --date=@0 /opt/bgow/toolchains.lock.json /opt/bgow/bin/build-entrypoint /opt/bgow/bin /opt/bgow' \
  "$script_dir/Dockerfile" >/dev/null
if grep -F -- 'COPY --chmod=0444 scripts/build/toolchains.lock.json' "$script_dir/Dockerfile" >/dev/null \
  || grep -F -- 'COPY --chmod=0555 scripts/build/container-entrypoint.sh' "$script_dir/Dockerfile" >/dev/null; then
  printf >&2 'Foundation Dockerfile must not commit host metadata through direct local-context COPY layers.\n'
  exit 1
fi

field_from_log() {
  local field="$1"
  local log="$2"
  sed -n "s/.*${field}=\\(sha256:[0-9a-f]\\{64\\}\\).*/\\1/p" "$log" | tail -n 1
}

set_content_mtime() {
  local input_path="$1"
  local content_sha256 seconds nanoseconds timestamp
  content_sha256="$(sha256sum "$input_path" | awk '{print $1}')"
  seconds=$((946684800 + 16#${content_sha256:0:7}))
  nanoseconds=$((16#${content_sha256:7:7}))
  printf -v timestamp '@%d.%09d' "$seconds" "$nanoseconds"
  touch --date="$timestamp" "$input_path"
}

image_file_sha256() {
  local image_path="$1"
  docker run \
    --rm \
    --platform linux/amd64 \
    --network none \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --entrypoint /usr/bin/sha256sum \
    "$alternate_tag" "$image_path" \
    | awk '{print $1}'
}

BGOW_BUILD_CACHE_NAME="$cache_name" \
  "$script_dir/run-target.sh" bootstrap | tee "$first_log"
grep -F 'cache_state=cold target=bootstrap' "$first_log" >/dev/null

before_digest="$(field_from_log image_digest "$first_log")"
before_config="$(field_from_log config_digest "$first_log")"
python3 "$script_dir/generate_evidence.py" --output "$output_root/a" \
  --image-digest "$before_digest" --config-digest "$before_config"

BGOW_BUILD_CACHE_NAME="$cache_name" \
  "$script_dir/run-target.sh" bootstrap | tee "$second_log"
grep -F 'cache_state=warm target=bootstrap' "$second_log" >/dev/null
warm_digest="$(field_from_log image_digest "$second_log")"
warm_config="$(field_from_log config_digest "$second_log")"
[[ "$before_digest" == "$warm_digest" && "$before_config" == "$warm_config" ]] || {
  printf >&2 'Cached image build is not reproducible: %s/%s != %s/%s\n' \
    "$before_digest" "$before_config" "$warm_digest" "$warm_config"
  exit 1
}
python3 "$script_dir/generate_evidence.py" --output "$output_root/b" \
  --image-digest "$warm_digest" --config-digest "$warm_config"
diff -r "$output_root/a" "$output_root/b"

mkdir -p "$alternate_context/scripts/build"
cp "$script_dir/Dockerfile" "$script_dir/Dockerfile.dockerignore" "$script_dir/container-entrypoint.sh" "$script_dir/toolchains.lock.json" \
  "$alternate_context/scripts/build/"
for alternate_input in \
  "$alternate_context/scripts/build/Dockerfile" \
  "$alternate_context/scripts/build/Dockerfile.dockerignore" \
  "$alternate_context/scripts/build/container-entrypoint.sh" \
  "$alternate_context/scripts/build/toolchains.lock.json"; do
  set_content_mtime "$alternate_input"
done
find "$alternate_context" -type d -exec touch --date=@946684800 {} +
BUILDX_METADATA_PROVENANCE=disabled docker buildx build \
  --build-arg "BUILD_INPUT_SHA256=$image_input_digest" \
  --build-arg SOURCE_DATE_EPOCH=0 \
  --file "$alternate_context/scripts/build/Dockerfile" \
  --network none \
  --no-cache \
  --output type=image,rewrite-timestamp=true,unpack=false \
  --platform linux/amd64 \
  --provenance=false \
  --sbom=false \
  --tag "$alternate_tag" \
  --metadata-file "$alternate_metadata" \
  "$alternate_context"
alternate_lock_sha256="$(image_file_sha256 /opt/bgow/toolchains.lock.json)"
alternate_entrypoint_sha256="$(image_file_sha256 /opt/bgow/bin/build-entrypoint)"
[[ "$alternate_lock_sha256" == "$source_lock_sha256" ]] || {
  printf >&2 'Alternate image contains a stale toolchain lock: expected %s, got %s.\n' \
    "$source_lock_sha256" "$alternate_lock_sha256"
  exit 1
}
[[ "$alternate_entrypoint_sha256" == "$source_entrypoint_sha256" ]] || {
  printf >&2 'Alternate image contains a stale entrypoint: expected %s, got %s.\n' \
    "$source_entrypoint_sha256" "$alternate_entrypoint_sha256"
  exit 1
}
alternate_digest="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$alternate_metadata")"
alternate_config="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["containerimage.config.digest"])' "$alternate_metadata")"
[[ "$before_digest" == "$alternate_digest" && "$before_config" == "$alternate_config" ]] || {
  printf >&2 'Different-path/mtime image build is not reproducible: %s/%s != %s/%s\n' \
    "$before_digest" "$before_config" "$alternate_digest" "$alternate_config"
  exit 1
}

BGOW_BUILD_CACHE_NAME="$cache_name" \
BGOW_FORCE_REBUILD=1 \
  "$script_dir/run-target.sh" bootstrap | tee "$rebuild_log"
after_digest="$(field_from_log image_digest "$rebuild_log")"
after_config="$(field_from_log config_digest "$rebuild_log")"
[[ "$before_digest" == "$after_digest" && "$before_config" == "$after_config" ]] || {
  printf >&2 'Image rebuild is not reproducible: %s/%s != %s/%s\n' \
    "$before_digest" "$before_config" "$after_digest" "$after_config"
  exit 1
}
grep -F 'cache_state=warm target=bootstrap' "$rebuild_log" >/dev/null
printf 'Reproducibility OK: cold bootstrap, warm cache, restart, different checkout path/mtime and no-cache rebuild.\n'
