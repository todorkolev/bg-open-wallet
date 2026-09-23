#!/usr/bin/env bash
set -euo pipefail

readonly script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly repository_root="$(cd -- "$script_dir/../.." && pwd)"
readonly gradle_image="docker.io/library/gradle@sha256:03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6"
readonly lock_sha256="$(sha256sum "$script_dir/toolchains.lock.json" | awk '{print $1}')"
readonly scratch_root="${BGOW_DEPENDENCY_SCRATCH_ROOT:-$HOME/bgow-scratch}"
readonly expected_toolchain_root="$scratch_root/copies/BGOW-001.82/toolchain-${lock_sha256:0:24}"
readonly retained_toolchain_root="$scratch_root/copies/BGOW-001.82/toolchain-0bd5bed71141a9769d12b999"
toolchain_root="${BGOW_ANDROID_TOOLCHAIN_ROOT:-$expected_toolchain_root}"
if [[ -z "${BGOW_ANDROID_TOOLCHAIN_ROOT:-}" && ! -e "$toolchain_root" && -d "$retained_toolchain_root" ]]; then toolchain_root="$retained_toolchain_root"; fi
readonly toolchain_root
readonly dependency_digest="$(python3 -B "$script_dir/provision_dependencies.py" manifest-digest --catalog "$repository_root/gradle/libs.versions.toml" --metadata "$repository_root/gradle/verification-metadata.xml")"
readonly dependency_volume="${BGOW_JVM_DEPENDENCY_VOLUME:-bgow-b10-maven-${dependency_digest:0:24}}"
readonly web_digest="$(python3 -B "$script_dir/provision_web_dependencies.py" manifest-digest --manifest "$script_dir/web-dependencies.manifest.json" --package-lock "$repository_root/package-lock.json")"
readonly web_volume="${BGOW_WEB_DEPENDENCY_VOLUME:-bgow-b10-web-${web_digest:0:24}}"

fail() { printf >&2 'android runner error: %s\n' "$1"; exit 1; }
python3 -B "$script_dir/android_toolchain.py" contract
python3 -B "$script_dir/android_toolchain.py" kvm || fail "ANDROID_KVM_UNAVAILABLE"
[[ -d "$toolchain_root" && ! -L "$toolchain_root" ]] || fail "required provisioned toolchain root absent: $toolchain_root"
for volume in "$dependency_volume" "$web_volume"; do
  docker volume inspect "$volume" >/dev/null 2>&1 || fail "required provisioned volume absent: $volume"
done

docker run --rm --platform linux/amd64 --network none --read-only \
  --cap-drop ALL --security-opt no-new-privileges --pids-limit 1024 \
  --device /dev/kvm --user 1000:1000 \
  --tmpfs /tmp:rw,exec,nosuid,nodev,mode=1777,size=1073741824 \
  --tmpfs /work:rw,exec,nosuid,nodev,mode=0700,uid=1000,gid=1000,size=10737418240 \
  --mount "type=bind,src=$repository_root,dst=/workspace,readonly" \
  --mount "type=bind,src=$toolchain_root,dst=/android-toolchain,readonly" \
  --mount "type=volume,src=$dependency_volume,dst=/dependencies/maven,readonly" \
  --mount "type=volume,src=$web_volume,dst=/dependencies/web,readonly" \
  --entrypoint /workspace/scripts/build/android-probe.sh "$gradle_image"
