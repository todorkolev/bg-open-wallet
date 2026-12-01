#!/usr/bin/env bash
set -euo pipefail

readonly script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly repository_root="$(cd -- "$script_dir/../.." && pwd)"
readonly lock="$repository_root/scripts/build/toolchains.lock.json"
readonly gradle_image="docker.io/library/gradle@sha256:03305b464e024b29cfaad1c4a41fed61d06d15453176d2180f65bd4358b789a6"
readonly scratch_root="${BGOW_DEPENDENCY_SCRATCH_ROOT:-$HOME/bgow-scratch}"
readonly lock_sha256="$(sha256sum "$lock" | awk '{print $1}')"
readonly expected_toolchain_root="$scratch_root/copies/BGOW-001.82/toolchain-${lock_sha256:0:24}"
readonly retained_toolchain_root="$scratch_root/copies/BGOW-001.82/toolchain-0bd5bed71141a9769d12b999"
toolchain_root="${BGOW_ANDROID_TOOLCHAIN_ROOT:-$expected_toolchain_root}"
if [[ -z "${BGOW_ANDROID_TOOLCHAIN_ROOT:-}" && ! -e "$toolchain_root" && -d "$retained_toolchain_root" ]]; then toolchain_root="$retained_toolchain_root"; fi
readonly toolchain_root
readonly dependency_digest="$(python3 -B "$script_dir/provision_dependencies.py" manifest-digest --catalog "$repository_root/gradle/libs.versions.toml" --metadata "$repository_root/gradle/verification-metadata.xml")"
readonly dependency_volume="${BGOW_JVM_DEPENDENCY_VOLUME:-bgow-b10-maven-${dependency_digest:0:24}}"
readonly cmdline_url="https://dl.google.com/android/repository/commandlinetools-linux-16111833_latest.zip"
readonly cmdline_sha256="0877a1d048fe4a24efe2eff536ca4223f7adeb58648bb81909d33c446918cfa8"
readonly jdk_url="https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.12.1%2B1/OpenJDK21U-jdk_x64_linux_hotspot_21.0.12.1_1.tar.gz"
readonly jdk_sha256="ce79869e1307ed8ee1e2baa86a412b1eb5b75d10a01006d788a6f968bcfaee94"

jdk_only=0
case "${1:-}" in
  "") [[ $# -eq 0 ]] || { printf >&2 'usage: %s [--jdk-only]\n' "$0"; exit 2; } ;;
  --jdk-only) [[ $# -eq 1 ]] || { printf >&2 'usage: %s [--jdk-only]\n' "$0"; exit 2; }; jdk_only=1 ;;
  *) printf >&2 'usage: %s [--jdk-only]\n' "$0"; exit 2 ;;
esac
readonly jdk_only

fail() { printf >&2 'android provisioning error: %s\n' "$1"; exit 1; }
[[ -d "$scratch_root" && ! -L "$scratch_root" ]] || fail "scratch root must be a regular directory"
is_safe_toolchain_root() {
  local candidate="$1"
  [[ -n "$candidate" && ! -L "$candidate" ]] || return 1
  python3 -B -c '
import os, re, sys
scratch, target = sys.argv[1], sys.argv[2]
if "\x00" in target or "\n" in target or target.endswith("/") or ".." in target.split("/"):
    sys.exit(1)
expected_parent = os.path.join(os.path.realpath(scratch), "copies", "BGOW-001.82")
parent, base = os.path.split(target)
if not re.fullmatch(r"toolchain-[A-Za-z0-9._-]+", base):
    sys.exit(1)
if os.path.realpath(parent) != expected_parent:
    sys.exit(1)
' "$scratch_root" "$candidate"
}
is_safe_toolchain_root "$toolchain_root" || fail "unsafe toolchain root"

verify_jdk_only() {
  local target_jdk="$1"
  docker run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --user 1000:1000 \
    --mount "type=bind,src=$repository_root,dst=/workspace,readonly" \
    --mount "type=bind,src=$target_jdk,dst=/toolchains/keycloak-jdk21,readonly" \
    --entrypoint python3 "$gradle_image" -B /workspace/scripts/build/android_toolchain.py jdk21 \
      --jdk /toolchains/keycloak-jdk21
}

verify_root() {
  docker run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --user 1000:1000 \
    --mount "type=bind,src=$repository_root,dst=/workspace,readonly" \
    --mount "type=bind,src=$toolchain_root,dst=/android-toolchain,readonly" \
    --mount "type=volume,src=$dependency_volume,dst=/dependencies/maven,readonly" \
    --entrypoint python3 "$gradle_image" -B /workspace/scripts/build/android_toolchain.py sdk \
      --sdk /android-toolchain/sdk --jdk /android-toolchain/jdk \
      --maven /dependencies/maven --adoption /android-toolchain/adoption
}

if [[ "$jdk_only" == 1 ]]; then
  if [[ -d "$toolchain_root/jdk" && ! -L "$toolchain_root/jdk" ]]; then
    verify_jdk_only "$toolchain_root/jdk"
    printf 'android_toolchain_root=%s state=existing-jdk-only lock_sha256=%s\n' "$toolchain_root" "$lock_sha256"
    exit 0
  fi
  staging_dir="$(mktemp -d "$scratch_root/bgow-android-toolchain.XXXXXXXX")"
  created_toolchain_root=0
  provisioned=0
  cleanup() {
    if [[ "$staging_dir" == "$scratch_root"/bgow-android-toolchain.* && -d "$staging_dir" ]]; then rm -r -- "$staging_dir"; fi
    if [[ "$created_toolchain_root" == 1 && "$provisioned" != 1 && -d "$toolchain_root" ]] && is_safe_toolchain_root "$toolchain_root"; then rm -r -- "$toolchain_root"; fi
  }
  trap cleanup EXIT
  mkdir -p "$staging_dir/toolchain/jdk"
  curl --proto '=https' --tlsv1.2 --fail --location --output "$staging_dir/jdk.tar.gz" "$jdk_url"
  printf '%s  %s\n' "$jdk_sha256" "$staging_dir/jdk.tar.gz" | sha256sum --check
  tar -xzf "$staging_dir/jdk.tar.gz" --strip-components=1 -C "$staging_dir/toolchain/jdk"
  chmod -R a+rX "$staging_dir/toolchain"
  verify_jdk_only "$staging_dir/toolchain/jdk"
  [[ ! -e "$toolchain_root" ]] || fail "toolchain root already exists: $toolchain_root"
  mkdir -p "$(dirname -- "$toolchain_root")"
  mv -- "$staging_dir/toolchain" "$toolchain_root"
  created_toolchain_root=1
  verify_jdk_only "$toolchain_root/jdk"
  provisioned=1
  printf 'android_toolchain_root=%s state=provisioned-jdk-only lock_sha256=%s\n' "$toolchain_root" "$lock_sha256"
  exit 0
fi

if [[ -d "$toolchain_root" && ! -L "$toolchain_root" ]]; then
  if [[ ! -d "$toolchain_root/adoption" ]]; then
    python3 -B "$script_dir/android_toolchain.py" provision-adoption --adoption "$toolchain_root/adoption"
    chmod -R a+rX "$toolchain_root/adoption"
  fi
  verify_root
  printf 'android_toolchain_root=%s state=existing lock_sha256=%s\n' "$toolchain_root" "$lock_sha256"
  exit 0
fi

staging_dir="$(mktemp -d "$scratch_root/bgow-android-toolchain.XXXXXXXX")"
created_toolchain_root=0
provisioned=0
cleanup() {
  if [[ "$staging_dir" == "$scratch_root"/bgow-android-toolchain.* && -d "$staging_dir" ]]; then rm -r -- "$staging_dir"; fi
  if [[ "$created_toolchain_root" == 1 && "$provisioned" != 1 && -d "$toolchain_root" ]] && is_safe_toolchain_root "$toolchain_root"; then rm -r -- "$toolchain_root"; fi
}
trap cleanup EXIT

mkdir -p "$staging_dir/toolchain/sdk/cmdline-tools/latest" "$staging_dir/toolchain/jdk"
python3 -B "$script_dir/android_toolchain.py" verify-archives
curl --proto '=https' --tlsv1.2 --fail --location --output "$staging_dir/cmdline.zip" "$cmdline_url"
printf '%s  %s\n' "$cmdline_sha256" "$staging_dir/cmdline.zip" | sha256sum --check
unzip -q "$staging_dir/cmdline.zip" -d "$staging_dir/cmdline"
cp -R "$staging_dir/cmdline/cmdline-tools/." "$staging_dir/toolchain/sdk/cmdline-tools/latest/"
curl --proto '=https' --tlsv1.2 --fail --location --output "$staging_dir/jdk.tar.gz" "$jdk_url"
printf '%s  %s\n' "$jdk_sha256" "$staging_dir/jdk.tar.gz" | sha256sum --check
tar -xzf "$staging_dir/jdk.tar.gz" --strip-components=1 -C "$staging_dir/toolchain/jdk"

docker run --rm --user 1000:1000 \
  --mount "type=bind,src=$staging_dir/toolchain,dst=/android-toolchain" \
  --entrypoint /bin/sh "$gradle_image" -eu -c '
    export ANDROID_SDK_ROOT=/android-toolchain/sdk
    export JAVA_HOME=/android-toolchain/jdk
    export PATH="$JAVA_HOME/bin:$ANDROID_SDK_ROOT/cmdline-tools/latest/bin:$PATH"
    yes | sdkmanager --sdk_root="$ANDROID_SDK_ROOT" --licenses >/dev/null
    sdkmanager --sdk_root="$ANDROID_SDK_ROOT" \
      "build-tools;37.0.0" "cmdline-tools;latest" "emulator" "platform-tools" "platforms;android-37.0" \
      "system-images;android-37.0;google_apis;x86_64"
  '

python3 -B "$script_dir/android_toolchain.py" provision-adoption --adoption "$staging_dir/toolchain/adoption"
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user 1000:1000 \
  --mount "type=bind,src=$repository_root,dst=/workspace,readonly" \
  --mount "type=bind,src=$staging_dir/toolchain,dst=/android-toolchain,readonly" \
  --mount "type=volume,src=$dependency_volume,dst=/dependencies/maven,readonly" \
  --entrypoint python3 "$gradle_image" -B /workspace/scripts/build/android_toolchain.py sdk \
    --sdk /android-toolchain/sdk --jdk /android-toolchain/jdk \
    --maven /dependencies/maven --adoption /android-toolchain/adoption
chmod -R a+rX "$staging_dir/toolchain"
[[ ! -e "$toolchain_root" ]] || fail "toolchain root already exists: $toolchain_root"
mkdir -p "$(dirname -- "$toolchain_root")"
mv -- "$staging_dir/toolchain" "$toolchain_root"
created_toolchain_root=1
verify_root
provisioned=1
printf 'android_toolchain_root=%s state=provisioned lock_sha256=%s\n' "$toolchain_root" "$lock_sha256"
