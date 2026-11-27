#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf '%s\n' 'Usage: ./scripts/demo/build-android-apks.sh [--install]'
}

fail() {
  printf 'Android demo build: %s\n' "$1" >&2
  exit 1
}

install=false
case "${1:-}" in
  "") [[ $# -eq 0 ]] || { usage >&2; exit 2; } ;;
  --install) [[ $# -eq 1 ]] || { usage >&2; exit 2; }; install=true ;;
  --help|-h) [[ $# -eq 1 ]] || { usage >&2; exit 2; }; usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
jdk_default=/android-toolchain/jdk
if [[ ! -x "$jdk_default/bin/java" ]]; then
  jdk_default=${JAVA_HOME:-$jdk_default}
fi
export JAVA_HOME="${BGOW_ANDROID_JAVA_HOME:-$jdk_default}"
export ANDROID_HOME="${BGOW_ANDROID_SDK_ROOT:-${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/android-toolchain/sdk}}}"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export PATH="$JAVA_HOME/bin:$ANDROID_HOME/platform-tools:$PATH"

[[ -x "$JAVA_HOME/bin/java" && -r "$JAVA_HOME/release" ]] || fail "Provision Temurin 21 or set BGOW_ANDROID_JAVA_HOME."
if ! awk -F= '
  $1 == "JAVA_VERSION" && $2 ~ /^"21([.+"])/ { version = 1 }
  $1 == "IMPLEMENTOR" && $2 == "\"Eclipse Adoptium\"" { vendor = 1 }
  END { exit !(version && vendor) }
' "$JAVA_HOME/release"; then
  fail "Temurin 21 is required at $JAVA_HOME."
fi
if [[ ! -r "$ANDROID_HOME/platforms/android-37.0/android.jar" &&
      ! -r "$ANDROID_HOME/platforms/android-37/android.jar" ]]; then
  fail "Android SDK platform 37 is missing from $ANDROID_HOME."
fi
[[ -x "$ANDROID_HOME/build-tools/37.0.0/aapt2" ]] || fail "Install Android SDK build-tools 37.0.0."
command -v sha256sum >/dev/null || fail "sha256sum is required."

gradle_default="$root/gradlew"
if [[ -x /opt/gradle/bin/gradle ]]; then
  gradle_default=/opt/gradle/bin/gradle
fi
gradle=${BGOW_ANDROID_GRADLE:-$gradle_default}
version=$("$gradle" --no-daemon --version) || fail "Unable to start Gradle at $gradle."
if ! awk '$1 == "Gradle" && $2 == "9.5.0" { found = 1 } END { exit !found }' <<< "$version"; then
  fail "Gradle 9.5.0 is required at $gradle."
fi

wallet="$root/apps/android-wallet/app"
verifier="$root/apps/verifier/android"
wallet_apk="$wallet/build/outputs/apk/debug/app-debug.apk"
verifier_apk="$verifier/build/outputs/apk/debug/verifier-android-debug.apk"

build_args=(--no-daemon --console=plain)
if [[ -d /dependencies/maven ]]; then
  build_args+=(--offline)
fi
"$gradle" "${build_args[@]}" --project-dir "$wallet" :assembleDebug
"$gradle" "${build_args[@]}" --project-dir "$verifier" :assembleDebug

[[ -s "$wallet_apk" ]] || fail "Wallet APK missing at $wallet_apk."
[[ -s "$verifier_apk" ]] || fail "Verifier APK missing at $verifier_apk."
printf '\nSHA-256  APK\n'
sha256sum -- "$wallet_apk" "$verifier_apk"

if "$install"; then
  adb="$ANDROID_HOME/platform-tools/adb"
  [[ -x "$adb" ]] || fail "Install SDK platform-tools to use --install."
  [[ "$("$adb" get-state)" == device ]] || fail "Connect an adb device or set ANDROID_SERIAL to select one."
  "$adb" install -r "$wallet_apk"
  "$adb" install -r "$verifier_apk"
fi
