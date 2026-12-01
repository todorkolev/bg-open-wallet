#!/usr/bin/env bash
set -euo pipefail

fail() { printf >&2 'android probe error: %s\n' "$1"; exit 1; }
readonly sdk=/android-toolchain/sdk
readonly jdk=/android-toolchain/jdk
readonly work=/work/android-probe
export ANDROID_HOME="$sdk" ANDROID_SDK_ROOT="$sdk" JAVA_HOME="$jdk"
export ANDROID_USER_HOME=/work/android-home
export ANDROID_AVD_HOME="$ANDROID_USER_HOME/avd"
export PATH="$jdk/bin:$sdk/platform-tools:$sdk/emulator:$sdk/cmdline-tools/latest/bin:/opt/gradle/bin:/usr/bin:/bin"
export GRADLE_USER_HOME=/work/gradle-home HOME=/work/home
mkdir -p "$work" "$HOME" "$ANDROID_AVD_HOME" /work/runtime

python3 -B /workspace/scripts/build/android_toolchain.py sdk --sdk "$sdk" --jdk "$jdk" \
  --maven /dependencies/maven --adoption /android-toolchain/adoption
python3 -B /workspace/scripts/build/provision_dependencies.py verify \
  --catalog /workspace/gradle/libs.versions.toml --metadata /workspace/gradle/verification-metadata.xml \
  --repository /dependencies/maven
python3 -B /workspace/scripts/build/provision_web_dependencies.py verify \
  --manifest /workspace/scripts/build/web-dependencies.manifest.json --package-lock /workspace/package-lock.json \
  --repository /dependencies/web
while IFS= read -r package; do dpkg-deb -x "/dependencies/web/$package" /work/runtime; done < <(
  python3 -B /workspace/scripts/build/provision_web_dependencies.py list-files \
    --manifest /workspace/scripts/build/web-dependencies.manifest.json --package-lock /workspace/package-lock.json \
    --kind browser-runtime
)
export LD_LIBRARY_PATH="/work/runtime/usr/lib/x86_64-linux-gnu:$sdk/emulator/lib64:$sdk/emulator/lib64/qt/lib"

cp -R /workspace/scripts/build/android-probes/. "$work/"
cd "$work"
gradle --console=plain --no-daemon --offline --stacktrace --dependency-verification=strict \
  --project-cache-dir /work/gradle-project :probe-library:assembleDebug :probe-app:assembleDebug
readonly apk="$work/probe-app/build/outputs/apk/debug/probe-app-debug.apk"
readonly aar="$work/probe-library/build/outputs/aar/probe-library-debug.aar"
[[ -s "$apk" && -s "$aar" ]] || fail "library AAR or Compose APK missing"
readonly native_sha="$(unzip -p "$apk" lib/x86_64/libzkp.so | sha256sum | awk '{print $1}')"
[[ "$native_sha" == "f65db23bc22145cc68f8513d2ef556602a3cd3f859cbe549528124d138872711" ]] \
  || fail "Longfellow x86_64 native payload digest drift"

accel="$($sdk/emulator/emulator -accel-check 2>&1)"
printf '%s\n' "$accel"
[[ "$accel" == *"KVM"* && "$accel" == *"usable"* ]] || fail "ANDROID_KVM_UNAVAILABLE"
printf 'no\n' | avdmanager create avd --force --name bgow-api37 \
  --package 'system-images;android-37.0;google_apis;x86_64' --device pixel_6 >/dev/null
emulator -avd bgow-api37 -accel on -no-window -no-audio -no-snapshot -no-boot-anim \
  -gpu swiftshader_indirect -partition-size 2048 -wipe-data >/work/emulator.log 2>&1 &
emulator_pid=$!
cleanup() { adb emu kill >/dev/null 2>&1 || true; kill "$emulator_pid" >/dev/null 2>&1 || true; }
trap cleanup EXIT
timeout 60 adb wait-for-device || { tail -200 /work/emulator.log; fail "emulator device timeout"; }
booted=""
for _ in $(seq 1 120); do
  booted="$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)"
  [[ "$booted" == 1 ]] && break
  sleep 2
done
[[ "$booted" == 1 ]] || { tail -200 /work/emulator.log; fail "emulator boot timeout"; }
[[ "$(adb shell getprop ro.build.version.sdk | tr -d '\r')" == 37 ]] || fail "emulator API drift"
[[ "$(adb shell getprop ro.product.cpu.abi | tr -d '\r')" == x86_64 ]] || fail "emulator ABI drift"
adb install -r "$apk"
launch="$(adb shell am start -W -n bg.openwallet.probe.app/.MainActivity)"
printf '%s\n' "$launch"
[[ "$launch" == *"Status: ok"* ]] || fail "probe application launch failed"
for _ in $(seq 1 30); do adb logcat -d -s BGOW_PROBE:I '*:S' | grep -q BGOW_COMPOSE_PROBE && break; sleep 1; done
adb logcat -d -s BGOW_PROBE:I '*:S' | grep -q BGOW_COMPOSE_PROBE || fail "Compose marker absent"
printf 'android_probe=passed compile_sdk=37 target_sdk=37 abi=x86_64 kvm=required software_fallback=prohibited native_sha256=%s\n' "$native_sha"
