#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" \
  || exit 1
readonly script_dir
repository_root="$(cd -- "$script_dir/../.." && pwd)" || exit 1
readonly repository_root
readonly scratch_parent="${BGOW_MANAGER_RUNTIME_TEST_SCRATCH:-$HOME/bgow-scratch}"

fail() {
  printf >&2 'manager runtime regression error: %s\n' "$1"
  exit 1
}

[[ -d "$scratch_parent" ]] || mkdir -p "$scratch_parent"
test_root="$(mktemp -d "$scratch_parent/bgow-manager-runtime-pin.XXXXXXXX")" \
  || exit 1
readonly test_root
cleanup() {
  find "$test_root" -depth -delete
}
trap cleanup EXIT

mkdir -p "$test_root/scripts/build"
cp -a "$repository_root/.devcontainer" "$test_root/.devcontainer"
cp -a \
  "$script_dir/check-manager-runtime.sh" \
  "$script_dir/provision-manager-runtime.sh" \
  "$test_root/scripts/build/"

readonly check="$test_root/scripts/build/check-manager-runtime.sh"
readonly provision="$test_root/scripts/build/provision-manager-runtime.sh"
readonly pin="$test_root/.devcontainer/manager-runtime.pref"
readonly pin_original="$test_root/.devcontainer/manager-runtime.pref.original"
readonly config_check="$test_root/.devcontainer/scripts/check-config.py"
readonly pin_tool="$test_root/.devcontainer/scripts/manager_runtime_pin.py"
readonly package_verify="$test_root/.devcontainer/scripts/verify-manager-runtime-packages.sh"
readonly installer="$test_root/.devcontainer/scripts/install-manager-runtime.sh"
readonly devcontainer_config="$test_root/.devcontainer/devcontainer.json"

installer_tools=(
  apt-get apt-mark chmod curl dpkg dpkg-query find id install python3
)
verifier_tools=(dpkg dpkg-query python3)

assert_absolute_tool_rule() {
  local privileged_script="$1"
  shift
  local tool

  [[ "$(head -n 1 "$privileged_script")" == '#!/bin/bash -p' ]] \
    || fail "$(basename "$privileged_script") does not reject startup state before parsing"
  [[ "$(grep -Fxc -- 'unset BASH_ENV ENV CDPATH GLOBIGNORE' "$privileged_script")" == "1" ]] \
    || fail "$(basename "$privileged_script") does not clear startup state"
  [[ "$(grep -c '^readonly PATH=' "$privileged_script")" == "1" ]] \
    || fail "$(basename "$privileged_script") lacks the single child PATH rule"
  if grep -F -- 'command -v' "$privileged_script" >/dev/null; then
    fail "$(basename "$privileged_script") still preflights through shell lookup"
  fi
  for tool in "$@"; do
    grep -F -- "${tool}:/usr/bin/${tool}" "$privileged_script" >/dev/null \
      || fail "$(basename "$privileged_script") lacks the absolute $tool preflight"
    if grep -E "^[[:space:]]*${tool}([[:space:]]|$)|\\$\\(${tool}([[:space:]]|$)" \
      "$privileged_script" >/dev/null; then
      fail "$(basename "$privileged_script") invokes $tool by a bare name"
    fi
  done
}

assert_absolute_tool_rule "$installer" "${installer_tools[@]}"
assert_absolute_tool_rule "$package_verify" "${verifier_tools[@]}"

expect_missing_tool_refusal() {
  local script_kind="$1"
  local missing_tool="$2"
  local original_script
  local mutated_script
  local absent_path
  local original_count
  local output

  if [[ "$script_kind" == installer ]]; then
    original_script="$installer"
  else
    original_script="$package_verify"
  fi
  absent_path="$test_root/genuinely-absent/${script_kind}/${missing_tool}"
  mutated_script="$test_root/${script_kind}-missing-${missing_tool}.sh"
  original_count="$(grep -Foc -- "/usr/bin/$missing_tool" "$original_script")"
  [[ "$original_count" -ge 2 ]] \
    || fail "$missing_tool absence probe found no absolute invocation to isolate"
  cp "$original_script" "$mutated_script"
  sed -i "s|/usr/bin/$missing_tool|$absent_path|g" "$mutated_script"
  [[ "$(grep -Foc -- "$absent_path" "$mutated_script")" == "$original_count" ]] \
    || fail "$missing_tool absence probe did not isolate every absolute use"

  if [[ "$script_kind" == installer ]]; then
    if output="$(
      "$mutated_script" "$pin" "$pin_tool" "$devcontainer_config" 2>&1
    )"; then
      fail "installer passed without $missing_tool"
    fi
  elif output="$("$mutated_script" "$pin" "$pin_tool" 2>&1)"; then
    fail "package verifier passed without $missing_tool"
  fi
  grep -F -- "missing command: $missing_tool" <<<"$output" >/dev/null \
    || fail "$script_kind did not name absent tool $missing_tool: $output"
}

for required_tool in \
  apt-get apt-mark chmod curl dpkg dpkg-query find id install python3; do
  expect_missing_tool_refusal installer "$required_tool"
done
for required_tool in dpkg dpkg-query python3; do
  expect_missing_tool_refusal verifier "$required_tool"
done

native_architecture="$(dpkg --print-architecture)" || exit 1
readonly native_architecture
if [[ "$native_architecture" == "arm64" ]]; then
  readonly foreign_architecture="amd64"
else
  readonly foreign_architecture="arm64"
fi
cp "$pin" "$pin_original"

# Exercise the real installer prefix without touching system package state.
# The probe changes only its root admission, Debian 12 os-release fixture, and
# preference destination, then stops immediately after the first harmless
# install(1) copy. Each shadow kind and command is tested separately so every
# ignored interception is observable on both Debian 12 devcontainers and Ubuntu
# 24.04 CI runners.
readonly installer_probe="$test_root/install-manager-runtime-resolution-probe.sh"
readonly installer_probe_output="$test_root/installed-manager-runtime.pref"
readonly installer_probe_os_release="$test_root/debian-bookworm-os-release"
printf '%s\n' 'ID=debian' 'VERSION_CODENAME=bookworm' >"$installer_probe_os_release"
cp "$installer" "$installer_probe"
sed -i \
  -e '/^\[\[ "$(\/usr\/bin\/id -u)" -eq 0 \]\]/c\: # resolution probe: skip root admission' \
  -e "s|^\\. /etc/os-release$|. $installer_probe_os_release|" \
  -e "s|/etc/apt/preferences.d/bgow-manager-runtime.pref|$installer_probe_output|" \
  -e "/^\/usr\/bin\/install -m 0644 /a\\printf 'Installer derived architecture: %s\\\\n' \"\$native_architecture\"\\nexit 0" \
  "$installer_probe"
[[ "$(grep -Fxc -- ': # resolution probe: skip root admission' "$installer_probe")" == "1" \
    && "$(grep -Fxc -- ". $installer_probe_os_release" "$installer_probe")" == "1" \
    && "$(grep -Fxc -- "/usr/bin/install -m 0644 \"\$pin_path\" $installer_probe_output" "$installer_probe")" == "1" \
    && "$(grep -c '^exit 0$' "$installer_probe")" == "1" ]] \
  || fail "installer resolution probe did not hit its four intended sites"

make_shadow_tool() {
  local command_name="$1"
  local shadow_tool="$2"

  if [[ "$command_name" == dpkg ]]; then
    printf '%s\n' '#!/bin/bash' "printf 'arm64\\n'" >"$shadow_tool"
  else
    printf '%s\n' '#!/bin/bash' 'exit 97' >"$shadow_tool"
  fi
  chmod 0755 "$shadow_tool"
}

run_shadow_probe() {
  local shadow_kind="$1"
  local command_name="$2"
  local script_kind="$3"
  local shadow_path="$test_root/shadow-$shadow_kind-$script_kind-$command_name"
  local shadow_tool="$shadow_path/$command_name"
  local startup_file="$shadow_path/startup.sh"
  local output

  mkdir -p "$shadow_path"
  make_shadow_tool "$command_name" "$shadow_tool"
  case "$shadow_kind" in
    path)
      :
      ;;
    bash-env-function)
      printf '%s\n' \
        "$command_name() {" \
        "  '$shadow_tool' \"\$@\"" \
        '}' >"$startup_file"
      ;;
    bash-env-absolute-function)
      printf '%s\n' \
        "function /usr/bin/$command_name {" \
        "  '$shadow_tool' \"\$@\"" \
        '}' >"$startup_file"
      ;;
    bash-env-alias)
      printf '%s\n' \
        'shopt -s expand_aliases' \
        "alias $command_name='$shadow_tool'" >"$startup_file"
      ;;
    exported-function)
      :
      ;;
    *)
      fail "unsupported shadow kind: $shadow_kind"
      ;;
  esac

  if [[ "$script_kind" == installer ]]; then
    case "$shadow_kind" in
      path)
        output="$(PATH="$shadow_path:$PATH" \
          "$installer_probe" "$pin" "$pin_tool" "$devcontainer_config")" \
          || fail "$shadow_kind $command_name reached the installer"
        ;;
      bash-env-function | bash-env-absolute-function | bash-env-alias)
        output="$(BASH_ENV="$startup_file" \
          "$installer_probe" "$pin" "$pin_tool" "$devcontainer_config")" \
          || fail "$shadow_kind $command_name reached the installer"
        ;;
      exported-function)
        output="$(/usr/bin/env \
          "BASH_FUNC_${command_name}%%=() { '$shadow_tool' \"\$@\"; }" \
          "$installer_probe" "$pin" "$pin_tool" "$devcontainer_config")" \
          || fail "$shadow_kind $command_name reached the installer"
        ;;
    esac
    [[ "$output" == "Installer derived architecture: $native_architecture" ]] \
      || fail "$shadow_kind $command_name changed installer derivation: $output"
  else
    case "$shadow_kind" in
      path)
        output="$(PATH="$shadow_path:$PATH" \
          "$package_verify" "$pin" "$pin_tool" "$package_state")" \
          || fail "$shadow_kind $command_name reached package verification"
        ;;
      bash-env-function | bash-env-absolute-function | bash-env-alias)
        output="$(BASH_ENV="$startup_file" \
          "$package_verify" "$pin" "$pin_tool" "$package_state")" \
          || fail "$shadow_kind $command_name reached package verification"
        ;;
      exported-function)
        output="$(/usr/bin/env \
          "BASH_FUNC_${command_name}%%=() { '$shadow_tool' \"\$@\"; }" \
          "$package_verify" "$pin" "$pin_tool" "$package_state")" \
          || fail "$shadow_kind $command_name reached package verification"
        ;;
    esac
    [[ "$output" == "Manager runtime packages match the repository pin." ]] \
      || fail "$shadow_kind $command_name changed package verification: $output"
  fi
}

control_output="$($check)" || fail "unmutated runtime control failed"
[[ "$control_output" == Manager\ runtime\ OK:* ]] \
  || fail "unmutated runtime control did not report success"
restore_pin() {
  cp "$pin_original" "$pin"
}

expect_owned_mismatch() {
  local component="$1"
  local output
  local mismatch_count

  if output="$($check 2>&1)"; then
    fail "$component mutation passed"
  fi
  grep -F -- "manager runtime mismatch: ${component}: expected" <<<"$output" \
    >/dev/null || fail "$component mutation lacked its own expected value"
  grep -F -- 'observed' <<<"$output" >/dev/null \
    || fail "$component mutation lacked its observed value"
  mismatch_count="$(grep -c '^manager runtime mismatch:' <<<"$output")" \
    || true
  [[ "$mismatch_count" == "1" ]] \
    || fail "$component mutation produced $mismatch_count component failures"
  restore_pin
  "$check" >/dev/null || fail "$component restore did not pass"
}

sed -i 's/BGOW-Docker-Client-Git-Commit: dfc4efb/BGOW-Docker-Client-Git-Commit: aaaaaaa/' "$pin"
expect_owned_mismatch "Docker client"
sed -i 's/BGOW-Docker-Server-Git-Commit: 3d80467/BGOW-Docker-Server-Git-Commit: bbbbbbb/' "$pin"
expect_owned_mismatch "Docker server"
sed -i 's/BGOW-Buildx-Version: 0.35.0/BGOW-Buildx-Version: 0.35.9/' "$pin"
expect_owned_mismatch "Docker Buildx"
sed -i 's/BGOW-Compose-Version: 5.3.1/BGOW-Compose-Version: 5.3.9/' "$pin"
expect_owned_mismatch "Docker Compose"
sed -i 's/BGOW-Containerd-Version: 2.2.6/BGOW-Containerd-Version: 2.2.9/' "$pin"
expect_owned_mismatch "containerd version"
sed -i 's/BGOW-Containerd-Git-Commit: 11ce9d5f3c68c941867e82890e93e815c1304f1b/BGOW-Containerd-Git-Commit: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/' "$pin"
expect_owned_mismatch "containerd commit"
sed -i 's/BGOW-Runc-Version: v1.3.6-0-g491b69ba/BGOW-Runc-Version: v1.3.9-0-gdeadbeef/' "$pin"
expect_owned_mismatch "runc"

expect_malformed_refusal() {
  local case_name="$1"
  local output

  if output="$($check 2>&1)"; then
    fail "$case_name malformed pin passed the runtime check"
  fi
  [[ "$output" != *"Manager runtime OK"* ]] \
    || fail "$case_name malformed pin printed runtime success"
  if output="$($provision 2>&1)"; then
    fail "$case_name malformed pin passed provisioning"
  fi
  [[ "$output" == *"manager runtime pin error:"* \
    || "$output" == *"missing or non-regular pin:"* ]] \
    || fail "$case_name provisioning did not refuse at pin validation"
  restore_pin
}

sed -i '/BGOW-Containerd-Version:/d' "$pin"
expect_malformed_refusal "missing containerd version"
sed -i '/BGOW-Ubuntu-Compose-Package-Version:/d' "$pin"
expect_malformed_refusal "missing Ubuntu Compose coordinate"
sed -i '0,/Pin-Priority: 1001/s//Pin-Priority: banana/' "$pin"
expect_malformed_refusal "unparsable APT priority"
sed -i '/# BGOW-Compose-Version:/p' "$pin"
expect_malformed_refusal "duplicate metadata key"
sed -i 's/# BGOW-Compose-Version: 5.3.1/# BGOW-Compose-Version: /' "$pin"
expect_malformed_refusal "empty metadata value"
: >"$pin"
expect_malformed_refusal "empty file"
mv "$pin" "$pin.absent"
expect_malformed_refusal "absent file"

restore_pin
python3 -B "$config_check" >/dev/null \
  || fail "unmutated devcontainer contract control failed"
sed -i 's|^RUN /usr/local/bin/verify-bgow-manager-runtime-packages|# RUN /usr/local/bin/verify-bgow-manager-runtime-packages|' \
  "$test_root/.devcontainer/Dockerfile"
if python3 -B "$config_check" >/dev/null 2>&1; then
  fail "commented Dockerfile package verification satisfied the devcontainer contract"
fi

cp "$repository_root/.devcontainer/Dockerfile" "$test_root/.devcontainer/Dockerfile"

readonly package_state="$test_root/package-state"
mkdir -p "$package_state"
printf '%s\n' "$native_architecture" "$foreign_architecture" \
  >"$package_state/arch"

write_clean_package_state() {
  printf '%s\n' \
    'Package: docker-ce' \
    'Status: install ok installed' \
    "Architecture: $native_architecture" \
    'Multi-Arch: same' \
    'Version: 5:29.6.2-1~debian.12~bookworm' \
    'Description: test fixture' \
    '' \
    'Package: docker-ce-cli' \
    'Status: install ok installed' \
    "Architecture: $native_architecture" \
    'Multi-Arch: same' \
    'Version: 5:29.6.2-1~debian.12~bookworm' \
    'Description: test fixture' \
    '' \
    'Package: containerd.io' \
    'Status: install ok installed' \
    "Architecture: $native_architecture" \
    'Multi-Arch: same' \
    'Version: 2.2.6-1~debian.12~bookworm' \
    'Description: test fixture' \
    '' \
    'Package: docker-buildx-plugin' \
    'Status: install ok installed' \
    "Architecture: $native_architecture" \
    'Multi-Arch: same' \
    'Version: 0.35.0-1~debian.12~bookworm' \
    'Description: test fixture' \
    '' \
    'Package: docker-compose-plugin' \
    'Status: install ok installed' \
    "Architecture: $native_architecture" \
    'Multi-Arch: same' \
    'Version: 5.3.1-1~debian.12~bookworm' \
    'Description: test fixture' \
    >"$package_state/status"
}

write_clean_package_state
package_control_output="$(
  "$package_verify" "$pin" "$pin_tool" "$package_state"
)" || fail "unmutated installed-package control failed"
[[ "$package_control_output" == \
  "Manager runtime packages match the repository pin." ]] \
  || fail "unmutated installed-package control did not report success"

# Reproduce review 6's exact startup-file family: dpkg lies about the native
# architecture and dpkg-query synthesizes a complete pinned closure over an
# empty scratch database. Privileged Bash must not source the file, absolute
# package tools must still observe amd64 and absence, and no real dpkg state is
# touched.
readonly reported_bypass_env="$test_root/reported-bash-env-bypass.sh"
readonly empty_package_state="$test_root/empty-package-state"
mkdir -p "$empty_package_state"
: >"$empty_package_state/status"
printf '%s\n' \
  'dpkg() {' \
  "  printf 'arm64\\n'" \
  '}' \
  'dpkg-query() {' \
  '  local package="${@: -1}"' \
  '  local package_name="${package%%:*}"' \
  '  local package_version' \
  '  case "$package_name" in' \
  "    docker-ce | docker-ce-cli) package_version='5:29.6.2-1~debian.12~bookworm' ;;" \
  "    containerd.io) package_version='2.2.6-1~debian.12~bookworm' ;;" \
  "    docker-buildx-plugin) package_version='0.35.0-1~debian.12~bookworm' ;;" \
  "    docker-compose-plugin) package_version='5.3.1-1~debian.12~bookworm' ;;" \
  '    *) return 1 ;;' \
  '  esac' \
  "  printf '%s\\tarm64\\tok\\tinstalled\\t%s' \"\$package_name\" \"\$package_version\"" \
  '}' \
  'function /usr/bin/dpkg {' \
  '  dpkg "$@"' \
  '}' \
  'function /usr/bin/dpkg-query {' \
  '  dpkg-query "$@"' \
  '}' >"$reported_bypass_env"

reported_installer_output="$(BASH_ENV="$reported_bypass_env" \
  "$installer_probe" "$pin" "$pin_tool" "$devcontainer_config")" \
  || fail "reported BASH_ENV bypass reached the installer"
[[ "$reported_installer_output" == \
  "Installer derived architecture: $native_architecture" ]] \
  || fail "reported BASH_ENV bypass changed installer architecture: $reported_installer_output"
if output="$(BASH_ENV="$reported_bypass_env" \
  "$package_verify" "$pin" "$pin_tool" "$empty_package_state" 2>&1)"; then
  fail "reported BASH_ENV bypass synthesized a closure over an empty database"
fi
grep -F -- 'docker-ce: expected state install ok installed, observed not present' \
  <<<"$output" >/dev/null \
  || fail "reported BASH_ENV bypass did not preserve empty-database refusal: $output"

# PATH entries, normal and slash-named BASH_ENV functions, BASH_ENV aliases and
# directly exported BASH_FUNC_* definitions each try to intercept four distinct
# tools. The first three tools are exercised through the installer prefix;
# dpkg-query is exercised through the clean isolated package database.
for shadow_kind in \
  path bash-env-function bash-env-absolute-function bash-env-alias \
  exported-function; do
  run_shadow_probe "$shadow_kind" dpkg installer
  run_shadow_probe "$shadow_kind" python3 installer
  run_shadow_probe "$shadow_kind" install installer
  run_shadow_probe "$shadow_kind" dpkg-query verifier
done

expect_package_verification_refusal() {
  local case_name="$1"
  local expected_message="$2"
  local output

  if output="$(
    "$package_verify" "$pin" "$pin_tool" "$package_state" 2>&1
  )"; then
    fail "$case_name passed installed-package verification"
  fi
  grep -F -- "$expected_message" <<<"$output" >/dev/null \
    || fail "$case_name did not fail for its intended reason: $output"
}

package_names=(
  docker-ce
  docker-ce-cli
  containerd.io
  docker-buildx-plugin
  docker-compose-plugin
)
for package_name in "${package_names[@]}"; do
  write_clean_package_state
  sed -i "/^Package: ${package_name}$/,/^$/s/^Architecture: ${native_architecture}$/Architecture: ${foreign_architecture}/" \
    "$package_state/status"
  expect_package_verification_refusal \
    "foreign architecture $package_name" \
    "$package_name: expected architecture $native_architecture, observed $foreign_architecture"
done

for package_name in "${package_names[@]}"; do
  write_clean_package_state
  sed -i "/^Package: ${package_name}$/,/^$/s/^Status: install ok installed$/Status: install ok unpacked/" \
    "$package_state/status"
  expect_package_verification_refusal \
    "partial state $package_name" \
    "$package_name: expected state install ok installed, observed install ok unpacked"
done

for package_name in "${package_names[@]}"; do
  write_clean_package_state
  sed -i "/^Package: ${package_name}$/,/^$/s/^Status: install ok installed$/Status: deinstall ok config-files/" \
    "$package_state/status"
  expect_package_verification_refusal \
    "removed state $package_name" \
    "$package_name: expected state install ok installed, observed deinstall ok config-files"
done

for package_name in "${package_names[@]}"; do
  write_clean_package_state
  sed -i "/^Package: ${package_name}$/,/^$/d" "$package_state/status"
  expect_package_verification_refusal \
    "absent state $package_name" \
    "$package_name: expected state install ok installed, observed not present"
done

write_clean_package_state
sed -i '0,/^Architecture: .*$/s//Architecture: all/' "$package_state/status"
sed -i '/^Package: docker-ce$/,/^$/ { /^Multi-Arch: same$/d; }' \
  "$package_state/status"
expect_package_verification_refusal \
  "architecture all package" \
  "docker-ce: expected architecture $native_architecture, observed all"

# A qualified native query must select the native record even when a foreign
# record with the pinned version is also present. The foreign record may not
# mask drift in the required native tuple.
write_clean_package_state
sed -i '0,/5:29\.6\.2-1~debian\.12~bookworm/s//5:29.6.3-1~debian.12~bookworm/' \
  "$package_state/status"
printf '%s\n' \
  '' \
  'Package: docker-ce' \
  'Status: install ok installed' \
  "Architecture: $foreign_architecture" \
  'Multi-Arch: same' \
  'Version: 5:29.6.2-1~debian.12~bookworm' \
  'Description: test fixture' \
  >>"$package_state/status"
expect_package_verification_refusal \
  "architecture-qualified native query" \
  "docker-ce: expected 5:29.6.2-1~debian.12~bookworm, observed 5:29.6.3-1~debian.12~bookworm"

# An early successful return leaves the preceding package state untouched. Do
# not execute the installer here: the campaign devcontainer must not be
# re-provisioned. Instead, prove the later Dockerfile layer refuses the prepared
# stale result that this exact reachability break would leave behind.
sed -i '/^export DEBIAN_FRONTEND=noninteractive/i exit 0' "$installer"
[[ "$(grep -c '^exit 0$' "$installer")" == "1" ]] \
  || fail "early-exit mutation did not hit the intended installer site"
write_clean_package_state
sed -i \
  -e 's/5:29\.6\.2-1~debian\.12~bookworm/5:28.0.0-1~debian.12~bookworm/g' \
  -e 's/2\.2\.6-1~debian\.12~bookworm/2.1.0-1~debian.12~bookworm/' \
  -e 's/0\.35\.0-1~debian\.12~bookworm/0.20.0-1~debian.12~bookworm/' \
  -e 's/5\.3\.1-1~debian\.12~bookworm/2.40.0-1~debian.12~bookworm/' \
  "$package_state/status"
expect_package_verification_refusal \
  "early installer exit" \
  "docker-ce: expected 5:29.6.2-1~debian.12~bookworm, observed 5:28.0.0-1~debian.12~bookworm"

write_clean_package_state
sed -i 's/5\.3\.1-1~debian\.12~bookworm/5.3.9-1~debian.12~bookworm/' \
  "$package_state/status"
expect_package_verification_refusal \
  "wrong installed version" \
  "docker-compose-plugin: expected 5.3.1-1~debian.12~bookworm, observed 5.3.9-1~debian.12~bookworm"

if output="$(
  "$package_verify" "$test_root/pin-that-cannot-be-read" "$pin_tool" 2>&1
)"; then
  fail "unreadable package pin passed installed-package verification"
fi
grep -F -- "missing or non-regular pin: $test_root/pin-that-cannot-be-read" \
  <<<"$output" >/dev/null \
  || fail "unreadable package pin did not fail at pin loading: $output"

sed -i '0,/Pin: version 5:29.6.2-1~debian.12~bookworm/s//Pin: version 5:29.6.3-1~debian.12~bookworm/' "$pin"
if python3 -B "$pin_tool" validate "$pin" \
  --devcontainer "$test_root/.devcontainer/devcontainer.json" >/dev/null 2>&1; then
  fail "divergent native APT coordinate passed rebuild-path validation"
fi
restore_pin
sed -i 's/"version": "29.6.2"/"version": "29.6.3"/' \
  "$test_root/.devcontainer/devcontainer.json"
if python3 -B "$pin_tool" validate "$pin" \
  --devcontainer "$test_root/.devcontainer/devcontainer.json" >/dev/null 2>&1; then
  fail "divergent Docker Feature engine passed rebuild-path validation"
fi

printf 'Manager runtime pin regressions OK: trusted command resolution, malformed pins, owned drift, rebuild divergence and installed-result failures all refuse.\n'
