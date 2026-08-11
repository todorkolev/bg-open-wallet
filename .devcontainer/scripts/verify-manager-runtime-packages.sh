#!/bin/bash -p
# Privileged mode is part of the interpreter selection: before Bash reads this
# file it ignores BASH_ENV/ENV, exported functions, SHELLOPTS/BASHOPTS, CDPATH
# and GLOBIGNORE. Do not remove -p. Clear the startup-file variables before any
# child can inherit them.
unset BASH_ENV ENV CDPATH GLOBIGNORE
set -euo pipefail

# Privileged command-resolution rule: every external tool is named by its
# absolute path directly at every call site. Never replace one with a bare name:
# a normal function, alias or PATH entry can intercept that bare name. Privileged
# startup above also prevents a startup file from defining the exotic Bash case
# of a function whose name itself contains a slash. Each absolute path is checked
# as an executable file before verification so an absent tool fails closed by
# name. The Python pin parser uses only the standard library and starts no child
# processes; mkdir, sed, awk and grep are not part of this command graph. PATH is
# fixed for child tools.
readonly PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
export PATH

readonly pin_path="${1:-/usr/local/share/bgow-manager-runtime.pref}"
readonly pin_tool="${2:-/usr/local/bin/bgow-manager-runtime-pin}"
readonly dpkg_admindir="${3:-/var/lib/dpkg}"

fail() {
  printf >&2 'manager runtime package verification error: %s\n' "$1"
  exit 1
}

[[ -f "$pin_path" && ! -L "$pin_path" ]] \
  || fail "missing or non-regular pin: $pin_path"
[[ -f "$pin_tool" && ! -L "$pin_tool" ]] \
  || fail "missing or non-regular pin parser: $pin_tool"
required_tools=(
  'dpkg:/usr/bin/dpkg'
  'dpkg-query:/usr/bin/dpkg-query'
  'python3:/usr/bin/python3'
)
for required_tool in "${required_tools[@]}"; do
  required_name="${required_tool%%:*}"
  required_path="${required_tool#*:}"
  [[ -f "$required_path" && -x "$required_path" ]] \
    || fail "missing command: $required_name"
done
[[ -d "$dpkg_admindir" && ! -L "$dpkg_admindir" ]] \
  || fail "missing or non-directory dpkg database: $dpkg_admindir"

native_architecture="$(/usr/bin/dpkg --print-architecture)" || exit 1
readonly native_architecture
[[ -n "$native_architecture" ]] || fail "dpkg returned an empty native architecture"

# The Dockerfile base is fixed to Debian 12. Keep the observation independent
# from the installer: this script runs in a later image layer and asks dpkg what
# the preceding layer actually left installed.
package_output="$(/usr/bin/python3 -B "$pin_tool" package-values "$pin_path" Debian)" \
  || exit 1
readonly package_output
mapfile -t package_versions <<<"$package_output"
((${#package_versions[@]} == 4)) \
  || fail "pin parser returned ${#package_versions[@]} package values instead of 4"

packages=(
  "docker-ce:${package_versions[0]}"
  "docker-ce-cli:${package_versions[0]}"
  "containerd.io:${package_versions[1]}"
  "docker-buildx-plugin:${package_versions[2]}"
  "docker-compose-plugin:${package_versions[3]}"
)
# The installed identity is exactly Package, Architecture, install state and
# Version. Package is the unqualified binary name because Architecture is
# compared separately; binary:Package is deliberately not used because dpkg
# conditionally adds a qualifier. Install state means db:Status-Eflag=ok plus
# db:Status-Status=installed. db:Status-Want is administrative intent (install
# or the hold applied by the installer), not installed identity. Source,
# description and maintainer metadata likewise do not identify this closure.
for package_record in "${packages[@]}"; do
  package_name="${package_record%%:*}"
  expected_version="${package_record#*:}"
  qualified_package_name="${package_name}:${native_architecture}"
  if ! observed_record="$(
    /usr/bin/dpkg-query --admindir="$dpkg_admindir" \
      -W -f='${Package}\t${Architecture}\t${db:Status-Eflag}\t${db:Status-Status}\t${Version}' \
      "$qualified_package_name" 2>/dev/null
  )"; then
    observed_record="$(
      /usr/bin/dpkg-query --admindir="$dpkg_admindir" \
        -W -f='${Package}\t${Architecture}\t${db:Status-Eflag}\t${db:Status-Status}\t${Version}' \
        "$package_name" 2>/dev/null
    )" || fail "${package_name}: expected state install ok installed, observed not present"
  fi
  IFS=$'\t' read -r observed_package_name observed_architecture \
    observed_package_error observed_package_state observed_version \
    <<<"$observed_record"
  [[ "$observed_package_name" == "$package_name" ]] \
    || fail "${package_name}: expected package ${package_name}, observed ${observed_package_name}"
  [[ "$observed_architecture" == "$native_architecture" ]] \
    || fail "${package_name}: expected architecture ${native_architecture}, observed ${observed_architecture}"
  [[ "$observed_package_error" == "ok" \
      && "$observed_package_state" == "installed" ]] \
    || {
      observed_status="$(
        /usr/bin/dpkg-query --admindir="$dpkg_admindir" \
          -W -f='${Status}' "$qualified_package_name" 2>/dev/null
      )" || observed_status="$observed_package_state"
      fail "${package_name}: expected state install ok installed, observed ${observed_status}"
    }
  [[ "$observed_version" == "$expected_version" ]] \
    || fail "${package_name}: expected ${expected_version}, observed ${observed_version}"
done

printf 'Manager runtime packages match the repository pin.\n'
