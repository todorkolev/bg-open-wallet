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
# as an executable file before privileged work so an absent tool fails closed by
# name. The sourced os-release is data-only, and the Python pin parser uses only
# the standard library and starts no child processes; mkdir, sed, awk and grep
# are not part of this installation/verification command graph. PATH is fixed
# for child tools.
readonly PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
export PATH

readonly pin_path="${1:-/usr/local/share/bgow-manager-runtime.pref}"
readonly pin_tool="${2:-/usr/local/bin/bgow-manager-runtime-pin}"
readonly devcontainer_config="${3:-/usr/local/share/bgow-devcontainer.json}"

fail() {
  printf >&2 'manager runtime install error: %s\n' "$1"
  exit 1
}

required_tools=(
  'apt-get:/usr/bin/apt-get'
  'apt-mark:/usr/bin/apt-mark'
  'chmod:/usr/bin/chmod'
  'curl:/usr/bin/curl'
  'dpkg:/usr/bin/dpkg'
  'dpkg-query:/usr/bin/dpkg-query'
  'find:/usr/bin/find'
  'id:/usr/bin/id'
  'install:/usr/bin/install'
  'python3:/usr/bin/python3'
)
for required_tool in "${required_tools[@]}"; do
  required_name="${required_tool%%:*}"
  required_path="${required_tool#*:}"
  [[ -f "$required_path" && -x "$required_path" ]] \
    || fail "missing command: $required_name"
done

[[ "$(/usr/bin/id -u)" -eq 0 ]] || fail "installation must run as root"
[[ -f "$pin_path" && ! -L "$pin_path" ]] \
  || fail "missing or non-regular pin: $pin_path"
[[ -f "$pin_tool" && ! -L "$pin_tool" ]] \
  || fail "missing or non-regular pin parser: $pin_tool"
[[ -f "$devcontainer_config" && ! -L "$devcontainer_config" ]] \
  || fail "missing or non-regular devcontainer config: $devcontainer_config"

# shellcheck disable=SC1091
. /etc/os-release
[[ "${ID:-}" == "debian" && "${VERSION_CODENAME:-}" == "bookworm" ]] \
  || fail "the devcontainer runtime installer supports Debian 12 bookworm only"

/usr/bin/python3 -B "$pin_tool" validate "$pin_path" \
  --devcontainer "$devcontainer_config"
package_output="$(/usr/bin/python3 -B "$pin_tool" package-values "$pin_path" Debian)" \
  || exit 1
readonly package_output
mapfile -t package_versions <<<"$package_output"
((${#package_versions[@]} == 4)) \
  || fail "pin parser returned ${#package_versions[@]} package values instead of 4"
readonly docker_package_version="${package_versions[0]}"
readonly containerd_package_version="${package_versions[1]}"
readonly buildx_package_version="${package_versions[2]}"
readonly compose_package_version="${package_versions[3]}"
native_architecture="$(/usr/bin/dpkg --print-architecture)" || exit 1
readonly native_architecture
[[ -n "$native_architecture" ]] || fail "dpkg returned an empty native architecture"

# APT consumes the same reviewed pin that the parser validated. Keeping the
# native preference file, rather than generating a second copy, lets APT itself
# enforce the exact Debian coordinates during the image build.
/usr/bin/install -m 0644 "$pin_path" /etc/apt/preferences.d/bgow-manager-runtime.pref

export DEBIAN_FRONTEND=noninteractive
/usr/bin/apt-get update
/usr/bin/apt-get install --yes --no-install-recommends ca-certificates curl
/usr/bin/install -m 0755 -d /etc/apt/keyrings
/usr/bin/curl --fail --location --proto '=https' --tlsv1.2 \
  https://download.docker.com/linux/debian/gpg \
  --output /etc/apt/keyrings/docker.asc
/usr/bin/chmod 0444 /etc/apt/keyrings/docker.asc
printf '%s\n' \
  "deb [arch=${native_architecture} signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian bookworm stable" \
  > /etc/apt/sources.list.d/docker.list
/usr/bin/apt-get update
/usr/bin/apt-get install --yes --no-install-recommends --allow-downgrades \
  "docker-ce=${docker_package_version}" \
  "docker-ce-cli=${docker_package_version}" \
  "containerd.io=${containerd_package_version}" \
  "docker-buildx-plugin=${buildx_package_version}" \
  "docker-compose-plugin=${compose_package_version}"

packages=(
  "docker-ce:${docker_package_version}"
  "docker-ce-cli:${docker_package_version}"
  "containerd.io:${containerd_package_version}"
  "docker-buildx-plugin:${buildx_package_version}"
  "docker-compose-plugin:${compose_package_version}"
)
# The installed identity is exactly Package, Architecture, install state and
# Version. Package is the unqualified binary name because Architecture is
# compared separately; binary:Package is deliberately not used because dpkg
# conditionally adds a qualifier. Install state means db:Status-Eflag=ok plus
# db:Status-Status=installed. db:Status-Want is administrative intent (install
# or the hold applied below), not installed identity. Source, description and
# maintainer metadata likewise do not identify this closure.
for package_record in "${packages[@]}"; do
  package_name="${package_record%%:*}"
  expected_version="${package_record#*:}"
  qualified_package_name="${package_name}:${native_architecture}"
  if ! observed_record="$(
    /usr/bin/dpkg-query -W \
      -f='${Package}\t${Architecture}\t${db:Status-Eflag}\t${db:Status-Status}\t${Version}' \
      "$qualified_package_name" 2>/dev/null
  )"; then
    observed_record="$(
      /usr/bin/dpkg-query -W \
        -f='${Package}\t${Architecture}\t${db:Status-Eflag}\t${db:Status-Status}\t${Version}' \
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
        /usr/bin/dpkg-query -W -f='${Status}' "$qualified_package_name" 2>/dev/null
      )" || observed_status="$observed_package_state"
      fail "${package_name}: expected state install ok installed, observed ${observed_status}"
    }
  [[ "$observed_version" == "$expected_version" ]] \
    || fail "${package_name}: expected ${expected_version}, observed ${observed_version}"
done

# Later Feature layers still use apt for supporting packages. Holds make the
# exact closure survive those operations; the repository pin remains the
# reviewed mechanism for intentional upgrades.
/usr/bin/apt-mark hold \
  docker-ce \
  docker-ce-cli \
  containerd.io \
  docker-buildx-plugin \
  docker-compose-plugin
/usr/bin/find /var/lib/apt/lists -mindepth 1 -delete
