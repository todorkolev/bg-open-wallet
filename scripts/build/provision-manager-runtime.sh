#!/usr/bin/env bash
set -euo pipefail

readonly script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

if "$script_dir/check-manager-runtime.sh" >/dev/null 2>&1; then
  "$script_dir/check-manager-runtime.sh"
  exit 0
fi

[[ "$(id -u)" -eq 0 ]] || {
  printf >&2 'manager runtime provisioning must run as root\n'
  exit 1
}
command -v apt-get >/dev/null 2>&1 || {
  printf >&2 'locked provisioning supports the GitHub ubuntu-24.04 runner only\n'
  exit 1
}

install -m 0755 -d /etc/apt/keyrings
curl --fail --location --proto '=https' --tlsv1.2 \
  https://download.docker.com/linux/ubuntu/gpg \
  --output /etc/apt/keyrings/docker.asc
chmod 0444 /etc/apt/keyrings/docker.asc
printf '%s\n' \
  'deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable' \
  > /etc/apt/sources.list.d/docker.list
apt-get update
apt-get install --yes --no-install-recommends \
  'docker-ce=5:29.6.2-1~ubuntu.24.04~noble' \
  'docker-ce-cli=5:29.6.2-1~ubuntu.24.04~noble' \
  'containerd.io=2.2.6-1~ubuntu.24.04~noble' \
  'docker-buildx-plugin=0.35.0-1~ubuntu.24.04~noble' \
  'docker-compose-plugin=5.3.1-1~ubuntu.24.04~noble'
systemctl restart docker
"$script_dir/check-manager-runtime.sh"
