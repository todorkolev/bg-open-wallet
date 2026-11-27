#!/usr/bin/env bash
set -euo pipefail
cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")"
source ./lock.sh
if [[ ! -f .runtime/compose.env ]]; then
  rm -rf -- .runtime
  exit 0
fi
compose=(docker compose -f runtime.demo.yml --env-file .runtime/compose.env)
# Stop the verifier and expiry worker, then remove their shared tmpfs volume.
"${compose[@]}" down -v --remove-orphans
rm -rf -- .runtime
