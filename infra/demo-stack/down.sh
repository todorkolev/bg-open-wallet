#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
compose=(docker compose -f docker-compose.yml)
if [[ -f .runtime/compose.env ]]; then
  compose+=(--env-file .runtime/compose.env)
fi
# Stop the verifier and expiry worker, then remove their shared tmpfs volume.
"${compose[@]}" down -v --remove-orphans
rm -rf -- .runtime
