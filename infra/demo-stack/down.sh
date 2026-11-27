#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
compose=(docker compose -f docker-compose.yml)
if [[ -f .runtime/compose.env ]]; then
  compose+=(--env-file .runtime/compose.env)
fi
"${compose[@]}" down -v --remove-orphans
rm -rf -- .runtime
