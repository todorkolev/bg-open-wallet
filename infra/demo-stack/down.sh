#!/usr/bin/env bash
set -euo pipefail
cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")"
source ./lock.sh
if [[ ! -f .runtime/compose.env ]]; then
  exit 0
fi
read_run_id
if [[ $(owner || true) != "$checkout_id $BGOW_RUN_ID" ]]; then
  printf '%s\n' 'This checkout does not own the demo project on the selected Docker daemon.' >&2
  exit 1
fi
"${compose[@]}" down -v --remove-orphans
docker container rm "$owner_container" >/dev/null
rm -rf -- .runtime
