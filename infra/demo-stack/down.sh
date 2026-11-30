#!/usr/bin/env bash
set -euo pipefail
cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")"
source ./lock.sh
if [[ ! -f .runtime/compose.env ]]; then
  exit 0
fi
read_run_id
owner_status=0
current_owner=$(owner) || owner_status=$?
if [[ $owner_status -ne 0 && $owner_status -ne 2 ]]; then
  printf '%s\n' 'Unable to inspect demo project ownership on the selected Docker daemon.' >&2
  exit "$owner_status"
fi
if [[ -f .runtime/tearing-down && $owner_status -eq 2 ]]; then
  rm -rf -- .runtime
  exit 0
fi
if [[ $owner_status -ne 0 || "$current_owner" != "$checkout_id $BGOW_RUN_ID" ]]; then
  printf '%s\n' 'This checkout does not own the demo project on the selected Docker daemon.' >&2
  exit 1
fi
touch .runtime/tearing-down
"${compose[@]}" down -v --remove-orphans
docker container rm "$owner_container" >/dev/null
rm -rf -- .runtime
