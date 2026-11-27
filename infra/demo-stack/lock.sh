# Hold the shared host lock for lifecycle commands. The stopped owner container
# reserves the fixed Compose project on the selected daemon for the whole run.
umask 077
lock_path=/tmp/bgow-demo-stack.lock
if [[ ! -e $lock_path ]]; then
  lock_candidate=$(mktemp /tmp/bgow-demo-stack.lock.XXXXXX)
  chmod 0644 "$lock_candidate"
  ln -T -- "$lock_candidate" "$lock_path" 2>/dev/null || true
  rm -- "$lock_candidate"
fi
[[ -f $lock_path && ! -L $lock_path ]]
exec 9<"$lock_path"
flock 9

project=bgow-demo-stack
owner_container=$project-owner
checkout_id=$(printf '%s' "$PWD" | sha256sum | cut -d ' ' -f 1)
compose=(docker compose --project-name "$project" -f runtime.demo.yml --env-file .runtime/compose.env)
owner() {
  docker container inspect --format '{{index .Config.Labels "bgow.demo.checkout"}} {{index .Config.Labels "bgow.demo.run"}}' "$owner_container" 2>/dev/null
}
read_run_id() {
  BGOW_RUN_ID=$(sed -n 's/^BGOW_RUN_ID=//p' .runtime/compose.env)
  [[ $BGOW_RUN_ID =~ ^[A-Za-z0-9_-]{22}$ ]]
  export BGOW_RUN_ID
}
