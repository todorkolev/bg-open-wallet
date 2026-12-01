# Hold the shared host lock for lifecycle commands. The stopped owner container
# reserves the fixed Compose project on the selected daemon for the whole run.
umask 077
lock_dir="${XDG_RUNTIME_DIR:-$HOME/.cache}/bgow-demo-stack"
mkdir -m 0700 -p -- "$lock_dir"
[[ -d $lock_dir && ! -L $lock_dir && -O $lock_dir ]]
chmod 0700 -- "$lock_dir"
lock_path="$lock_dir/demo-stack.lock"
if [[ ! -e $lock_path ]]; then
  lock_candidate=$(mktemp "$lock_dir/demo-stack.lock.XXXXXX")
  chmod 0600 -- "$lock_candidate"
  ln -T -- "$lock_candidate" "$lock_path" 2>/dev/null || true
  rm -f -- "$lock_candidate"
fi
[[ -f $lock_path && ! -L $lock_path && -O $lock_path ]]
exec 9<"$lock_path"
flock 9

project=bgow-demo-stack
owner_container=$project-owner
checkout_id=$(printf '%s' "$PWD" | sha256sum | cut -d ' ' -f 1)
compose=(docker compose --project-name "$project" -f runtime.demo.yml --env-file .runtime/compose.env)
owner() {
  local out err status=0
  err=$(mktemp)
  if out=$(docker container inspect --format '{{index .Config.Labels "bgow.demo.checkout"}} {{index .Config.Labels "bgow.demo.run"}}' "$owner_container" 2>"$err"); then
    rm -f -- "$err"
    printf '%s\n' "$out"
    return 0
  else
    status=$?
    if grep -qi 'No such container\|No such object' "$err"; then
      rm -f -- "$err"
      return 2
    fi
    cat "$err" >&2
    rm -f -- "$err"
    return "$status"
  fi
}
read_run_id() {
  BGOW_RUN_ID=$(sed -n 's/^BGOW_RUN_ID=//p' .runtime/compose.env)
  [[ $BGOW_RUN_ID =~ ^[A-Za-z0-9_-]{22}$ ]]
  export BGOW_RUN_ID
}
