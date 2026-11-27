# Both lifecycle scripts use the physical stack directory as the lock identity.
# Keep the file after shutdown so a competing caller always locks the same inode.
umask 077
stack_lock=$(printf '%s' "$PWD" | sha256sum)
exec 9>>"/tmp/bgow-demo-stack-${stack_lock%% *}.lock"
flock -n 9 || { printf '%s\n' 'A demo stack lifecycle operation is already in progress.' >&2; exit 1; }
