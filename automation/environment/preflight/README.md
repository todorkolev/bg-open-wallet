# Provider preflight

[Environment index](../README.md)

Before selecting a runtime or creating a non-supervised run, measure and record:

- exact container image digest, kernel/architecture, UID/GID, capabilities and
  mounts;
- persistent-volume survival across container recreation and remote-Git-only
  reconstruction;
- native/container automatic relaunch and OS-held single-manager lock;
- CPU, memory, PID, disk/inode and wall-time enforcement;
- approved model/Git/package endpoints, credentials, retention and kill switch;
- pinned client/toolchains and clean-worktree execution;
- if Claude is selected, Claude Code `>=2.1.203` and successful resolution of
  every `.claude/skills/*` symlink; an older client blocks selection or requires
  a separately specified generated-copy adapter;
- worker/manager kill, stale-result and candidate-recovery drills.

Copy the capability example only when replacing every `NOT_ASSESSED` value with
measured evidence. A failed required control lowers the maximum autonomy level
or blocks activation.
