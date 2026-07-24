FROM mcr.microsoft.com/devcontainers/python:2-3.13-bookworm@sha256:aae1ce44a694c591a6a4c3b8979aa8bf53b03f24ff319479fbca61bd91cf3192

# The pinned base image ships an apt source for https://dl.yarnpkg.com/debian
# whose bundled signing key no longer verifies that repository's current
# InRelease. Every later `apt-get update` then fails with
# `E: The repository ... is not signed`, so both Features abort at exit 100.
# The repository is not part of the toolchain contract: this project uses npm
# and the Node.js Feature pins npmVersion=none and pnpmVersion=none.
RUN rm -f /etc/apt/sources.list.d/yarn.list \
 && apt-get update \
 && rm -rf /var/lib/apt/lists/*

# `devcontainer.json` keeps the agent CLI state on named volumes. Docker creates
# an empty named volume root-owned unless its mount point already exists in the
# image, in which case the volume inherits that directory's ownership and mode.
# Pre-creating both mount points under the non-root remote user is therefore the
# only reason `~/.claude` and `~/.codex` stay writable after the first
# `devcontainer up`. No credential file is baked in; these are empty directories.
RUN install -d -o vscode -g vscode -m 0700 \
      /home/vscode/.claude \
      /home/vscode/.codex

