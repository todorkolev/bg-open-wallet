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

# Canon fixes Docker Engine 29.6.2; the repository-owned pin records the rest
# of the manager runtime closure. Install all five Debian packages before the
# Docker-in-Docker Feature runs, then let that Feature retain ownership of the
# privileged DinD lifecycle and persistent volumes. Its Buildx downloader is
# disabled in devcontainer.json because it always resolves the newest GitHub
# release and would overwrite this exact package with an unpinned binary.
COPY manager-runtime.pref /usr/local/share/bgow-manager-runtime.pref
COPY devcontainer.json /usr/local/share/bgow-devcontainer.json
COPY scripts/manager_runtime_pin.py \
     /usr/local/bin/bgow-manager-runtime-pin
COPY scripts/install-manager-runtime.sh \
     /usr/local/bin/install-bgow-manager-runtime
COPY scripts/verify-manager-runtime-packages.sh \
     /usr/local/bin/verify-bgow-manager-runtime-packages
RUN /usr/local/bin/install-bgow-manager-runtime \
      /usr/local/share/bgow-manager-runtime.pref \
      /usr/local/bin/bgow-manager-runtime-pin \
      /usr/local/share/bgow-devcontainer.json
RUN /usr/local/bin/verify-bgow-manager-runtime-packages \
      /usr/local/share/bgow-manager-runtime.pref \
      /usr/local/bin/bgow-manager-runtime-pin

# `devcontainer.json` keeps the agent CLI state on named volumes. Docker creates
# an empty named volume root-owned unless its mount point already exists in the
# image, in which case the volume inherits that directory's ownership and mode.
# Pre-creating both mount points under the non-root remote user is therefore the
# only reason `~/.claude` and `~/.codex` stay writable after the first
# `devcontainer up`. No credential file is baked in.
RUN install -d -o vscode -g vscode -m 0700 \
      /home/vscode/.claude \
      /home/vscode/.codex

# Docker seeds a named volume from its mount point in the image only while that
# volume is still empty, so these files are first-run defaults and are never
# re-applied afterwards: once a volume exists, the developer's own edits win.
# They carry execution posture and effort only, no credential and no model or
# personal preference. A container started without existing volumes therefore
# comes up non-interactive instead of prompting for every action.
COPY --chown=vscode:vscode claude-settings.default.json \
      /home/vscode/.claude/settings.json
COPY --chown=vscode:vscode codex-config.default.toml \
      /home/vscode/.codex/config.toml

# COPY preserves the mode of the build-context file, which depends on the umask
# of whoever checked the repository out, and Git tracks only the executable bit.
# Set it explicitly so the seeded files are identical from any checkout.
RUN chmod 0600 \
      /home/vscode/.claude/settings.json \
      /home/vscode/.codex/config.toml
