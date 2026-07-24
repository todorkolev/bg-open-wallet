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

