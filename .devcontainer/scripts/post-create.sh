#!/usr/bin/env bash
set -euo pipefail

make install-dev
bash .devcontainer/scripts/install-agent-clis.sh
