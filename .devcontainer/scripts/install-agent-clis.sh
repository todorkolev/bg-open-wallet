#!/usr/bin/env bash
set -euo pipefail

readonly claude_code_version="2.1.218"
readonly codex_cli_version="0.145.0"

npm install -g "@anthropic-ai/claude-code@${claude_code_version}"
npm install -g "@openai/codex@${codex_cli_version}"
