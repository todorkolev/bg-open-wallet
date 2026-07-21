#!/usr/bin/env bash
set -euo pipefail

readonly timeout_seconds="${DOCKER_READY_TIMEOUT_SECONDS:-60}"
readonly deadline=$((SECONDS + timeout_seconds))

until docker info >/dev/null 2>&1; do
  if ((SECONDS >= deadline)); then
    printf >&2 'Docker daemon did not become ready within %ss.\n' \
      "$timeout_seconds"

    if [[ -r /tmp/dockerd.log ]]; then
      tail -n 100 /tmp/dockerd.log >&2
    fi

    exit 1
  fi

  sleep 1
done

