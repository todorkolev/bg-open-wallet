#!/usr/bin/env bash
set -euo pipefail

readonly expected_lock_sha256="cf9cd23d75db8bf987655efc51c68e510e3a5d8cf79ac1ca948fb386a71b3bd6"
readonly required_targets="bootstrap format-check lint unit-test contract-test integration-test security-test sbom provenance verify"
readonly target="${1:-}"

fail() {
  printf >&2 'build workload error: %s\n' "$1"
  exit 1
}

case " $required_targets " in
  *" $target "*) ;;
  *) fail "unknown target '$target'" ;;
esac

[[ ! -e /var/run/docker.sock ]] || fail "candidate workload received /var/run/docker.sock"
[[ ! -e /run/docker.sock ]] || fail "candidate workload received /run/docker.sock"
[[ -r /workspace/scripts/build/toolchains.lock.json ]] || fail "workspace toolchain lock is missing"

workspace_lock_sha256="$(sha256sum /workspace/scripts/build/toolchains.lock.json | awk '{print $1}')"
image_lock_sha256="$(sha256sum /opt/bgow/toolchains.lock.json | awk '{print $1}')"
[[ "$workspace_lock_sha256" == "$image_lock_sha256" ]] || fail "workspace and image locks differ"
[[ "$workspace_lock_sha256" == "$expected_lock_sha256" ]] || fail "unexpected toolchain lock digest"

[[ "$(gradle --version | awk '/^Gradle / {print $2; exit}')" == "9.5.0" ]] || fail "Gradle 9.5.0 is required"
[[ "$(java -XshowSettings:properties -version 2>&1 | awk -F'= ' '/^[[:space:]]*java.runtime.version = / {print $2; exit}')" == "25.0.3+9-LTS" ]] || fail "Temurin JDK 25.0.3+9-LTS is required"
[[ "$(java -XshowSettings:properties -version 2>&1 | awk -F'= ' '/^[[:space:]]*java.vendor = / {print $2; exit}')" == "Eclipse Adoptium" ]] || fail "Eclipse Adoptium JDK vendor is required"
[[ "$(node --version)" == "v24.18.0" ]] || fail "Node.js v24.18.0 is required"
[[ "$(npm --version)" == "11.16.0" ]] || fail "npm 11.16.0 is required"
[[ "$(go version | awk '{print $3}')" == "go1.26.4" ]] || fail "Go 1.26.4 is required"
[[ "$(command -v gradle)" == "/opt/gradle/bin/gradle" ]] || fail "unexpected Gradle executable"
[[ "$(command -v java)" == "/opt/java/openjdk/bin/java" ]] || fail "unexpected Java executable"
[[ "$(command -v node)" == "/usr/local/bin/node" ]] || fail "unexpected Node executable"
[[ "$(command -v npm)" == "/usr/local/bin/npm" ]] || fail "unexpected npm executable"
[[ "$(command -v go)" == "/usr/local/go/bin/go" ]] || fail "unexpected Go executable"
node /workspace/scripts/build/verify-image-licenses.mjs /opt/bgow/toolchains.lock.json

readonly work_root="/tmp/bgow-source"
mkdir -p "$work_root/scripts/build"
cp /workspace/settings.gradle.kts /workspace/build.gradle.kts /workspace/gradle.properties "$work_root/"
cp /workspace/package.json /workspace/package-lock.json /workspace/go.work "$work_root/"
if [[ -f /workspace/go.work.sum ]]; then cp /workspace/go.work.sum "$work_root/"; fi
cp -R /workspace/gradle /workspace/build-logic "$work_root/"
cp /workspace/scripts/build/node-check.mjs /workspace/scripts/build/toolchains.lock.json "$work_root/scripts/build/"
cp /workspace/scripts/build/workload-isolation-probe.mjs "$work_root/scripts/build/"
cp /workspace/scripts/build/verify-image-licenses.mjs "$work_root/scripts/build/"

mkdir -p /cache/markers
if [[ -f "/cache/markers/$target" ]]; then
  printf 'cache_state=warm target=%s\n' "$target"
else
  printf 'cache_state=cold target=%s\n' "$target"
  printf '%s\n' "$target" > "/cache/markers/$target"
fi

run_gradle() {
  (cd "$work_root" && gradle --console=plain --dependency-verification=strict --no-daemon --offline --project-cache-dir /cache/gradle-project "$@")
}
run_npm_ci() { (cd "$work_root" && npm ci --ignore-scripts --include-workspace-root); }
run_npm_script() { (cd "$work_root" && npm run "$1"); }
run_go() { (cd "$work_root/build-logic/go-foundation" && GOTMPDIR=/work "$@"); }


# The G2 semantic lab runs headlessly here, against exactly the committed bytes
# under the read-only /workspace mount. It is NOT copied into the work root: the
# entrypoint copies a fixed file list and deliberately excludes packages/, which
# is about 65 MB per invocation against a 1 GiB tmpfs, and the lab needs no
# write access to its inputs. Each runner refuses on missing or digest-corrupt
# input and exits non-zero, and `set -e` turns that into a failed target.
run_semantic_lab() {
  local lab=/workspace/packages/testkit/onboarding
  [[ -r "$lab/oracle/result/run-result.mjs" ]] || fail "semantic lab is missing from the workspace"
  # Result first: it verifies every committed input against the digest G1
  # published with it and refuses before any other runner reads them.
  node "$lab/oracle/result/run-result.mjs" /workspace
  node "$lab/oracle/routes/run-routes.mjs" /workspace
  node "$lab/oracle/sweeps/run-sweeps.mjs" /workspace
  node "$lab/scenarios/run-scenarios.mjs" /workspace
}

case "$target" in
  bootstrap)
    run_gradle tasks
    run_npm_ci
    run_go go list ./...
    ;;
  format-check)
    run_gradle foundationFormatCheck
    run_npm_ci
    run_npm_script format:check
    unformatted="$(gofmt -l "$work_root/build-logic/go-foundation")"
    [[ -z "$unformatted" ]] || fail "gofmt required for: $unformatted"
    ;;
  lint)
    run_gradle foundationLint
    run_npm_ci
    run_npm_script lint
    run_go go vet ./...
    ;;
  unit-test)
    run_gradle foundationUnitTest
    run_npm_ci
    run_npm_script test:unit
    run_go go test -count=1 ./...
    ;;
  contract-test)
    run_gradle foundationContractTest
    run_npm_ci
    run_npm_script test:contract
    run_semantic_lab
    BGOW_MANAGER_SECRET=must-not-cross-workload-boundary \
      env -i PATH="$PATH" HOME=/tmp/bgow-home LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=UTC \
      node "$work_root/scripts/build/workload-isolation-probe.mjs"
    ;;
  integration-test)
    run_gradle foundationIntegrationTest
    run_npm_ci
    run_npm_script test:integration
    ;;
  security-test)
    run_gradle foundationSecurityTest
    run_npm_ci
    run_npm_script test:security
    ;;
  sbom|provenance)
    run_gradle foundationLint
    run_npm_ci
    run_go go list ./...
    ;;
  verify)
    run_gradle check
    run_npm_ci
    run_npm_script format:check
    run_npm_script lint
    run_npm_script test:unit
    run_npm_script test:contract
    run_npm_script test:integration
    run_npm_script test:security
    run_semantic_lab
    BGOW_MANAGER_SECRET=must-not-cross-workload-boundary \
      env -i PATH="$PATH" HOME=/tmp/bgow-home LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=UTC \
      node "$work_root/scripts/build/workload-isolation-probe.mjs"
    unformatted="$(gofmt -l "$work_root/build-logic/go-foundation")"
    [[ -z "$unformatted" ]] || fail "gofmt required for: $unformatted"
    run_go go vet ./...
    run_go go test -count=1 ./...
    ;;
esac
