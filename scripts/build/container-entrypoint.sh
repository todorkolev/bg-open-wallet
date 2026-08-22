#!/usr/bin/env bash
set -euo pipefail

readonly expected_lock_sha256="cf9cd23d75db8bf987655efc51c68e510e3a5d8cf79ac1ca948fb386a71b3bd6"
readonly dependency_verification_mode="strict"
readonly required_targets="bootstrap dependency-probe format-check lint unit-test contract-test integration-test security-test sbom provenance verify"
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

readonly work_root="/work/bgow-source"
mkdir -p "$work_root/scripts/build"
cp /workspace/settings.gradle.kts /workspace/build.gradle.kts /workspace/gradle.properties "$work_root/"
cp /workspace/package.json /workspace/package-lock.json /workspace/go.work "$work_root/"
if [[ -f /workspace/go.work.sum ]]; then cp /workspace/go.work.sum "$work_root/"; fi
cp -R /workspace/gradle /workspace/build-logic "$work_root/"
cp /workspace/scripts/build/node-check.mjs /workspace/scripts/build/toolchains.lock.json "$work_root/scripts/build/"
cp /workspace/scripts/build/provision_dependencies.py "$work_root/scripts/build/"
cp /workspace/scripts/build/workload-isolation-probe.mjs "$work_root/scripts/build/"
cp /workspace/scripts/build/verify-image-licenses.mjs "$work_root/scripts/build/"

# Stage every Go workspace service owned by this release-transparency slice.
# build-logic is already copied above and keeps its existing writable location.
mkdir -p "$work_root/services"
cp -R /workspace/services/transparency-service /workspace/services/witness-service "$work_root/services/"

# The separately provisioned volume is intentionally mutable outside this
# sealed run, so its contents cannot be trusted by construction. Verify the
# complete mounted tree against the repository-pinned manifest before Gradle
# can resolve any coordinate from it. An absent volume remains valid for
# targets whose modules declare no external coordinate.
if [[ -e /dependencies/maven ]]; then
  case "$dependency_verification_mode" in
    strict)
      python3 -B "$work_root/scripts/build/provision_dependencies.py" verify \
        --catalog "$work_root/gradle/libs.versions.toml" \
        --metadata "$work_root/gradle/verification-metadata.xml" \
        --repository /dependencies/maven
      ;;
    off) ;;
    *) fail "unsupported dependency verification mode: $dependency_verification_mode" ;;
  esac
fi

stage_gradle_projects() {
  local settings_file="/workspace/settings.gradle.kts"
  local include_count project_count project_name module_path source_project writable_project
  local source_entry destination
  local -a included_projects registered_projects project_names module_paths
  local -A included=() registered_names=() registered_paths=()

  mapfile -t included_projects < <(
    sed -nE 's/^[[:space:]]*include\("(:[^"]+)"\)[[:space:]]*$/\1/p' "$settings_file"
  )
  mapfile -t registered_projects < <(
    sed -nE 's/^[[:space:]]*project\("(:[^"]+)"\)\.projectDir[[:space:]]*=[[:space:]]*file\("([^"]+)"\)[[:space:]]*$/\1\t\2/p' "$settings_file"
  )
  include_count="$(grep -Ec '^[[:space:]]*include\("' "$settings_file" || true)"
  project_count="$(grep -Ec '^[[:space:]]*project\("[^"]+"\)\.projectDir' "$settings_file" || true)"
  [[ "${#included_projects[@]}" -eq "$include_count" ]] \
    || fail "settings include declarations must use one plain include per line"
  [[ "${#registered_projects[@]}" -eq "$project_count" ]] \
    || fail "settings project directories must use plain relative file declarations"
  [[ "${#included_projects[@]}" -eq "${#registered_projects[@]}" ]] \
    || fail "every included Gradle project must declare one project directory"

  for project_name in "${included_projects[@]}"; do
    [[ "$project_name" =~ ^:[A-Za-z0-9._-]+(:[A-Za-z0-9._-]+)*$ ]] \
      || fail "unsafe Gradle project name: $project_name"
    [[ -z "${included[$project_name]:-}" ]] || fail "duplicate included Gradle project: $project_name"
    included["$project_name"]=1
  done

  for registered_project in "${registered_projects[@]}"; do
    IFS=$'\t' read -r project_name module_path <<< "$registered_project"
    [[ -n "${included[$project_name]:-}" ]] \
      || fail "Gradle project directory has no matching include: $project_name"
    [[ -z "${registered_names[$project_name]:-}" ]] \
      || fail "duplicate Gradle project directory declaration: $project_name"
    [[ "$module_path" =~ ^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$ ]] \
      || fail "Gradle project directory must be a safe relative module path: $module_path"
    [[ -z "${registered_paths[$module_path]:-}" ]] \
      || fail "duplicate Gradle project directory path: $module_path"
    source_project="/workspace/$module_path"
    [[ -d "$source_project" && ! -L "$source_project" ]] \
      || fail "Gradle project source directory is missing or indirect: $module_path"
    [[ -r "$source_project/build.gradle.kts" ]] \
      || fail "Gradle project build file is missing: $module_path/build.gradle.kts"
    registered_names["$project_name"]=1
    registered_paths["$module_path"]=1
    project_names+=("$project_name")
    module_paths+=("$module_path")
  done

  # Create every root before adding links so nested modules keep distinct,
  # writable Gradle project directories.
  for module_path in "${module_paths[@]}"; do
    mkdir -p "$work_root/$module_path"
  done
  for module_path in "${module_paths[@]}"; do
    source_project="/workspace/$module_path"
    writable_project="$work_root/$module_path"
    while IFS= read -r -d '' source_entry; do
      destination="$writable_project/${source_entry##*/}"
      if [[ -e "$destination" || -L "$destination" ]]; then
        [[ -d "$destination" && ! -L "$destination" ]] \
          || fail "Gradle project mirror collision: ${destination#"$work_root/"}"
        continue
      fi
      ln -s "$source_entry" "$destination"
    done < <(find "$source_project" -mindepth 1 -maxdepth 1 -print0)
    [[ -w "$writable_project" ]] || fail "Gradle project directory is not writable: $module_path"
    [[ -r "$writable_project/build.gradle.kts" ]] \
      || fail "Gradle project mirror lacks its build file: $module_path"
  done
}

stage_gradle_projects

mkdir -p /cache/markers
if [[ -f "/cache/markers/$target" ]]; then
  printf 'cache_state=warm target=%s\n' "$target"
else
  printf 'cache_state=cold target=%s\n' "$target"
  printf '%s\n' "$target" > "/cache/markers/$target"
fi

run_gradle() {
  (cd "$work_root" && GRADLE_USER_HOME=/work/gradle-user-home gradle --console=plain "--dependency-verification=$dependency_verification_mode" --no-daemon --offline --project-cache-dir /work/gradle-project "$@")
}
run_npm_ci() { (cd "$work_root" && npm ci --ignore-scripts --include-workspace-root); }
run_npm_script() { (cd "$work_root" && npm run "$1"); }
run_go() { (cd "$work_root/build-logic/go-foundation" && GOTMPDIR=/work "$@"); }
run_go_workspace_command() { (cd "$work_root" && GOTMPDIR=/work "$@"); }
go_module_dirs() {
  local module_dir
  while IFS= read -r module_dir; do
    [[ "$module_dir" == "$work_root/"* ]] || fail "Go workspace module escaped the staged source root: $module_dir"
    printf './%s\n' "${module_dir#"$work_root/"}"
  done < <(run_go_workspace_command go list -m -f '{{if .Main}}{{.Dir}}{{end}}' all)
}
go_module_patterns() {
  local module_dir
  while IFS= read -r module_dir; do
    printf '%s/...\n' "$module_dir"
  done < <(go_module_dirs)
}
run_go_workspace() {
  local -a patterns
  mapfile -t patterns < <(go_module_patterns)
  [[ "${#patterns[@]}" -gt 0 ]] || fail "Go workspace contains no modules"
  printf 'go_workspace_modules=%s\n' "${patterns[*]}"
  run_go_workspace_command "$@" "${patterns[@]}"
}
check_go_format() {
  local unformatted
  local -a module_dirs
  mapfile -t module_dirs < <(go_module_dirs)
  [[ "${#module_dirs[@]}" -gt 0 ]] || fail "Go workspace contains no modules"
  printf 'go_format_modules=%s\n' "${module_dirs[*]}"
  unformatted="$(run_go_workspace_command gofmt -l "${module_dirs[@]}")"
  [[ -z "$unformatted" ]] || fail "gofmt required for: $unformatted"
}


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
  dependency-probe)
    run_gradle --init-script /workspace/scripts/build/dependency-probe.init.gradle bgowDependencyProbe
    ;;
  bootstrap)
    run_gradle tasks
    run_npm_ci
    run_go_workspace go list
    ;;
  format-check)
    run_gradle foundationFormatCheck
    run_npm_ci
    run_npm_script format:check
    check_go_format
    ;;
  lint)
    run_gradle foundationLint
    run_npm_ci
    run_npm_script lint
    run_go_workspace go vet
    ;;
  unit-test)
    run_gradle foundationUnitTest
    run_npm_ci
    run_npm_script test:unit
    run_go_workspace go test -count=1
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
    run_go_workspace go list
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
    check_go_format
    run_go_workspace go vet
    run_go_workspace go test -count=1
    ;;
esac
