#!/usr/bin/env bash
set -euo pipefail

readonly expected_lock_sha256="00f5e1697e9f4b331650fdbe3d2be57776826c140e916b059aebb92b8cdbb1d9"
readonly dependency_verification_mode="strict"
readonly required_targets="bootstrap dependency-probe web-dependency-probe npm-additivity-probe format-check lint unit-test contract-test integration-test security-test sbom provenance verify"
readonly target="${1:-}"
readonly keycloak_jdk21="/toolchains/keycloak-jdk21"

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
# The read-only workspace cannot say which of its files are tracked: in a linked
# worktree .git is a file pointing outside the bind. The runner derives that
# inventory and supplies it here, so an oracle over a tracked corpus fails
# closed instead of falling back to a physical directory scan.
[[ -r /workspace-tracked-paths && -s /workspace-tracked-paths ]] \
  || fail "workspace tracked path inventory is missing"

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
[[ "$(swift --version | awk 'NR == 1 {print $3}')" == "6.2.4" ]] || fail "Swift 6.2.4 is required"
[[ "$(command -v gradle)" == "/opt/gradle/bin/gradle" ]] || fail "unexpected Gradle executable"
[[ "$(command -v java)" == "/opt/java/openjdk/bin/java" ]] || fail "unexpected Java executable"
[[ "$(command -v node)" == "/usr/local/bin/node" ]] || fail "unexpected Node executable"
[[ "$(command -v npm)" == "/usr/local/bin/npm" ]] || fail "unexpected npm executable"
[[ "$(command -v go)" == "/usr/local/go/bin/go" ]] || fail "unexpected Go executable"
[[ "$(command -v swift)" == "/usr/bin/swift" ]] || fail "unexpected Swift executable"
python3 -B /workspace/scripts/build/android_toolchain.py jdk21 --jdk "$keycloak_jdk21" \
  || fail "accepted Keycloak JDK 21 boundary is unavailable"
node /workspace/scripts/build/verify-image-licenses.mjs /opt/bgow/toolchains.lock.json

readonly work_root="/work/bgow-source"
mkdir -p "$work_root/scripts/build"
cp /workspace/settings.gradle.kts /workspace/build.gradle.kts /workspace/gradle.properties "$work_root/"
cp /workspace/package.json /workspace/package-lock.json /workspace/go.work "$work_root/"
if [[ -f /workspace/go.work.sum ]]; then cp /workspace/go.work.sum "$work_root/"; fi
cp -R /workspace/gradle /workspace/build-logic "$work_root/"
cp /workspace/scripts/build/node-check.mjs /workspace/scripts/build/toolchains.lock.json "$work_root/scripts/build/"
cp /workspace/scripts/build/provision_dependencies.py "$work_root/scripts/build/"
cp /workspace/scripts/build/provision_web_dependencies.py "$work_root/scripts/build/"
cp /workspace/scripts/build/provision_go_dependencies.py "$work_root/scripts/build/"
cp /workspace/scripts/build/web-dependencies.manifest.json "$work_root/scripts/build/"
cp /workspace/scripts/build/workload-isolation-probe.mjs "$work_root/scripts/build/"
cp /workspace/scripts/build/verify-image-licenses.mjs "$work_root/scripts/build/"

# Stage every module the root Go workspace uses, read out of go.work itself so
# a newly registered module cannot be left unstaged. build-logic is already
# copied above and keeps its existing writable location.
stage_go_modules() {
  local relative
  while IFS= read -r relative; do
    [[ "$relative" =~ ^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$ ]] \
      || fail "unsafe Go workspace module path: $relative"
    [[ -f "/workspace/$relative/go.mod" ]] \
      || fail "Go workspace module descriptor is missing: $relative/go.mod"
    if [[ -d "$work_root/$relative" ]]; then
      continue
    fi
    mkdir -p "$work_root/${relative%/*}"
    cp -R "/workspace/$relative" "$work_root/$relative"
  done < <(sed -nE 's#^[[:space:]]*\./([^[:space:]]+)[[:space:]]*$#\1#p' /workspace/go.work)
}

stage_go_modules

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

# The npm/browser store follows the same boundary as Maven: networked fetching
# happens outside this sealed workload, and the complete read-only mount is
# checked against repository-owned coordinates and digests before any byte is
# installed, extracted or executed. The store remains optional for targets
# whose npm closure contains no external package.
web_dependency_available=0
web_dependency_root="/work/web-dependencies"
web_browser_path=""
web_browser_version=""
web_browser_coordinate="$(
  python3 -B "$work_root/scripts/build/provision_web_dependencies.py" first-coordinate \
    --manifest "$work_root/scripts/build/web-dependencies.manifest.json" \
    --package-lock "$work_root/package-lock.json" \
    --kind browser
)"
web_npm_coordinate="$(
  python3 -B "$work_root/scripts/build/provision_web_dependencies.py" first-coordinate \
    --manifest "$work_root/scripts/build/web-dependencies.manifest.json" \
    --package-lock "$work_root/package-lock.json" \
    --kind npm
)"
if [[ -e /dependencies/web ]]; then
  python3 -B "$work_root/scripts/build/provision_web_dependencies.py" verify \
    --manifest "$work_root/scripts/build/web-dependencies.manifest.json" \
    --package-lock "$work_root/package-lock.json" \
    --repository /dependencies/web
  mkdir -p \
    "$web_dependency_root/browser" \
    "$web_dependency_root/runtime" \
    "$web_dependency_root/home" \
    "$web_dependency_root/npm-cache"
  while IFS= read -r archive; do
    unzip -q "/dependencies/web/$archive" -d "$web_dependency_root/browser"
  done < <(
    python3 -B "$work_root/scripts/build/provision_web_dependencies.py" list-files \
      --manifest "$work_root/scripts/build/web-dependencies.manifest.json" \
      --package-lock "$work_root/package-lock.json" \
      --kind browser
  )
  while IFS= read -r runtime_package; do
    dpkg-deb -x "/dependencies/web/$runtime_package" "$web_dependency_root/runtime"
  done < <(
    python3 -B "$work_root/scripts/build/provision_web_dependencies.py" list-files \
      --manifest "$work_root/scripts/build/web-dependencies.manifest.json" \
      --package-lock "$work_root/package-lock.json" \
      --kind browser-runtime
  )
  IFS=$'\t' read -r web_browser_version web_browser_executable < <(
    python3 -B "$work_root/scripts/build/provision_web_dependencies.py" browser-info \
      --manifest "$work_root/scripts/build/web-dependencies.manifest.json" \
      --package-lock "$work_root/package-lock.json"
  )
  web_browser_path="$web_dependency_root/browser/$web_browser_executable"
  [[ -x "$web_browser_path" && ! -L "$web_browser_path" ]] \
    || fail "provisioned browser executable is missing for coordinate $web_browser_coordinate"
  web_dependency_available=1
fi

# The Go module store follows the same boundary as Maven and npm. Go resolves
# it as a plain file proxy and verifies every extracted byte against the
# committed go.sum/go.work.sum digests, and the whole mounted tree is checked
# against those same repository-owned digests first, so a coordinate no
# checksum admits is refused instead of widening the closure. Without the store
# GOPROXY stays off: a module that needs an external coordinate then fails
# closed rather than reaching a network this workload does not have.
if [[ -e /dependencies/go ]]; then
  python3 -B "$work_root/scripts/build/provision_go_dependencies.py" verify \
    --workspace "$work_root" --repository /dependencies/go
  export GOPROXY="file:///dependencies/go"
  printf 'go_module_store=verified proxy=%s\n' "$GOPROXY"
else
  printf 'go_module_store=absent proxy=%s\n' "${GOPROXY:-off}"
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

# The BFF regressions read the shipped static files through their checkout
# paths. These portals have no root Gradle project or npm workspace to stage.
for portal in selfcare-portal verifier; do
  portal_static="/workspace/apps/$portal/static"
  [[ -f "$portal_static/index.html" ]] || fail "portal static source is missing: $portal_static"
  mkdir -p "$work_root/apps/$portal"
  ln -s "$portal_static" "$work_root/apps/$portal/static"
done
ln -s /workspace/upstream "$work_root/upstream"

swift_package_dirs() {
  local manifest package_dir relative
  while IFS= read -r -d '' manifest; do
    package_dir="${manifest%/Package.swift}"
    [[ "$package_dir" == "/workspace/apps/"* ]] \
      || fail "Swift package escaped the apps source root: $package_dir"
    relative="${package_dir#/workspace/}"
    [[ "$relative" =~ ^apps/[A-Za-z0-9_-][A-Za-z0-9._-]*$ ]] \
      || fail "unsafe Swift package path: $relative"
    [[ ! -e "$package_dir/Package.resolved" ]] \
      || fail "Swift package unexpectedly declares an external resolved dependency: $relative"
    printf '%s\n' "$relative"
  done < <(find /workspace/apps -mindepth 2 -maxdepth 2 -type f -name Package.swift -print0 | LC_ALL=C sort -z)
}

stage_swift_packages() {
  local relative source_package staged_package
  local -a package_dirs=()
  mapfile -t package_dirs < <(swift_package_dirs)
  [[ "${#package_dirs[@]}" -gt 0 ]] || fail "Swift package enumeration found no modules"
  for relative in "${package_dirs[@]}"; do
    source_package="/workspace/$relative"
    staged_package="$work_root/$relative"
    mkdir -p "$staged_package"
    cp -R "$source_package/." "$staged_package/"
  done
}

stage_swift_packages

# Every root npm workspace must exist in the work root before `npm ci` runs.
# The Gradle and Swift staging above already mirrors the workspaces that are
# also build roots; this stages the rest from the same read-only source and
# fails closed on a declared workspace whose descriptor is missing.
stage_npm_workspaces() {
  local relative source_manifest destination
  local -a workspaces=()
  mapfile -t workspaces < <(
    python3 -B -c 'import json,sys; print("\n".join(json.load(open(sys.argv[1]))["workspaces"]))' \
      "$work_root/package.json"
  )
  [[ "${#workspaces[@]}" -gt 0 ]] || fail "root package.json declares no npm workspace"
  for relative in "${workspaces[@]}"; do
    [[ "$relative" =~ ^[A-Za-z0-9_-][A-Za-z0-9._-]*(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*$ ]] \
      || fail "unsafe npm workspace path: $relative"
    source_manifest="/workspace/$relative/package.json"
    [[ -f "$source_manifest" && ! -L "$source_manifest" ]] \
      || fail "npm workspace descriptor is missing: $relative/package.json"
    mkdir -p "$work_root/$relative"
    destination="$work_root/$relative/package.json"
    if [[ ! -e "$destination" && ! -L "$destination" ]]; then
      ln -s "$source_manifest" "$destination"
    fi
    printf 'npm_workspace_staged=%s\n' "$relative"
  done
}

stage_npm_workspaces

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
run_npm_ci() {
  if [[ "$web_dependency_available" == "1" ]]; then
    (cd "$work_root" && npm ci --ignore-scripts --include-workspace-root \
      --cache "$web_dependency_root/npm-cache" --offline)
  else
    (cd "$work_root" && npm ci --ignore-scripts --include-workspace-root --omit=dev \
      --cache /work/npm-additive-cache --offline)
  fi
}
run_npm_additivity_ci() {
  (cd "$work_root" && npm ci --ignore-scripts --include-workspace-root --omit=dev \
    --cache /work/npm-additive-cache --offline)
  [[ ! -e "$work_root/node_modules/axe-core" ]] \
    || fail "zero-dependency npm lane unexpectedly installed $web_npm_coordinate"
}
run_npm_script() { (cd "$work_root" && npm run "$1"); }

run_web_dependency_probe() {
  [[ "$web_dependency_available" == "1" ]] \
    || fail "provisioned web store is missing for coordinate $web_npm_coordinate"
  (
    cd "$work_root"
    node -e 'const p=require("axe-core/package.json"); if(p.version!=="4.10.3") process.exit(1); process.stdout.write(`npm_offline_resolved=axe-core@${p.version}\n`)'
  )
  local browser_directory browser_output browser_reported_version
  browser_directory="${web_browser_path%/*}"
  browser_reported_version="$(
    HOME="$web_dependency_root/home" \
    XDG_CACHE_HOME="$web_dependency_root/home/.cache" \
    LD_LIBRARY_PATH="$web_dependency_root/runtime/usr/lib/x86_64-linux-gnu:$browser_directory" \
      "$web_browser_path" --version
  )"
  [[ "$browser_reported_version" == "Google Chrome for Testing $web_browser_version" ]] \
    || fail "browser version mismatch for coordinate $web_browser_coordinate: $browser_reported_version"
  browser_output="$(
    HOME="$web_dependency_root/home" \
    XDG_CACHE_HOME="$web_dependency_root/home/.cache" \
    LD_LIBRARY_PATH="$web_dependency_root/runtime/usr/lib/x86_64-linux-gnu:$browser_directory" \
      "$web_browser_path" \
        --headless \
        --no-sandbox \
        --disable-gpu \
        --disable-dev-shm-usage \
        --user-data-dir="$web_dependency_root/browser-profile" \
        --dump-dom 'data:text/html,<title>BGOW-BROWSER-LAUNCHED</title>' 2>&1
  )"
  [[ "$browser_output" == *'<title>BGOW-BROWSER-LAUNCHED</title>'* ]] \
    || fail "browser launch probe failed for coordinate $web_browser_coordinate"
  printf 'browser_launch=passed coordinate=%s version=%s network=none\n' \
    "$web_browser_coordinate" "$web_browser_version"
}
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

run_swift_workspace() {
  local relative package_path scratch_path manifest_json
  local -a package_dirs=()
  mapfile -t package_dirs < <(swift_package_dirs)
  [[ "${#package_dirs[@]}" -gt 0 ]] || fail "Swift package enumeration found no modules"
  printf 'swift_packages=%s\n' "${package_dirs[*]}"
  mkdir -p /work/swift-home /work/swift-build /work/swift-tmp
  for relative in "${package_dirs[@]}"; do
    package_path="$work_root/$relative"
    scratch_path="/work/swift-build/${relative#apps/}"
    manifest_json="$scratch_path/package.json"
    mkdir -p "$scratch_path"
    HOME=/work/swift-home TMPDIR=/work/swift-tmp swift package \
      --package-path "$package_path" dump-package > "$manifest_json"
    python3 -B - "$manifest_json" "$relative" <<'PY'
import json
import sys

manifest = json.load(open(sys.argv[1], encoding="utf-8"))
if manifest.get("dependencies") != []:
    raise SystemExit(f"Swift package has an external dependency closure: {sys.argv[2]}")
PY
    HOME=/work/swift-home TMPDIR=/work/swift-tmp swift build \
      --package-path "$package_path" --scratch-path "$scratch_path" --jobs 2 --build-tests
    HOME=/work/swift-home TMPDIR=/work/swift-tmp swift test \
      --package-path "$package_path" --scratch-path "$scratch_path" --jobs 2 --skip-build
  done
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
  web-dependency-probe)
    run_npm_ci
    run_web_dependency_probe
    ;;
  npm-additivity-probe)
    run_npm_additivity_ci
    run_npm_script test:unit
    printf 'npm_additivity=passed component=packages/rp-sdk external_dependencies=none\n'
    ;;
  bootstrap)
    run_gradle tasks
    run_npm_ci
    run_go_workspace go list
    run_swift_workspace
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
    run_swift_workspace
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
    run_web_dependency_probe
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
    run_gradle check --continue
    run_npm_ci
    run_web_dependency_probe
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
    # Reclaim spent Gradle, npm, and browser scratch from the 1 GiB /work tmpfs
    # before Go and Swift compile and run tests.
    rm -rf /work/gradle-user-home /work/gradle-project "$web_dependency_root" "$work_root/node_modules"
    find "$work_root" -mindepth 2 -maxdepth 5 -type d -name build -exec rm -rf {} +
    check_go_format
    run_go_workspace go vet
    run_go_workspace go test -count=1
    rm -rf /work/go-build*
    run_swift_workspace
    ;;
esac
