#!/usr/bin/env bash
set -euo pipefail
cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")"
source ./lock.sh
stack=$PWD
repo=$(git rev-parse --show-toplevel)
umask 077

if [[ ! -x "${JAVA_HOME:-/usr}/bin/javac" ]] || ! "${JAVA_HOME:-/usr}/bin/javac" -version 2>&1 | grep -q '^javac 25'; then
  printf '%s\n' 'This stack requires a JDK 25. Set JAVA_HOME to the JDK installation.' >&2
  exit 1
fi
export PATH="${JAVA_HOME:-/usr}/bin:$PATH"
if ! node -e 'process.exit(Number(process.versions.node.split(".")[0]) < 24 ? 1 : 0)'; then
  printf '%s\n' 'This stack requires Node.js 24 or newer.' >&2
  exit 1
fi

for utility in docker openssl python3 flock; do
  command -v "$utility" >/dev/null || { printf 'Missing required command %s\n' "$utility" >&2; exit 1; }
done
mkdir -p .runtime
chmod 0700 .runtime
if [[ -e .runtime/started ]]; then
  printf '%s\n' 'A run already exists. Execute down.sh before starting a fresh run.' >&2
  exit 1
fi
random_token() { node -p 'require("node:crypto").randomBytes(Number(process.argv[1])).toString("base64url")' "$1"; }
if [[ ! -f .runtime/compose.env ]]; then
  owner_status=0
  existing_owner=$(owner) || owner_status=$?
  if [[ $owner_status -ne 0 && $owner_status -ne 2 ]]; then
    printf '%s\n' 'Unable to inspect demo project ownership on the selected Docker daemon.' >&2
    exit "$owner_status"
  fi
  if [[ $owner_status -eq 0 && -n "$existing_owner" ]]; then
    printf '%s\n' 'Another checkout owns the demo project on the selected Docker daemon.' >&2
    exit 1
  fi
  rm -f -- .runtime/compose.env.new
  trap 'rm -f -- .runtime/compose.env.new' EXIT
  BGOW_RUN_ID=$(random_token 16)
  mount_uid=$(id -u)
  mount_gid=$(id -g)
  if [[ $mount_uid == 0 ]]; then
    mount_uid=1000
    mount_gid=1000
  fi
  source_commit=$(git rev-parse HEAD)
  postgres_password=$(random_token 32)
  kc_db_password=$(random_token 32)
  wp_database_password=$(random_token 32)
  pid_database_password=$(random_token 32)
  demo_migration_password=$(random_token 32)
  pid_status_database_password=$(random_token 32)
  demo_issuer_callback_secret=$(random_token 32)
  verifier_backend_token=$(random_token 32)
  mailbox_ingress_key=$(random_token 32)
  cat > .runtime/compose.env.new <<ENV
BGOW_RUN_ID=$BGOW_RUN_ID
BGOW_DEMO_UID=$mount_uid
BGOW_DEMO_GID=$mount_gid
BGOW_DEMO_SOURCE_COMMIT=$source_commit
POSTGRES_PASSWORD=$postgres_password
KC_DB_PASSWORD=$kc_db_password
BGOW_WP_DATABASE_PASSWORD=$wp_database_password
BGOW_PID_DATABASE_PASSWORD=$pid_database_password
BGOW_DEMO_MIGRATION_PASSWORD=$demo_migration_password
BGOW_PID_STATUS_DATABASE_PASSWORD=$pid_status_database_password
BGOW_DEMO_ISSUER_CALLBACK_SECRET=$demo_issuer_callback_secret
BGOW_VERIFIER_BACKEND_TOKEN=$verifier_backend_token
BGOW_MAILBOX_INGRESS_KEY=$mailbox_ingress_key
BGOW_DEMO_BIND_IP=${BGOW_DEMO_BIND_IP:-127.0.0.1}
BGOW_DEMO_HTTPS_PORT=${BGOW_DEMO_HTTPS_PORT:-443}
ENV
  test -s .runtime/compose.env.new
  grep -qE '^BGOW_RUN_ID=[A-Za-z0-9_-]{22}$' .runtime/compose.env.new
  ! grep -qE '^[A-Z0-9_]+=$' .runtime/compose.env.new
  mv -- .runtime/compose.env.new .runtime/compose.env
  trap - EXIT
fi
read_run_id
owner_status=0
current_owner=$(owner) || owner_status=$?
if [[ $owner_status -ne 0 && $owner_status -ne 2 ]]; then
  printf '%s\n' 'Unable to inspect demo project ownership on the selected Docker daemon.' >&2
  exit "$owner_status"
fi
if [[ $owner_status -eq 2 ]]; then
  # Refuse an unowned project left by a runner that predates the lease.
  for resource in container network volume; do
    list_flags=(-q)
    if [[ $resource == container ]]; then list_flags+=(-a); fi
    if [[ -n $(docker "$resource" ls "${list_flags[@]}" --filter "label=com.docker.compose.project=$project") ]]; then
      printf '%s\n' 'The Docker daemon has an existing demo project without an ownership marker.' >&2
      exit 1
    fi
  done
  docker create --name "$owner_container" --network none \
    --label "bgow.demo.checkout=$checkout_id" --label "bgow.demo.run=$BGOW_RUN_ID" \
    --entrypoint /bin/true postgres:18-alpine >/dev/null
elif [[ $current_owner != "$checkout_id $BGOW_RUN_ID" ]]; then
  printf '%s\n' 'Another checkout owns the demo project on the selected Docker daemon.' >&2
  exit 1
fi
if [[ ! -e .runtime/prepared ]]; then
  rm -rf -- .runtime/{tls,wallet-material,wallet-status,pid-status,material,pid.env,pid.env.new,pid-migrate.env,pid-migrate.env.new}
  mkdir -p .runtime/material

  ./generate-certs.sh
  # Only the run CA is trusted for the Operator BFF's two HTTPS peers.
  "${JAVA_HOME:-/usr}/bin/keytool" -importcert -noprompt -alias demo-edge \
    -file .runtime/tls/root-ca.pem -keystore .runtime/tls/operator-truststore.p12 \
    -storetype PKCS12 -storepass changeit
  chmod 0644 .runtime/tls/operator-truststore.p12
  for key in release-manifest-signer membership-credential-signer device-root trust-projection trusted-time; do
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 |
      openssl pkcs8 -topk8 -nocrypt -outform DER -out ".runtime/material/$key.key"
    openssl pkey -inform DER -in ".runtime/material/$key.key" -pubout -outform DER -out ".runtime/material/$key.pub"
  done
  openssl req -new -x509 -key .runtime/material/device-root.key -keyform DER -sha256 -days 2 \
    -subj '/CN=synthetic-signing-ca-v1' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' -out .runtime/material/device-root.pem
  chmod 0644 .runtime/material/*.pub
  ./membership-material.sh

  PYTHONPATH="$repo/infra/iam" PYTHONDONTWRITEBYTECODE=1 python3 -m fixture_contract.workforce \
    SYNTHETIC_FULL_V1 .runtime/workforce-realm.json
  node keycloak-realm.mjs
  touch .runtime/prepared
fi

# Reuse this run's values after a failed image build or partial startup.
# Compose reads its environment file directly and carries these values to the services.
export BGOW_DEMO_UID=$(sed -n 's/^BGOW_DEMO_UID=//p' .runtime/compose.env)
export BGOW_DEMO_GID=$(sed -n 's/^BGOW_DEMO_GID=//p' .runtime/compose.env)
unset BGOW_DEMO_SOURCE_COMMIT
unset BGOW_DEMO_BIND_IP
BGOW_DEMO_HTTPS_PORT=$(sed -n 's/^BGOW_DEMO_HTTPS_PORT=//p' .runtime/compose.env)
rm -rf -- .runtime/jvm .runtime/web .runtime/go .runtime/keycloak
mkdir -p .runtime/{jvm,web,go,keycloak/providers}

build=$(mktemp -d)
kc_container=
cleanup() {
  rm -rf -- "$build" .runtime/compose.env.new
  if [[ -n "$kc_container" ]]; then docker rm -f "$kc_container" >/dev/null || true; fi
}
trap cleanup EXIT
git -C "$repo" ls-files -z -- . ':!upstream' ':!infra/demo-stack' |
  tar -C "$repo" --null -T - -cf - | tar -C "$build" -xf -
if ! docker image inspect quay.io/keycloak/keycloak:26.6.2 >/dev/null 2>&1; then
  docker pull quay.io/keycloak/keycloak:26.6.2
fi
kc_container=$(docker create quay.io/keycloak/keycloak:26.6.2)
mkdir "$build/keycloak-libs"
docker cp "$kc_container:/opt/keycloak/lib/lib/main/." "$build/keycloak-libs"
docker rm "$kc_container" >/dev/null
kc_container=

export BGOW_DEMO_STACK_DIR=$stack
export BGOW_DEMO_KEYCLOAK_LIBS=$build/keycloak-libs
(cd "$build" && ./gradlew --no-daemon -I "$stack/build.init.gradle" stageDemoStack stageDemoKeycloak)
cp entrypoint-jvm.sh pid-entrypoint.sh .runtime/jvm/
mkdir -p .runtime/web/packages/testkit
cp -R "$repo/packages/testkit/demo" .runtime/web/packages/testkit/
mkdir -p .runtime/web/packages/testkit/onboarding/oracle/evaluator
cp "$repo/packages/testkit/onboarding/oracle/evaluator/jcs.mjs" .runtime/web/packages/testkit/onboarding/oracle/evaluator/
for module in transparency-service witness-service; do
  cp -R "$repo/services/$module" .runtime/go/
done

# Build container images before minting run-horizon.json so image builds never
# eat into svc-trust's pre-run_start bootstrap window.
"${compose[@]}" build

local_cp=$(sed "s|/demo/|$stack/.runtime/jvm/|g" .runtime/jvm/classpath.txt)
mkdir -p .runtime/{wallet-status,pid-status,rp-projection,final-status} .runtime/operator-state/{rp-registrar,provider-registrar,incident,approval}
mkdir -p .runtime/operator-state/incident/{containment,notifications}
if [[ ! -s .runtime/material/rp-access.p12 ]]; then
  "${JAVA_HOME:-/usr}/bin/java" -cp "$local_cp" bg.openwallet.demostack.MainKt rp-material .runtime/material
fi
if [[ ! -d .runtime/wallet-material ]]; then
  wallet_material=$(mktemp -d .runtime/wallet-material.XXXXXX)
  "${JAVA_HOME:-/usr}/bin/java" -cp "$local_cp" bg.openwallet.demostack.MainKt wallet-material "$wallet_material"
  mv -- "$wallet_material" .runtime/wallet-material
fi
if [[ ! -s .runtime/pid.env ]]; then
  BGOW_PID_DATABASE_PASSWORD=$(sed -n 's/^BGOW_PID_DATABASE_PASSWORD=//p' .runtime/compose.env)
  BGOW_DEMO_ISSUER_CALLBACK_SECRET=$(sed -n 's/^BGOW_DEMO_ISSUER_CALLBACK_SECRET=//p' .runtime/compose.env)
  BGOW_PID_DATABASE_PASSWORD=$BGOW_PID_DATABASE_PASSWORD \
    BGOW_DEMO_ISSUER_CALLBACK_SECRET=$BGOW_DEMO_ISSUER_CALLBACK_SECRET \
    "${JAVA_HOME:-/usr}/bin/java" \
    -cp "$local_cp" bg.openwallet.demostack.MainKt pid-material .runtime/wallet-material .runtime/material > .runtime/pid.env.new
  mv -- .runtime/pid.env.new .runtime/pid.env
fi
sed -n '/^BGOW_PID_SAGA_ENCRYPTION_KEY_BASE64=/p' .runtime/pid.env > .runtime/pid-migrate.env.new
test -s .runtime/pid-migrate.env.new
chmod 0600 .runtime/pid-migrate.env.new
mv -- .runtime/pid-migrate.env.new .runtime/pid-migrate.env
sed -n 's/^BGOW_PID_IACA_CERTIFICATE_DER=//p' .runtime/pid.env | base64 -d > .runtime/material/pid-iaca.der
sed -n 's/^BGOW_PID_DOCUMENT_SIGNER_CERTIFICATE_DER=//p' .runtime/pid.env | base64 -d > .runtime/material/pid-document-signer.der
sed -n 's/^BGOW_PID_SD_JWT_CA_CERTIFICATE_DER=//p' .runtime/pid.env | base64 -d > .runtime/material/pid-sd-jwt-ca.der
sed -n 's/^BGOW_PID_SD_JWT_CERTIFICATE_CHAIN_DER=//p' .runtime/pid.env | base64 -d > .runtime/material/pid-sd-jwt.der
sed -n 's/^BGOW_PID_SD_JWT_PUBLIC_KEY_X509=//p' .runtime/pid.env | base64 -d > .runtime/material/pid-sd-jwt.pub
sed -n 's/^BGOW_PID_RECEIPT_PUBLIC_KEY_X509=//p' .runtime/pid.env | base64 -d > .runtime/material/pid-receipt.pub
sed -n '/^BGOW_RUN_START=/p; /^BGOW_PLANNED_TEARDOWN=/p' .runtime/pid.env > .runtime/wallet.env
test -s .runtime/wallet.env
test -s .runtime/material/run-horizon.json
test -s .runtime/material/pid-iaca.der
test -s .runtime/material/pid-document-signer.der
test -s .runtime/material/pid-sd-jwt-ca.der
test -s .runtime/material/pid-sd-jwt.der
test -s .runtime/material/pid-sd-jwt.pub
test -s .runtime/material/pid-receipt.pub
chmod 0644 .runtime/material/run-horizon.json .runtime/material/pid-iaca.der .runtime/material/pid-document-signer.der .runtime/material/pid-sd-jwt-ca.der .runtime/material/pid-sd-jwt.der .runtime/material/pid-sd-jwt.pub .runtime/material/pid-receipt.pub

# JVM services match the bind mount owner. Nginx receives only supplementary
# access to its own TLS key, which remains inaccessible to other host users.
chmod 0600 .runtime/material/*.key .runtime/material/rp-access.p12 .runtime/tls/membership-workload.p12 .runtime/tls/trust-workload.p12 .runtime/tls/wp-internal.key .runtime/tls/pid-internal-client.key .runtime/tls/attest-internal-client.key
chmod 0640 .runtime/tls/edge.key
if [[ $(id -u) == 0 ]]; then
  chown -R "$BGOW_DEMO_UID:$BGOW_DEMO_GID" .runtime/{material,wallet-material,wallet-status,pid-status,rp-projection,final-status,operator-state}
  chown "$BGOW_DEMO_UID:$BGOW_DEMO_GID" .runtime/tls/membership-workload.p12 .runtime/tls/trust-workload.p12 .runtime/tls/wp-internal.key .runtime/tls/pid-internal-client.key .runtime/tls/attest-internal-client.key
fi
# Setgid checkouts can give the key a different group from the JVM mounts.
BGOW_EDGE_KEY_GID=$(stat -c '%g' .runtime/tls/edge.key)
{
  sed '/^BGOW_EDGE_KEY_GID=/d' .runtime/compose.env
  printf 'BGOW_EDGE_KEY_GID=%s\n' "$BGOW_EDGE_KEY_GID"
} > .runtime/compose.env.new
test -s .runtime/compose.env.new
mv -- .runtime/compose.env.new .runtime/compose.env
unset BGOW_EDGE_KEY_GID
"${compose[@]}" up -d --no-build --wait --wait-timeout 180
rm -f -- .runtime/workforce-realm.json
touch .runtime/started
printf '\nSYNTHETIC_FULL_V1 demo is available over TLS 1.3.\n'
suffix=
if [[ "${BGOW_DEMO_HTTPS_PORT:-443}" != 443 ]]; then suffix=":${BGOW_DEMO_HTTPS_PORT}"; fi
while read -r host path; do
  printf '  https://%s.bg-open-wallet.test%s%s\n' "$host" "$suffix" "$path"
done <<ENDPOINTS
verifier /
selfcare /
mailbox /
payment.rp /
identity /realms/bgow-synthetic-full-workforce/.well-known/openid-configuration
catalogue /snapshots/current
attest /health
membership.issuer /.well-known/openid-credential-issuer
status /membership/$BGOW_RUN_ID/demo
trust /health
pid /.well-known/openid-credential-issuer
audit.operator /modules/audit
rp-registrar.operator /modules/rp-registrar
provider-registrar.operator /modules/provider-registrar
incident-review.operator /modules/incident
approval.operator /modules/approval
ENDPOINTS
printf '  Run root CA  %s/.runtime/tls/root-ca.pem\n' "$stack"
