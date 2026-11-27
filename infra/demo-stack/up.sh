#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
stack=$PWD
repo=$(git rev-parse --show-toplevel)
umask 077

if [[ -e .runtime/compose.env ]]; then
  printf '%s\n' 'A run already exists. Execute down.sh before starting a fresh run.' >&2
  exit 1
fi
if [[ ! -x "${JAVA_HOME:-/usr}/bin/javac" ]] || ! "${JAVA_HOME:-/usr}/bin/javac" -version 2>&1 | grep -q '^javac 25'; then
  printf '%s\n' 'This stack requires a JDK 25. Set JAVA_HOME to the JDK installation.' >&2
  exit 1
fi
export PATH="${JAVA_HOME:-/usr}/bin:$PATH"
if ! node -e 'process.exit(Number(process.versions.node.split(".")[0]) < 24 ? 1 : 0)'; then
  printf '%s\n' 'This stack requires Node.js 24 or newer.' >&2
  exit 1
fi

for utility in docker openssl python3; do
  command -v "$utility" >/dev/null || { printf 'Missing required command %s\n' "$utility" >&2; exit 1; }
done
mkdir -p .runtime/{jvm,web,go,keycloak/providers,material}
chmod 0700 .runtime
compose=(docker compose -f docker-compose.yml --env-file .runtime/compose.env)
random_token() { node -p 'require("node:crypto").randomBytes(Number(process.argv[1])).toString("base64url")' "$1"; }
export BGOW_RUN_ID=$(random_token 16)
export BGOW_WP_DATABASE_PASSWORD=$(random_token 32)
cat > .runtime/compose.env <<ENV
BGOW_RUN_ID=$BGOW_RUN_ID
POSTGRES_PASSWORD=$(random_token 32)
KC_DB_PASSWORD=$(random_token 32)
BGOW_WP_DATABASE_PASSWORD=$BGOW_WP_DATABASE_PASSWORD
BGOW_VERIFIER_BACKEND_TOKEN=$(random_token 32)
BGOW_MAILBOX_INGRESS_KEY=$(random_token 32)
BGOW_DEMO_BIND_IP=${BGOW_DEMO_BIND_IP:-127.0.0.1}
BGOW_DEMO_HTTPS_PORT=${BGOW_DEMO_HTTPS_PORT:-443}
ENV

./generate-certs.sh
# Only the run CA is trusted for the Operator BFF's two HTTPS peers.
"${JAVA_HOME:-/usr}/bin/keytool" -importcert -noprompt -alias demo-edge \
  -file .runtime/tls/root-ca.pem -keystore .runtime/tls/operator-truststore.p12 \
  -storetype PKCS12 -storepass changeit
chmod 0644 .runtime/tls/operator-truststore.p12
for key in rp-root release-manifest-signer membership-credential-signer device-root trust-projection trusted-time; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 |
    openssl pkcs8 -topk8 -nocrypt -outform DER -out ".runtime/material/$key.key"
  openssl pkey -inform DER -in ".runtime/material/$key.key" -pubout -outform DER -out ".runtime/material/$key.pub"
done
openssl req -new -x509 -key .runtime/material/device-root.key -keyform DER -sha256 -days 2 \
  -subj '/CN=synthetic-signing-ca-v1' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' -out .runtime/material/device-root.pem
chmod 0644 .runtime/material/*.pub .runtime/material/*.key
./membership-material.sh

PYTHONPATH="$repo/infra/iam" PYTHONDONTWRITEBYTECODE=1 python3 -m fixture_contract.workforce \
  SYNTHETIC_FULL_V1 .runtime/workforce-realm.json
node keycloak-realm.mjs

build=$(mktemp -d)
kc_container=
cleanup() {
  rm -rf -- "$build"
  if [[ -n "$kc_container" ]]; then docker rm -f "$kc_container" >/dev/null; fi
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
local_cp=$(sed "s|/demo/|$stack/.runtime/jvm/|g" .runtime/jvm/classpath.txt)
"${JAVA_HOME:-/usr}/bin/java" -cp "$local_cp" bg.openwallet.demostack.MainKt pid-material > .runtime/pid.env

mkdir -p .runtime/web/packages/testkit
cp operator-reads.mjs .runtime/web/
cp -R "$repo/packages/testkit/demo" .runtime/web/packages/testkit/
mkdir -p .runtime/web/packages/testkit/onboarding/oracle/evaluator
cp "$repo/packages/testkit/onboarding/oracle/evaluator/jcs.mjs" .runtime/web/packages/testkit/onboarding/oracle/evaluator/
for module in transparency-service witness-service; do
  cp -R "$repo/services/$module" .runtime/go/
done

"${compose[@]}" up -d --build --wait --wait-timeout 180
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
