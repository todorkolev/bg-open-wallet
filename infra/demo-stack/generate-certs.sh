#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
umask 077
mkdir -p .runtime
tls=$(mktemp -d .runtime/tls.XXXXXX)
trap 'rm -rf -- "$tls"' EXIT

openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -sha256 -days 3 \
  -subj '/CN=BG Open Wallet Synthetic Run Root' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' -out "$tls/root-ca.pem" -keyout "$tls/root.key"

issue() {
  local name=$1 san=$2
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc \
    -subj "/CN=$name" -keyout "$tls/$name.key" -out "$tls/$name.csr"
  openssl x509 -req -sha256 -days 2 -in "$tls/$name.csr" -CA "$tls/root-ca.pem" -CAkey "$tls/root.key" \
    -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "$san") \
    -out "$tls/$name.pem"
  rm -- "$tls/$name.csr"
}

issue edge 'DNS:*.bg-open-wallet.test,DNS:*.rp.bg-open-wallet.test,DNS:*.operator.bg-open-wallet.test,DNS:membership.issuer.bg-open-wallet.test'
issue membership-workload 'DNS:membership.issuer.bg-open-wallet.test'
issue trust-workload 'DNS:trust.bg-open-wallet.test'
openssl pkcs12 -export -in "$tls/membership-workload.pem" -inkey "$tls/membership-workload.key" -out "$tls/membership-workload.p12" -passout pass:
openssl pkcs12 -export -in "$tls/trust-workload.pem" -inkey "$tls/trust-workload.key" -out "$tls/trust-workload.p12" -passout pass:
rm -- "$tls/root.key" "$tls/membership-workload.key" "$tls/membership-workload.pem" "$tls/trust-workload.key" "$tls/trust-workload.pem"
chmod 0644 "$tls/root-ca.pem" "$tls/edge.pem"
mv -T -- "$tls" .runtime/tls
trap - EXIT
