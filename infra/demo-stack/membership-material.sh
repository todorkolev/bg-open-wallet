#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
umask 077
cd .runtime/material
for key in membership-authorisation-signer membership-attestation-ca membership-attester membership-status-signer; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 |
    openssl pkcs8 -topk8 -nocrypt -outform DER -out "$key.key"
  openssl pkey -inform DER -in "$key.key" -pubout -outform DER -out "$key.pub"
done
openssl req -new -x509 -key membership-attestation-ca.key -keyform DER -sha256 -days 2 \
  -subj '/CN=Demo membership attestation CA' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign' -out membership-attestation-ca.pem
openssl req -new -key membership-attester.key -keyform DER -sha256 -subj '/CN=Demo membership attester' |
  openssl x509 -req -CA membership-attestation-ca.pem -CAkey membership-attestation-ca.key -CAkeyform DER \
    -sha256 -days 2 -outform DER -out membership-attester.cer \
    -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n')
rm -- membership-attestation-ca.key membership-attestation-ca.pem membership-attester.pub
chmod 0644 membership-attestation-ca.pub membership-authorisation-signer.pub membership-status-signer.{key,pub}
