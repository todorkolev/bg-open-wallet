# Offline verifier provisioning

Import an operator-signed IACA trust list from the verifier's setup panel,
then select **Import signed status lists**. The status bundle is an ASCII
text file with one compact `statuslist+jwt` JWS per line. Each token's signed
`sub` is the status list URI in the credential. The import replaces the
previous bundle only when every snapshot is fresh and validates under a
configured IACA.

To package provisioning data, pass `-PbgowTrustAnchorsDir` with
`lote-operator-anchors.base64`, `verifier-iaca-trust-list.jws`,
`poa-verifier-trust.json`, `poa-document-signer-crl.b64`, and `status-lists.jws`.
Produce the JSON from the verified release projection with its `profile_id`,
`run_id` and `key_history`, the designated `status_issuer` origin, and the
`status_roots` array of Base64 DER Token Status List CA certificates. Use the
run's proof-of-age Document Signer CRL as Base64 DER.

An operator-imported status bundle takes precedence over the bundled file.
The verifier checks status snapshots under the dedicated status roots and
validates each Document Signer under the document IACA and its CRL. The
verification time must fall within the CRL and status snapshot validity windows.
