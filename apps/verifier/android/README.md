# Offline verifier provisioning

Import an operator-signed IACA trust list from the verifier's setup panel,
then select **Import signed status lists**. The status bundle is an ASCII
text file with one compact `statuslist+jwt` JWS per line. Each token's signed
`sub` is the status list URI in the credential. The import replaces the
previous bundle only when every snapshot is fresh and validates under a
configured IACA.

To ship signed provisioning data in the APK, pass `-PbgowTrustAnchorsDir`
with `lote-operator-anchors.base64`, `verifier-iaca-trust-list.jws`, and
`status-lists.jws`. An operator-imported bundle takes precedence over the
bundled file. During a check the verifier authenticates the selected snapshot
against the IACA that authenticated the credential and applies the token's
expiry and freshness limits. Replace snapshots before their freshness
windows close.
