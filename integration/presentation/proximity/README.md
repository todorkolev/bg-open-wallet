# Proximity presentation integration

This module drives the real portable JVM beans for the Android wallet,
SVC-VERIFIER, SVC-PID, SVC-STATUS, SVC-TRUST/trusted time, SVC-WP, OPS-KEYS
and the digest-bound ADP-RP-ACCESS-CA composition for `RP-SYN-AGE-CHECK`.
The verifier's proximity route is intentionally static; validation therefore
targets the real wallet `ProximityResponseSnapshot` with an independent CBOR,
COSE, transcript, certificate and four-key oracle rather than inventing a
`process`/`deliver` leg.

The transport is intentionally synthetic: the wallets execute the ISO-shaped
DeviceEngagement, QR CBOR-null SessionTranscript, ECDH/HKDF session keys and
AES-256-GCM SessionData bytes, but this module does not operate or simulate a
Bluetooth radio. `BLE_GATT` describes the authenticated byte-transport profile
and wallet-peripheral/reader-central roles only; it is not evidence of radio,
platform-stack or ISO interoperability conformance.

The fixed wallet accepts only a root named `CN=rp-access-ca-v1`, while the real
CA adapter issues its current run-scoped root under a different subject. The
real adapter remains compiled and digest-bound, but the permitted friend-path
`X509Certificates.issue(READER_AUTH)` helper supplies the wallet-accepted
chain. There is no runtime CA fallback or presentation-time call.

The integration authorization orchestrator is the sole harness path into
`ProximityPresentationClient.respond`. It requires the real atomic PID
activation receipt, an authorizable fresh `AtomicTrustStatusCache`, a valid
credential status bit, exact purpose/policy bindings, and the acknowledged
eight-element pre-disclosure review before the response callback can run.

Packet evidence is not derived from the phase ledger. The real Linux
`/proc/self/fd` socket-inode observer brackets `respond`: the honest flow opens
zero sockets, while a live UDP socket injected inside that same bracket is
rejected with `PRESENTATION_SOCKET_DETECTED`. The phase ledger only inventories
pre-presentation acquisition and absent callback routes.

The browserless iOS seam is deliberately payload-free and typed. Swift is not
JVM-drivable, so the adapter accepts only already-validated binding outcomes
and exposes no credential, transcript, signature or response bytes. NFC,
Wi-Fi Aware, BLE L2CAP, reverse/server retrieval, remote mdoc and wallet-to-
wallet paths are absent or rejected by the fixed transport/verifier route
allowlists.
