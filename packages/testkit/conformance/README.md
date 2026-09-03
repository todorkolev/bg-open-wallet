# Project portable conformance suite

This is the mandatory, exact-pinned project producer/consumer suite for the
same-device remote and synthetic ISO 18013-5 proximity profiles. It is a
separate portable artefact; it neither wraps nor relabels the existing online
or proximity integration suites.

The runner executes two independent wallet-core binaries: Android/JVM uses the
JCA/JCE and Java X.509/PKIX implementation, while iOS/Swift uses its separate
Swift CBOR/COSE and OpenSSL-backed implementation. The coordinator hashes the
exact JAR and native executable bytes it launches. Equal resolved paths,
implementation identities, or SHA-256 digests fail before any project verdict
can be recorded.

The proximity transport is a synthetic byte-level QR/BLE-GATT profile. It does
not operate NFC, BLE, Wi-Fi or any other radio and is not evidence of physical
transport interoperability.

A project `PASS` is project evidence only. It asserts no external
independence, interoperability, certification, authority approval, production
fitness, or legal conformance. External OpenID Foundation, independent ISO and
certification-authority results are separate promotion evidence and cannot be
folded into this verdict.
