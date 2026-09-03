# Portable presentation conformance integration

This Gradle module builds and launches the two implementation-specific
executables consumed by `packages/testkit/conformance`. The JVM executable
contains the Android wallet core and JCA/JCE implementation. The native
executable is compiled from the iOS wallet's independent Swift/OpenSSL core.

The module does not call either wallet's test sources and does not depend on the
existing online or proximity integration modules. Its synthetic BLE-GATT
exchange is byte-level only and makes no physical-radio claim.
