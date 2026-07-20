# External runner contracts

[Automation index](../README.md) ·
[Verification policy](../spec/verification-and-evidence.md)

This directory is intentionally empty at R0. Add a versioned runner contract
only when a frozen assurance policy requires a non-local gate such as macOS,
physical Android hardware or Rocky/Podman production parity. A runner consumes
an exact commit/artefact digest and returns immutable evidence; it is never a
task tracker or campaign state store.
