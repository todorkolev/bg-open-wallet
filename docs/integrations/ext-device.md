# EXT-DEVICE — Device, OS and Secure Subsystems

[← External integrations](README.md) · [Wallet components](../components/README.md)

> **Status:** `DRAFT`

## Authority and ownership

Device manufacturers, OS/platform vendors, secure-element/eSIM/TEE providers and
their certification ecosystems own this boundary. The Wallet Provider selects a
supported device profile but cannot redefine vendor hardware guarantees.

## Onboarding

Each device/OS/WSCA/WSCD/keystore combination requires an approved support
matrix, certification/assurance mapping, API version, patch baseline, attestation
roots and end-of-support policy. Hardware-backed marketing labels alone are not
approval evidence.

## Trust

Trust is anchored in validated platform/WSCA/WSCD attestations, certified profile,
secure boot/integrity signals and vendor status/revocation material. Signals are
bounded evidence, not proof of user intent or uncompromised application logic.

## Exchanged data

Public keys, platform/key attestations, device capability/security class,
integrity verdict and opaque status references may cross the boundary. Hardware
identifiers and telemetry are minimised and not used to build a user/device graph.

## Outage behavior

Missing secure capability, stale status, failed attestation or unsupported OS
blocks the affected sensitive operation. Local non-sensitive/support functions
remain available where safe; no silent software-key fallback is allowed.

## Evidence

Support-matrix version, certification references, negative tests, attestation
chain/status, patch level, key non-export tests and vendor incident advisories.

## Exit strategy

Blocked-version policy, user notice, safe credential reissuance on a supported
device and lifecycle revocation replace private-key migration where export is
forbidden.

## Upstream references

- [Android wallet core secure-area abstraction](../../upstream/eu-digital-identity-wallet/eudi-lib-android-wallet-core)
- [iOS wallet kit secure-area abstraction](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit)
