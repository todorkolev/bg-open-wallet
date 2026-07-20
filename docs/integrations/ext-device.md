# EXT-DEVICE — Device, OS and Secure Subsystems

[← External integrations](README.md) · [Wallet components](../components/README.md)

> **Status:** `DRAFT`

## Authority and ownership

Device manufacturers, OS/platform vendors, secure-element/eSIM/TEE providers and
their certification ecosystems own this boundary. The Wallet Provider selects a
supported wallet-device profile and each RP selects its approved verifier-reader
profile, but neither can redefine vendor hardware guarantees or certification.

## Contract boundary

`CTR-043` registers the concrete `APP-AND`/`APP-IOS`↔OS/WSCA/WSCD and
`APP-VERIFIER`↔reader-OS/secure-keystore boundary, but remains `BLOCKED`. The
wallet branch waits for Q-04 and iOS-specific Q-23 platform/assurance choices;
the verifier-reader branch waits for Q-10 RP certificate/key binding and a
separately approved reader device/key profile. `CTR-001` and
`CTR-025` carry bounded device evidence through project services but do not
define or cross this external client-to-device API boundary. Until `CTR-043`
pins operations, error states, API versions, roots/freshness and assurance
evidence, production code must not infer permission to call an arbitrary
platform API.

## Onboarding

Each wallet device/OS/WSCA/WSCD/keystore and verifier reader/OS/secure-keystore
combination requires an approved support matrix, certification/assurance
mapping, API version, patch baseline, attestation roots, supported signing and
verification operations, and end-of-support policy. Hardware-backed marketing
labels alone are not approval evidence. The versioned admission package and
portable synthetic/provider test sequence follow the
[onboarding implementation plan](../delivery/onboarding-implementation-plan.md#provider-integration-package).

## Trust

Trust is anchored in validated platform/WSCA/WSCD attestations, certified profile,
secure boot/integrity signals and vendor status/revocation material. A verifier
reader additionally binds its RP instance certificate/reference to a
non-exportable signing operation in the approved reader or RP-controlled secure
keystore. Signals are bounded evidence, not proof of user intent, RP authority or
uncompromised application logic.

## Exchanged data

Public keys, platform/key attestations, device capability/security class,
integrity verdict, reader-instance certificate/reference, signed request/result
and opaque status references may cross the boundary. Wallet and verifier private
keys remain inside the selected secure subsystem. Hardware identifiers and
telemetry are minimised and not used to build a user/device graph.

## Outage behavior

Missing secure capability, stale status, failed attestation or unsupported OS
blocks the affected sensitive operation. Local non-sensitive/support functions
remain available where safe; no silent software-key fallback is allowed. A
reader-key or certificate failure blocks signed/proximity verification and is not
converted into an unsigned or test-key request.

## Evidence

Support-matrix version, certification references, negative tests, attestation
chain/status, patch level, wallet and reader key non-export tests, reader
certificate/key binding and rotation tests, and vendor incident advisories.

## Exit strategy

Blocked-version policy, user notice, safe credential reissuance on a supported
device and lifecycle revocation replace private-key migration where export is
forbidden.

## Upstream references

- [Android wallet core secure-area abstraction](../../upstream/eu-digital-identity-wallet/eudi-lib-android-wallet-core)
- [iOS wallet kit secure-area abstraction](../../upstream/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit)
