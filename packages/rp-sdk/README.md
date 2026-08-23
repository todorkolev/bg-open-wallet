# PKG-RP-SDK

Framework-neutral TypeScript integration for `CTR-027`. It has zero runtime and
development dependencies and uses only erasable TypeScript syntax supported by
the pinned Node runtime.

The SDK accepts only the direct OpenID4VP and proximity age-check route shapes,
requires the exact 5-minute request, 15-minute result, 24-hour replay and
no-backup caller guard profile, and exposes only minimised typed results. It
does not accept raw wallet responses or decryption keys. Only `VALID` carries
claims; invalid, indeterminate and unsupported responses remain distinct.

Disabled channels and all unknown future channels fail through an allowlist
before transport or guard calls. No browser/DC API, combined, intermediary,
ZKP, representation, payment-SCA or pseudonym-specific API is exported.
