# Verifier-local integration

This module owns the device-local ReaderAuth seam for the reference verifier.
The Android fork cannot represent an unsigned request: its only construction
path requires an `ANDROID_KEYSTORE` `ES256` signing capability whose contract
has no private-key export operation. Missing or non-conforming capabilities
fail before a reader request exists. This removes the former nullable/unset
ReaderAuth hazard by construction.

The iOS adapter accepts a result only after the platform has validated the
signature, certificate chain, transcript and RP binding. It has no warning or
unchecked success state.
