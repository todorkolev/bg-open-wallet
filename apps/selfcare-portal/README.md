# Self-Care Portal

The `selfcare-service` execution unit bundles the browser UI and BFF in the
`oci-selfcare-service` image. Use the `synthetic-full-v1` Compose profile on the
isolated FULL network. Set `BGOW_FULL_NETWORK` and
`BGOW_SELFCARE_WALLET_PROVIDER_URL` to that deployment's network and internal
Wallet Provider origin. The ingress serves the portal at
`https://selfcare.bg-open-wallet.test`. Only the FULL overlay exposes
`/enroll`, `/multi-unit`, `/migration` and the corresponding BFF routes.

1. Start a synthetic Wallet Unit bootstrap. Use its account handle, attempt ID
   and binding secret on the enrollment page before the bootstrap expires.
2. Create a discoverable passkey you can reach independently of the wallet
   device and confirm with the new passkey. Finish the pending activation in the
   wallet. Keep the opaque account reference for future sign-in.
3. Sign in with the account reference and independent passkey. Open Wallet
   Units to check each device and select the unit to hold or revoke. Confirm
   with a fresh passkey assertion. The synthetic mailbox receives the
   revocation notice after terminal revocation.
4. Start a new bootstrap in a fresh wallet to add a unit. On the Wallet Units
   or migration page, enter its activation details and confirm with the
   existing independent passkey. Finish activation in the new wallet. For a
   move, the migration page explains how to select and import encrypted TS10
   content. The new wallet displays the import and reissuance results.

The enrollment page accepts activation details in the form body. Browser
challenge and session tokens live in memory until expiry or navigation. The
Wallet Provider owns enrollment, activation and lifecycle decisions.

Run the unit and browser gates from the repository root with
`node --test apps/selfcare-portal/test/*.unit.test.ts` and
`node --test apps/selfcare-portal/test/*.integration.test.ts`. The browser
suite uses the repository-pinned Chromium and axe-core. The default paths
match the build container. For a host run, point `BGOW_SELFCARE_CHROME` at
the verified Chromium executable and `BGOW_SELFCARE_BROWSER_WORK_ROOT` at
a writable scratch directory.
