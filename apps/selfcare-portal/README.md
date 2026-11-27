# Self-Care Portal

The synthetic-full-v1 Compose profile runs the static Self-Care UI on the
isolated FULL network. Set BGOW_FULL_NETWORK and
BGOW_SELFCARE_WALLET_PROVIDER_URL to the deployment's network and internal
Kotlin Wallet Provider HTTP origin. The ingress serves the portal at
https://selfcare.bg-open-wallet.test.

1. Start a synthetic Wallet Unit bootstrap. Enter its account handle, attempt ID
   and binding secret under **Recovery and replacement** before it expires.
2. Create a discoverable passkey you can reach independently of the wallet
   device and confirm it. Finish the pending activation in the wallet.
3. Under **Device status**, sign in with the account reference and passkey.
   Select the target device to hold or revoke and confirm with a fresh passkey
   assertion. The outcome shows the Wallet Provider's action reference.
   Under **Notices**, open the synthetic mailbox with your one-time code.
4. To add a device, start a new bootstrap in a fresh wallet and confirm it in
   Self-Care with the existing passkey. Finish activation in the new wallet.
   The recovery page also explains how to select and import encrypted TS10
   content. The new wallet shows the import and reissuance results.

The support and rights pages direct users to their provider or the responsible
controller. Enrollment details go in the form body. Browser challenge and
session tokens live in memory until expiry or navigation.

Run `./gradlew :svc-wp:check :accessibility-e2e:webAccessibilityTest` from the
repository root to check the Kotlin authority and the shipped browser flows.
For a host browser run, set BGOW_ACCESSIBILITY_WORK_ROOT and
BGOW_ACCESSIBILITY_WEB_DEPENDENCIES to the directories with the verified
Chromium runtime and axe archive.
