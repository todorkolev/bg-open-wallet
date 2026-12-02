# BG Open Wallet for iOS

The native SwiftUI wallet targets iOS 17 and later. The app starts in Demo Mode.
Settings let you change the connection mode and switch between Bulgarian and
English without relaunching. `IOSWalletCore`
builds in Swift 6 with zero external Swift package dependencies.

## Build and run in Simulator

Use macOS with Xcode 26.3 or later and an installed iOS Simulator runtime. From
the repository root, open the checked-in project.

```sh
open apps/ios-wallet/BGOpenWallet.xcodeproj
```

1. Select the shared **BG Open Wallet** scheme and an iPhone Simulator.
2. Choose **Product → Run**. In **Home**, set up the wallet, verify the
   simulator device, confirm the independent demo recovery step and activate.
3. In **Documents**, issue the PID pair and activate it. Issue Proof of Age to
   try wallet-to-wallet and the one-time age predicate. Open the extended
   features on **Home** to try membership issuance, TS12 payment checks,
   browser consent, second-device enrollment and TS10 migration.

For a command-line Simulator build from the repository root:

```sh
xcodebuild -project apps/ios-wallet/BGOpenWallet.xcodeproj \
  -scheme 'BG Open Wallet' -configuration Debug \
  -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
```

A physical build uses an Apple development team and provisioning profile with
the target's associated-domain entitlement. Set `BGOW_RUN_HEX` to the
run-scoped value for that build. The Simulator stores its enrolled key in the
simulator Keychain.
A physical device uses its enrolled Secure Enclave key and requests biometric
or passcode authorization. A wallet created before enrollment references were
stored must complete device setup again to authorize new operations. Existing
documents and history remain available after setup. The app verifies the
detached CMS signature and lets the user save the resulting sample PDF.
The app hides sensitive content while inactive or when iOS reports an active
screen capture session.

## Connection modes

Demo Mode runs on-device fixtures for activation and recovery, PID and PoA
issuance, disclosure, signing, rights handoff, and all seven extended flows.
WebAuthn enrollment, TS9 transport, verifier status and second-unit enrollment
are modeled with synthetic peers or providers. The `AgeAtLeast18V1` demo uses
an issuer-bound, single-use P-256 possession proof. Longfellow circuit
execution and a production WebAuthn service are outside the fixture lane.

Live Synthetic Services Mode uses an ephemeral URLSession with an
anchors-only TLS root for the synthetic authorities. Set the Xcode build
setting `BGOW_LIVE_ROOT_DER_BASE64` to the Base64 DER of the deployment's root
certificate to pin that root. An unset setting uses the bundled root.
Live activation uses a passkey for `selfcare.bg-open-wallet.test`. The domain
must publish an associated-domain file granting the signed app access to
`webcredentials`. Set `BGOW_LIVE_FULL_SELF_CARE=YES` for deployments that
register and confirm recovery through the self-care provider before activation.
Set the Xcode build
settings `BGOW_LIVE_RUN_ID` and `BGOW_LIVE_RELEASE_KEY_SPKI` to the test release
run and its Base64 DER P-256 signing pin to enable signed catalogue discovery.
The core exposes separate membership and OpenID4VP authorizer ports. The
shipped app has no live authorizer configuration, so those operations return a
typed refusal. Demo credentials and pending operations never cross this mode
boundary.

The Demo vault and history use separate authenticated-encrypted partitions. The
device-only Keychain key and backup exclusion apply to those files. Corrupt
history is quarantined separately from credentials. If a history write fails
after a vault mutation commits, the next open retries the activity receipt.
History export contains the selected record identifiers. TS10 exports contain metadata for device-bound
credentials, with full transfer available for a single eligible synthetic
membership credential. The destination verifies the owner fingerprint and
reports each item as pending, successful, or failed.

## Release trust configuration

The Xcode app target's **Verify production trust anchors** phase checks
`BGOW_LIVE_ROOT_DER_BASE64`, `BGOW_READER_ROOTS_DER_BASE64`, and
`BGOW_ISSUER_ROOTS_DER_BASE64` in Release. The reader and issuer values use
comma-separated base64 DER CA certificates. Supply these values through the
deployment's build settings. The wallet and self-care domains must agree
with the associated domains for the distributed application.

## Linux verification

The repository pins Swift **6.2.4**. Run from the repository root so the existing
contract tests can read canonical files elsewhere in the checkout.

```sh
SWIFT_IMAGE=docker.io/library/swift@sha256:5660a92e47b0ab41a432952c08914998c5efa22eed74bb5025c3ddd9dd7ed9de
docker run --rm --network none --user "$(id -u):$(id -g)" -e TMPDIR=/tmp \
  -v "$PWD:/repo:ro" -w /repo/apps/ios-wallet "$SWIFT_IMAGE" sh -ec '
    swift --version
    swift build --scratch-path /tmp/bgow-swift -j 4
    swift test --scratch-path /tmp/bgow-swift -j 4
    swiftc -swift-version 6 -parse BGOpenWalletApp/*.swift
  '
```

Linux exercises IOSWalletCore, the app coordinator, the TS10 wire format and
the localization and Xcode registration checks. Platform linking, Simulator
UI, Secure Enclave behavior, associated domains and signed IPA qualification
require macOS Xcode or an iOS device as applicable. BGOW-001.49,
BGOW-001.54 and BGOW-001.44 own the corresponding qualification evidence.
