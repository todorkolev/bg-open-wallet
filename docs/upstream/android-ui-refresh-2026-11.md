# Android wallet UI upstream refresh

[Upstream catalog](README.md) · [Source baseline decision](../governance/decisions/DEC-002.md)

The configured-branch commits below were verified in shallow upstream clones
on 2026-11-26. These pins are references for the Android UI fast track.

## Refreshed gitlinks

| Repository path | Previous commit | Refreshed commit | Configured branch | Release reference |
|---|---|---|---|---|
| `upstream/eu-digital-identity-wallet/eudi-app-android-wallet-ui` | `5657268d788ffe5dc1291d6c203fde03dec475bf` | `0eca673beabb12b389795f06907c992d2cf45761` | `main` | [2026.10.43-Demo](https://github.com/eu-digital-identity-wallet/eudi-app-android-wallet-ui/releases/tag/Wallet/Demo_Version%3D2026.10.43-Demo_Build%3D43) |
| `upstream/eu-digital-identity-wallet/eudi-lib-android-wallet-core` | `9f630067fafddd34dc7df4d5e5f143af9dd17141` | `d5e2c51ce594c976e3e4955415dee40ba8a5d50e` | `main` | [v0.32.0](https://github.com/eu-digital-identity-wallet/eudi-lib-android-wallet-core/releases/tag/v0.32.0) at the refreshed commit |
| `upstream/eu-digital-identity-wallet/eudi-lib-android-rqes-ui` | `a9832654cb5eaba914e583dbb1fc31c1c16c8cee` | `cc50a9711a33f3dbb6c2398b6397b1936ddac884` | `main` | [v0.4.4](https://github.com/eu-digital-identity-wallet/eudi-lib-android-rqes-ui/releases/tag/v0.4.4) |
| `upstream/member-states/sweden/wallet-app-android` | `4beb6de24524e4deb76751e89c5d2c13250e382d` | `173cc29da53b0d201ac812a608da1282e99dd89d` | `main` | [v0.0.20](https://github.com/diggsweden/wallet-app-android/tree/v0.0.20) |
| `upstream/member-states/greece/eudi-app-android-wallet-ui` | `b1fb03fecaa2476898d5e0e1f11c3e9d6374b5fe` | `ccf4b5f3b44cc4af0f8fd5ff8f2b2ae006f5bc7d` | `deploy-okeanos-v10` | [latest](https://github.com/grnet/eudi-app-android-wallet-ui/releases/tag/latest) |
| `upstream/member-states/netherlands/nl-wallet` | `c3ba645411eb5f811db129cd89e58d18b2bd5196` | `c964d4f9f5e7439d86f5cbc56ab0c56d99246d19` | `main` | [v0.7.2](https://github.com/MinBZK/nl-wallet/tree/v0.7.2) |

The archived EUDI Document Manager stays pinned to
`7802770554ab74416b074b9a98716b184405ae80` and ISO 18013 Data Transfer to
`1e953c0818301e2b75aaa80d763a188445e229c2`. Their responsibilities moved into
EUDI Wallet Core.

## Strategy A

Adapt selected stateless Compose layouts and widgets over BGOW's `:app-and`
core. Use EUDI UI `main` at `0eca673beabb12b389795f06907c992d2cf45761` for
screen and navigation behavior, `2026.10.43-Demo` at
`4b295477f69351c1015ae253006bf240dd02d8ef` for widgets aligned with BGOW's
Compose and Material3 versions, and Sweden's Android wallet at
`173cc29da53b0d201ac812a608da1282e99dd89d` for UI patterns. BGOW owns
navigation, state, platform adapters and demo data. Embedding EUDI Wallet Core
would duplicate issuance, custody and presentation, and bring in a newer
Multipaz line and its own dependency graph.

## Licenses and privacy

| Source | License at the referenced commit |
|---|---|
| EUDI Android Wallet UI | [EUPL-1.2 on main](https://github.com/eu-digital-identity-wallet/eudi-app-android-wallet-ui/blob/0eca673beabb12b389795f06907c992d2cf45761/LICENSE.txt) and [on the demo tag](https://github.com/eu-digital-identity-wallet/eudi-app-android-wallet-ui/blob/4b295477f69351c1015ae253006bf240dd02d8ef/LICENSE.txt) |
| EUDI Android Wallet Core | [Apache-2.0](https://github.com/eu-digital-identity-wallet/eudi-lib-android-wallet-core/blob/d5e2c51ce594c976e3e4955415dee40ba8a5d50e/LICENSE) |
| EUDI Android rQES UI | [Apache-2.0](https://github.com/eu-digital-identity-wallet/eudi-lib-android-rqes-ui/blob/cc50a9711a33f3dbb6c2398b6397b1936ddac884/LICENSE) |
| Sweden Android wallet | [EUPL-1.2 for selected Kotlin source](https://github.com/diggsweden/wallet-app-android/blob/173cc29da53b0d201ac812a608da1282e99dd89d/LICENSES/EUPL-1.2.txt). Fonts and assets have separate terms. |
| Greece Android wallet UI | [EUPL-1.2](https://github.com/grnet/eudi-app-android-wallet-ui/blob/ccf4b5f3b44cc4af0f8fd5ff8f2b2ae006f5bc7d/LICENSE.txt) |
| Netherlands NL Wallet | [EUPL-1.2 for code, CC0-1.0 for documentation, with exceptions under `non-free`](https://github.com/MinBZK/nl-wallet/blob/c964d4f9f5e7439d86f5cbc56ab0c56d99246d19/LICENSE.md) |
| Archived EUDI Document Manager | [Apache-2.0](https://github.com/eu-digital-identity-wallet/eudi-lib-android-wallet-document-manager/blob/7802770554ab74416b074b9a98716b184405ae80/LICENSE) |
| Archived EUDI ISO 18013 Data Transfer | [Apache-2.0](https://github.com/eu-digital-identity-wallet/eudi-lib-android-iso18013-data-transfer/blob/1e953c0818301e2b75aaa80d763a188445e229c2/LICENSE) |

Record the exact origin commit and path and retain applicable notices for each
adapted file. The UI port calls for zero analytics and screen telemetry.
Exclude Play Services (including the credential registry), Google Services and
Firebase wiring, Sweden's ML Kit bridge, Timber and FileLogger, and Koin. Use
explicit dependencies and BGOW's allowlisted, redacted diagnostics. Inspect the
dependency graph and merged manifests of debug and release builds for these
exclusions.
