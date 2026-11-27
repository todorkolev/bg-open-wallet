package bg.openwallet.synthetic.wallet.demo

import bg.openwallet.synthetic.wallet.gateway.FullIssuer

// Keep the legacy storage names for existing encrypted synthetic vaults.
internal enum class DemoIssuer(val descriptor: FullIssuer) {
    MEMBERSHIP_A(FullIssuer("synthetic-membership-a", "membership.issuer.bg-open-wallet.test", "BG",
        "Synthetic BG Membership Issuer A", "membership_a")),
    MEMBERSHIP_B(FullIssuer("synthetic-membership-b", "membership.issuer.bg-open-wallet.test", "BG",
        "Synthetic BG Membership Issuer B", "membership_b")),
    CROSS_BORDER(FullIssuer("synthetic-foreign-issuer", "matching.source.bg-open-wallet.test", "EU",
        "Synthetic Foreign EU Issuer", "cross_border")),
}
