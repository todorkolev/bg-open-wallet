#if canImport(SwiftUI)
import SwiftUI
import IOSWalletCore

/// The SwiftUI shell renders only the portable core's closed surface allowlist.
/// It has no certification model, image, external link, clipboard or share API.
struct ContentView: View {
    private let elements = WalletShell.render(
        locale: Locale.current.language.languageCode?.identifier == "bg" ? .bg : .en,
        flow: .unitActivation,
        certification: .absent
    )

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            ForEach(Array(elements.enumerated()), id: \.offset) { _, element in
                Text(element.text)
                    .accessibilityLabel(element.accessibilityLabel)
                    .accessibilityValue(element.accessibilityValue ?? "")
                    .accessibilityAddTraits(element.role == .header ? .isHeader : [])
            }
        }
        .padding()
        .dynamicTypeSize(.xSmall ... .accessibility5)
    }
}
#endif
