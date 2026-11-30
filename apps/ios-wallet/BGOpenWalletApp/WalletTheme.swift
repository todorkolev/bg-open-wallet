import SwiftUI
import IOSWalletCore

struct WalletLanguageKey: EnvironmentKey {
    static let defaultValue = WalletLocale.en
}

private struct WalletEnrollmentKeysKey: EnvironmentKey {
    static let defaultValue: EnrollmentKeyStaging? = nil
}

extension EnvironmentValues {
    var walletLanguage: WalletLocale {
        get { self[WalletLanguageKey.self] }
        set { self[WalletLanguageKey.self] = newValue }
    }

    var walletEnrollmentKeys: EnrollmentKeyStaging? {
        get { self[WalletEnrollmentKeysKey.self] }
        set { self[WalletEnrollmentKeysKey.self] = newValue }
    }
}

func walletText(_ key: String, _ language: WalletLocale, fallback: String? = nil) -> String {
    let code = language == .bg ? "bg" : "en"
    let fallback = fallback ?? (language == .bg ? "Няма наличен текст" : "Text unavailable")
    guard let path = Bundle.main.path(forResource: code, ofType: "lproj"), let bundle = Bundle(path: path)
    else { return fallback }
    return bundle.localizedString(forKey: key, value: fallback, table: nil)
}

struct WalletLabel: View {
    @Environment(\.walletLanguage) private var language
    let key: String
    init(_ key: String) { self.key = key }
    var body: some View { Text(walletText(key, language)) }
}

enum WalletAppearance: String, CaseIterable {
    case system
    case light
    case dark

    var colorScheme: ColorScheme? {
        switch self {
        case .system: nil
        case .light: .light
        case .dark: .dark
        }
    }
}

enum WalletTheme {
    static let navy = Color(red: 0.075, green: 0.149, blue: 0.290)
    static let navyLight = Color(red: 0.118, green: 0.243, blue: 0.459)
    static let mint = Color(red: 0.718, green: 0.945, blue: 0.847)
    static let ice = Color(red: 0.878, green: 0.918, blue: 0.992)
    static let teal = Color(red: 0.078, green: 0.376, blue: 0.302)
    static let emeraldStart = Color(red: 0.055, green: 0.294, blue: 0.231)
    static let emeraldEnd = Color(red: 0.090, green: 0.431, blue: 0.341)
    static let slateStart = Color(red: 0.141, green: 0.188, blue: 0.298)
    static let slateEnd = Color(red: 0.227, green: 0.294, blue: 0.447)

    static func accent(_ scheme: ColorScheme) -> Color { scheme == .dark ? mint : Color(red: 0.137, green: 0.267, blue: 0.467) }
    static func canvas(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(red: 0.063, green: 0.094, blue: 0.153) : Color(red: 0.961, green: 0.969, blue: 0.988)
    }
}

struct WalletPage<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    private let content: Content
    init(@ViewBuilder content: () -> Content) { self.content = content() }

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 16) { content }
                .padding(.horizontal, 18)
                .padding(.vertical, 20)
                .frame(maxWidth: 720)
                .frame(maxWidth: .infinity)
        }
        .background(WalletTheme.canvas(scheme))
        .scrollDismissesKeyboard(.interactively)
    }
}

struct WalletCard<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    private let content: Content
    init(@ViewBuilder content: () -> Content) { self.content = content() }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) { content }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(scheme == .dark ? Color(red: 0.10, green: 0.16, blue: 0.22) : .white,
                        in: RoundedRectangle(cornerRadius: 20))
            .overlay(RoundedRectangle(cornerRadius: 20).strokeBorder(.primary.opacity(0.08)))
    }
}

struct WalletAction: View {
    let key: String
    var icon: String? = nil
    var prominent = true
    var disabled = false
    let action: () -> Void

    var body: some View {
        if prominent { button.buttonStyle(.borderedProminent) }
        else { button.buttonStyle(.bordered) }
    }

    private var button: some View {
        Button(action: action) {
            HStack {
                if let icon { Image(systemName: icon).accessibilityHidden(true) }
                WalletLabel(key).fontWeight(.semibold)
            }
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity, minHeight: 44)
        }
        .buttonBorderShape(.roundedRectangle(radius: 12))
        .disabled(disabled)
        .accessibilityIdentifier(key)
    }
}

struct WalletSectionTitle: View {
    let key: String
    init(_ key: String) { self.key = key }
    var body: some View {
        WalletLabel(key).font(.title3.bold()).accessibilityAddTraits(.isHeader)
    }
}

struct WalletRow: View {
    let key: String
    let icon: String
    var badgeKey: String? = nil
    var disabled = false
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: disabled ? "lock" : icon)
                    .frame(width: 28)
                    .foregroundStyle(disabled ? .secondary : .primary)
                    .accessibilityHidden(true)
                WalletLabel(key)
                    .font(.body.weight(.medium))
                    .foregroundStyle(disabled ? .secondary : .primary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if let badgeKey {
                    WalletLabel(badgeKey)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Image(systemName: "chevron.forward")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                }
            }
            .frame(minHeight: 44)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(disabled)
        .accessibilityIdentifier(key)
    }
}

struct WalletField: View {
    let key: String
    let value: String
    var fallbackLabel: String? = nil
    @Environment(\.walletLanguage) private var language

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(walletText(key, language, fallback: fallbackLabel)).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Text(verbatim: value).font(.body).fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
}

struct WalletDecision: View {
    let allow: Bool
    var busy: Bool = false
    let didDeny: () -> Void
    let didAllow: () -> Void
    @Environment(\.dynamicTypeSize) private var size

    var body: some View {
        let layout = size.isAccessibilitySize ? AnyLayout(VStackLayout(spacing: 12)) : AnyLayout(HStackLayout(spacing: 12))
        layout {
            WalletAction(key: "action.deny", prominent: false, disabled: busy, action: didDeny)
            WalletAction(key: "action.allow", prominent: false, disabled: !allow || busy, action: didAllow)
        }
    }
}

func isValidWalletPassphrase(_ value: String) -> Bool {
    let scalars = value.precomposedStringWithCanonicalMapping.unicodeScalars
    return (14...128).contains(scalars.count) && scalars.allSatisfy { scalar in
        !(0x00...0x1f).contains(scalar.value) && !(0x7f...0x9f).contains(scalar.value)
    }
}

struct WalletStatus: View {
    let key: String
    let icon: String
    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 9) {
            Image(systemName: icon).accessibilityHidden(true)
            WalletLabel(key).font(.subheadline.weight(.semibold))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}
