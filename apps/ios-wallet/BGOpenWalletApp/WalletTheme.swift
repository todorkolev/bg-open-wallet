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

enum WalletTheme {
    static let navy = Color(red: 0.07, green: 0.17, blue: 0.27)
    static let mint = Color(red: 0.63, green: 0.90, blue: 0.78)
    static let teal = Color(red: 0.00, green: 0.36, blue: 0.30)

    static func accent(_ scheme: ColorScheme) -> Color { scheme == .dark ? mint : teal }
    static func canvas(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color(red: 0.05, green: 0.09, blue: 0.14) : Color(red: 0.94, green: 0.97, blue: 0.97)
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
    let didDeny: () -> Void
    let didAllow: () -> Void
    @Environment(\.dynamicTypeSize) private var size

    var body: some View {
        let layout = size.isAccessibilitySize ? AnyLayout(VStackLayout(spacing: 12)) : AnyLayout(HStackLayout(spacing: 12))
        layout {
            WalletAction(key: "action.deny", prominent: false, action: didDeny)
            WalletAction(key: "action.allow", prominent: false, disabled: !allow, action: didAllow)
        }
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
