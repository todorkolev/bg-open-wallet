import Foundation

/// Maps failures from wallet operations and stored receipts to the localization catalogue.
public enum WalletIssuePresentation {
    public static let unexpectedCode = "UNEXPECTED_WALLET_ERROR"
    static let networkCode = "NETWORK_UNAVAILABLE"

    public static func localizationKey(for code: String) -> String {
        if codes.contains(code) { return "error." + code }
        return "error." + unexpectedCode
    }

    static func code(for error: any Error) -> String {
        if let typed = error as? WalletIssue { return typed.rawValue }
        if let typed = error as? MigrationReason { return typed.rawValue }
        if let typed = error as? LiveWalletError { return typed.rawValue }
        if let typed = error as? CatalogueAdmissionError { return "CATALOGUE_" + typed.rawValue }
        if let urlError = error as? URLError {
            switch urlError.code {
            case .timedOut, .cannotFindHost, .cannotConnectToHost, .networkConnectionLost, .notConnectedToInternet:
                return networkCode
            default: break
            }
        }
        if error is DemoWalletStorageError { return WalletIssue.storage.rawValue }
        return unexpectedCode
    }

    private static let codes = Set(
        WalletIssue.allCases.map(\.rawValue) + MigrationReason.allCases.map(\.rawValue) +
            LiveWalletError.allCases.map(\.rawValue) + CatalogueAdmissionError.allCases.map { "CATALOGUE_" + $0.rawValue } +
            [networkCode]
    )
}
