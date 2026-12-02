import Foundation

/// A QR code read by the wallet camera: an ISO/IEC 18013-5 `mdoc:` device engagement or an
/// OpenID4VP request (`openid4vp://` / `mdoc-openid4vp://`).
public enum ScannedEngagement: Equatable, Sendable {
    case mdocDeviceEngagement(rawURI: String, cbor: Data)
    case openID4VPRequest(rawURI: String, clientID: String, requestURI: String?, hasRequestObject: Bool)
}

/// Strict validator for scanned engagement URIs. Anything else is refused before it reaches a flow.
public enum EngagementURIParser {
    public static let maxURILength = 8_192
    public static let maxMdocCBORBytes = 4_096

    public static func parse(_ raw: String) throws -> ScannedEngagement {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        try requireContract((1...maxURILength).contains(text.utf8.count), "Engagement URI length out of bounds")
        try requireContract(!text.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7f },
                            "Engagement URI contains control characters")
        if text.hasPrefix("mdoc:") { return try parseMdoc(text) }
        if text.hasPrefix("openid4vp://") || text.hasPrefix("mdoc-openid4vp://") { return try parseOpenID4VP(text) }
        throw WalletContractError.rejected("Unsupported engagement URI scheme")
    }

    private static func parseMdoc(_ text: String) throws -> ScannedEngagement {
        let encoded = String(text.dropFirst("mdoc:".count))
        try requireContract(fullyMatches(encoded, "[A-Za-z0-9_-]+"), "mdoc engagement is not unpadded base64url")
        let cbor = try WalletEncoding.decodeBase64URL(encoded, field: "mdoc engagement")
        try requireContract((1...maxMdocCBORBytes).contains(cbor.count), "mdoc engagement size out of bounds")
        var cursor = MdocCBORCursor(cbor)
        let engagement = try cursor.readIntMap()
        try requireContract(try MdocCBORCursor.onlyText(try requiredField(engagement[0])) == "1.0",
                            "Unsupported DeviceEngagement version")
        try requireContract(engagement[1] != nil, "DeviceEngagement has no security element")
        return .mdocDeviceEngagement(rawURI: text, cbor: cbor)
    }

    private static func parseOpenID4VP(_ text: String) throws -> ScannedEngagement {
        guard let components = URLComponents(string: text), let items = components.queryItems, !items.isEmpty
        else { throw WalletContractError.rejected("OpenID4VP URI has no query parameters") }
        var parameters: [String: String] = [:]
        for item in items {
            guard !item.name.isEmpty, let value = item.value else {
                throw WalletContractError.rejected("Malformed OpenID4VP query parameter")
            }
            try requireContract(parameters.updateValue(value, forKey: item.name) == nil, "Duplicate OpenID4VP parameter")
        }
        guard let clientID = parameters["client_id"], !clientID.trimmingCharacters(in: .whitespaces).isEmpty
        else { throw WalletContractError.rejected("OpenID4VP URI is missing client_id") }
        let requestURI = parameters["request_uri"].flatMap { $0.isEmpty ? nil : $0 }
        let requestObject = parameters["request"].flatMap { $0.isEmpty ? nil : $0 }
        try requireContract(requestURI != nil || requestObject != nil, "OpenID4VP URI has no request")
        if let requestURI {
            guard let target = URLComponents(string: requestURI), target.scheme == "https",
                  let host = target.host, !host.isEmpty, target.user == nil, target.password == nil
            else { throw WalletContractError.rejected("OpenID4VP request_uri must be https") }
        }
        if let requestObject {
            try requireContract(fullyMatches(requestObject, "[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+"),
                                "OpenID4VP request is not a compact JWS")
        }
        return .openID4VPRequest(rawURI: text, clientID: clientID, requestURI: requestURI,
                                 hasRequestObject: requestObject != nil)
    }

    private static func requiredField(_ value: Data?) throws -> Data {
        guard let value else { throw WalletContractError.rejected("Required CBOR field is absent") }
        return value
    }
}
