import Foundation

#if canImport(Security) && !os(Linux)
import Security
#endif

#if os(Linux)

@_silgen_name("d2i_X509") private func oid4vpD2IX509(
  _ certificate: UnsafeMutablePointer<OpaquePointer?>?,
  _ input: UnsafeMutablePointer<UnsafePointer<UInt8>?>?, _ count: Int
) -> OpaquePointer?
@_silgen_name("i2d_X509") private func oid4vpI2DX509(
  _ certificate: OpaquePointer?, _ output: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?
) -> Int32
@_silgen_name("X509_free") private func oid4vpX509Free(_ certificate: OpaquePointer?)
@_silgen_name("X509_get_pubkey") private func oid4vpX509GetPublicKey(_ certificate: OpaquePointer?)
  -> OpaquePointer?
@_silgen_name("X509_verify") private func oid4vpX509Verify(
  _ certificate: OpaquePointer?, _ key: OpaquePointer?
) -> Int32
@_silgen_name("X509_get_subject_name") private func oid4vpX509Subject(_ certificate: OpaquePointer?)
  -> OpaquePointer?
@_silgen_name("X509_get_issuer_name") private func oid4vpX509Issuer(_ certificate: OpaquePointer?)
  -> OpaquePointer?
@_silgen_name("X509_NAME_cmp") private func oid4vpX509NameCompare(
  _ left: OpaquePointer?, _ right: OpaquePointer?
) -> Int32
@_silgen_name("X509_check_ca") private func oid4vpX509CheckCA(_ certificate: OpaquePointer?)
  -> Int32
@_silgen_name("X509_get_key_usage") private func oid4vpX509KeyUsage(_ certificate: OpaquePointer?)
  -> UInt32
@_silgen_name("OBJ_txt2obj") private func oid4vpObjectTextToObject(
  _ text: UnsafePointer<CChar>?, _ namesAllowed: Int32
) -> OpaquePointer?
@_silgen_name("ASN1_OBJECT_free") private func oid4vpASN1ObjectFree(_ object: OpaquePointer?)
@_silgen_name("X509_get_ext_by_OBJ") private func oid4vpX509ExtensionIndex(
  _ certificate: OpaquePointer?, _ object: OpaquePointer?, _ lastPosition: Int32
) -> Int32
@_silgen_name("X509_get_ext") private func oid4vpX509Extension(
  _ certificate: OpaquePointer?, _ index: Int32
) -> OpaquePointer?
@_silgen_name("X509_EXTENSION_get_data") private func oid4vpX509ExtensionData(
  _ extensionValue: OpaquePointer?
) -> OpaquePointer?
@_silgen_name("ASN1_STRING_get0_data") private func oid4vpASN1StringData(
  _ string: OpaquePointer?
) -> UnsafePointer<UInt8>?
@_silgen_name("ASN1_STRING_length") private func oid4vpASN1StringLength(_ string: OpaquePointer?)
  -> Int32
@_silgen_name("i2d_PUBKEY") private func oid4vpI2DPublicKey(
  _ key: OpaquePointer?, _ output: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>?
) -> Int32
@_silgen_name("EVP_PKEY_free") private func oid4vpEVPKeyFree(_ key: OpaquePointer?)
@_silgen_name("X509_STORE_new") private func oid4vpStoreNew() -> OpaquePointer?
@_silgen_name("X509_STORE_free") private func oid4vpStoreFree(_ store: OpaquePointer?)
@_silgen_name("X509_STORE_add_cert") private func oid4vpStoreAddCertificate(
  _ store: OpaquePointer?, _ certificate: OpaquePointer?
) -> Int32
@_silgen_name("OPENSSL_sk_new_null") private func oid4vpStackNew() -> OpaquePointer?
@_silgen_name("OPENSSL_sk_push") private func oid4vpStackPush(
  _ stack: OpaquePointer?, _ value: OpaquePointer?
) -> Int32
@_silgen_name("OPENSSL_sk_free") private func oid4vpStackFree(_ stack: OpaquePointer?)
@_silgen_name("X509_STORE_CTX_new") private func oid4vpStoreContextNew() -> OpaquePointer?
@_silgen_name("X509_STORE_CTX_free") private func oid4vpStoreContextFree(_ context: OpaquePointer?)
@_silgen_name("X509_STORE_CTX_init") private func oid4vpStoreContextInitialize(
  _ context: OpaquePointer?, _ store: OpaquePointer?, _ certificate: OpaquePointer?,
  _ chain: OpaquePointer?
) -> Int32
@_silgen_name("X509_STORE_CTX_set_time") private func oid4vpStoreContextSetTime(
  _ context: OpaquePointer?, _ flags: UInt64, _ time: Int)
@_silgen_name("X509_verify_cert") private func oid4vpVerifyCertificate(_ context: OpaquePointer?)
  -> Int32
@_silgen_name("X509_STORE_CTX_get0_param") private func oid4vpStoreContextParameters(
  _ context: OpaquePointer?
) -> OpaquePointer?
@_silgen_name("X509_VERIFY_PARAM_set_flags") private func oid4vpVerificationParametersSetFlags(
  _ parameters: OpaquePointer?, _ flags: UInt64
) -> Int32

#endif

public enum OpenID4VPRejection: String, CaseIterable, Sendable {
  case jarAbsent = "JAR_ABSENT"
  case jarUnparseable = "JAR_UNPARSEABLE"
  case jarUnsigned = "JAR_UNSIGNED"
  case jarSignatureInvalid = "JAR_SIGNATURE_INVALID"
  case x5cAbsent = "X5C_ABSENT"
  case x5cChainInvalid = "X5C_CHAIN_INVALID"
  case x5cRootIncluded = "X5C_ROOT_INCLUDED"
  case kidProhibited = "KID_PROHIBITED"
  case clientIDDigestMismatch = "CLIENT_ID_DIGEST_MISMATCH"
  case projectionSignatureInvalid = "PROJECTION_SIGNATURE_INVALID"
  case leafDERBindingMismatch = "LEAF_DER_BINDING_MISMATCH"
  case leafSPKIBindingMismatch = "LEAF_SPKI_BINDING_MISMATCH"
  case certificatePolicyMismatch = "CERTIFICATE_POLICY_MISMATCH"
  case requestURIMismatch = "REQUEST_URI_MISMATCH"
  case requestProfileMismatch = "REQUEST_PROFILE_MISMATCH"
  case certificateStale = "CERTIFICATE_STALE"
  case certificateRevoked = "CERTIFICATE_REVOKED"
  case iatMissing = "IAT_MISSING"
  case expMissing = "EXP_MISSING"
  case expNotIATPlus300 = "EXP_NOT_IAT_PLUS_300"
  case iatInFuture = "IAT_IN_FUTURE"
  case requestObjectExpired = "REQUEST_OBJECT_EXPIRED"
  case dcqlNotSatisfied = "DCQL_NOT_SATISFIED"
  case unsupportedResponseAlgorithm = "UNSUPPORTED_RESPONSE_ALGORITHM"
  case unsupportedResponseCurve = "UNSUPPORTED_RESPONSE_CURVE"
  case responseEncryptionDowngrade = "RESPONSE_ENCRYPTION_DOWNGRADE"
}

public struct OpenID4VPRefusal: Error, Equatable, CustomStringConvertible {
  public let reason: OpenID4VPRejection
  public var description: String { reason.rawValue }
}

public enum AccessCertificateStatus: String, Sendable {
  case current = "CURRENT"
  case revoked = "REVOKED"
}

public struct SignedRelyingPartyProjection: Sendable {
  public let rpID: String
  public let serviceID: String
  public let serviceInstanceID: String
  public let intendedUse: String
  public let policyVersion: String
  public let responseURIPrefix: String
  public let allowedAttributes: Set<String>
  public let pidAuthorityKeyIdentifier: Data
  public let leafDERSHA256: String
  public let leafSPKISHA256: String
  public let validFrom: Int64
  public let validUntil: Int64
  public let certificateStatus: AccessCertificateStatus
  public let signerPublicKey: WalletECPublicKey
  public let signature: Data

  public init(
    rpID: String, serviceID: String, serviceInstanceID: String, intendedUse: String,
    policyVersion: String, responseURIPrefix: String, allowedAttributes: Set<String>,
    pidAuthorityKeyIdentifier: Data, leafDERSHA256: String, leafSPKISHA256: String,
    validFrom: Int64, validUntil: Int64, certificateStatus: AccessCertificateStatus,
    signerPublicKey: WalletECPublicKey, signature: Data
  ) {
    self.rpID = rpID
    self.serviceID = serviceID
    self.serviceInstanceID = serviceInstanceID
    self.intendedUse = intendedUse
    self.policyVersion = policyVersion
    self.responseURIPrefix = responseURIPrefix
    self.allowedAttributes = allowedAttributes
    self.pidAuthorityKeyIdentifier = pidAuthorityKeyIdentifier
    self.leafDERSHA256 = leafDERSHA256
    self.leafSPKISHA256 = leafSPKISHA256
    self.validFrom = validFrom
    self.validUntil = validUntil
    self.certificateStatus = certificateStatus
    self.signerPublicKey = signerPublicKey
    self.signature = signature
  }
}

public struct OpenID4VPTrust: Sendable {
  public let acceptedRootDER: Data
  public let projection: SignedRelyingPartyProjection
  public init(acceptedRootDER: Data, projection: SignedRelyingPartyProjection) {
    self.acceptedRootDER = acceptedRootDER
    self.projection = projection
  }
}

public struct ValidatedOpenID4VPRequest: Sendable {
  public let issuedAt: Int64
  public let expiresAt: Int64
  public let clientID: String
  public let nonce: String
  public let state: String
  public let responseURI: String
  public let responseKeyID: String
  public let responsePublicKey: WalletECPublicKey
  public let requestedClaims: Set<String>
}

public enum OpenID4VPRequestValidator {
  private static let ttl: Int64 = 300
  static let claims = ["family_name", "given_name", "personal_administrative_number"]
  private static let requestURIPrefix = "https://egov-login.rp.bg-open-wallet.test/oid4vp/request/"
  private static let headerFields: Set<String> = ["alg", "typ", "x5c"]

  public static func validate(
    requestURI: String, invocationClientID: String, jarBytes: Data, trust: OpenID4VPTrust,
    trustedNow: Int64
  ) throws -> ValidatedOpenID4VPRequest {
    if jarBytes.isEmpty { throw refusal(.jarAbsent) }
    guard requestURI.hasPrefix(requestURIPrefix) else {
      throw refusal(.requestURIMismatch)
    }
    let requestID = String(requestURI.dropFirst(requestURIPrefix.count))
    guard (1...128).contains(requestID.count),
      requestID.unicodeScalars.allSatisfy({
        ("A"..."Z").contains($0) || ("a"..."z").contains($0) || ("0"..."9").contains($0)
          || $0 == "-" || $0 == "_"
      })
    else {
      throw refusal(.requestURIMismatch)
    }
    let compact = try parseCompact(jarBytes)
    let header = try parseObject(compact.header)
    if header["kid"] != nil { throw refusal(.kidProhibited) }
    guard Set(header.keys) == headerFields, try string(header, "alg") == "ES256",
      try string(header, "typ") == "oauth-authz-req+jwt"
    else { throw refusal(.jarUnparseable) }
    let x5cStrings = try stringArray(header, "x5c")
    if x5cStrings.isEmpty { throw refusal(.x5cAbsent) }
    let certificateBytes = try x5cStrings.map(decodeStandardBase64)
    if certificateBytes.contains(trust.acceptedRootDER) { throw refusal(.x5cRootIncluded) }
    let payload = try parseObject(compact.payload)
    guard payload["iat"] != nil else { throw refusal(.iatMissing) }
    guard payload["exp"] != nil else { throw refusal(.expMissing) }
    let iat = try int64(payload, "iat")
    let exp = try int64(payload, "exp")
    let (expectedExp, overflow) = iat.addingReportingOverflow(ttl)
    if overflow || exp != expectedExp { throw refusal(.expNotIATPlus300) }
    if iat > trustedNow { throw refusal(.iatInFuture) }
    if trustedNow >= exp { throw refusal(.requestObjectExpired) }
    let leafSPKI = try OpenID4VPX509.validate(
      chainWithoutRoot: certificateBytes, acceptedRootDER: trust.acceptedRootDER,
      intervalStart: iat, intervalEnd: exp)
    let projection = trust.projection
    try verifyProjection(projection)
    if projection.certificateStatus == .revoked { throw refusal(.certificateRevoked) }
    if !(projection.validFrom..<projection.validUntil).contains(trustedNow) {
      throw refusal(.certificateStale)
    }
    if projection.leafDERSHA256 != (try WalletEncoding.sha256Hex(certificateBytes[0])) {
      throw refusal(.leafDERBindingMismatch)
    }
    if projection.leafSPKISHA256 != (try WalletEncoding.sha256Hex(leafSPKI)) {
      throw refusal(.leafSPKIBindingMismatch)
    }
    if !validPolicyProjection(projection) { throw refusal(.certificatePolicyMismatch) }
    let leafPublicKey = try WalletECDSA.publicKey(fromSPKI: leafSPKI)
    if !WalletECDSA.verifyRaw(
      compact.signature, data: compact.signingInput, publicKey: leafPublicKey)
    {
      throw refusal(.jarSignatureInvalid)
    }
    let clientID = try string(payload, "client_id")
    let expectedClientID =
      "x509_hash:\(WalletEncoding.base64URL(try WalletCrypto.sha256(certificateBytes[0])))"
    if clientID != expectedClientID || invocationClientID != expectedClientID {
      throw refusal(.clientIDDigestMismatch)
    }
    let responseURI = try string(payload, "response_uri")
    if try string(payload, "aud") != "https://self-issued.me/v2"
      || string(payload, "response_type") != "vp_token"
      || string(payload, "response_mode") != "direct_post.jwt"
      || responseURI != projection.responseURIPrefix + requestID
    {
      throw refusal(.requestProfileMismatch)
    }
    try validateDCQL(try object(payload, "dcql_query"), projection: projection)
    let responseKey = try validateClientMetadata(try object(payload, "client_metadata"))
    let nonce = try string(payload, "nonce")
    let state = try string(payload, "state")
    _ = try exactBase64URL(nonce, bytes: 32, reason: .jarUnparseable)
    _ = try exactBase64URL(state, bytes: 32, reason: .jarUnparseable)
    return ValidatedOpenID4VPRequest(
      issuedAt: iat, expiresAt: exp, clientID: clientID, nonce: nonce, state: state,
      responseURI: responseURI, responseKeyID: responseKey.0, responsePublicKey: responseKey.1,
      requestedClaims: Set(claims))
  }

  private struct CompactJWS {
    let header: Data
    let payload: Data
    let signature: Data
    let signingInput: Data
  }

  private static func parseCompact(_ bytes: Data) throws -> CompactJWS {
    guard let text = String(data: bytes, encoding: .ascii), Data(text.utf8) == bytes else {
      throw refusal(.jarUnparseable)
    }
    let parts = text.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 3, !parts[0].isEmpty, !parts[1].isEmpty else {
      throw refusal(.jarUnparseable)
    }
    if parts[2].isEmpty { throw refusal(.jarUnsigned) }
    do {
      let signature = try WalletEncoding.decodeBase64URL(String(parts[2]), field: "JAR signature")
      if signature.count != 64 { throw refusal(.jarSignatureInvalid) }
      return CompactJWS(
        header: try WalletEncoding.decodeBase64URL(String(parts[0]), field: "JAR header"),
        payload: try WalletEncoding.decodeBase64URL(String(parts[1]), field: "JAR payload"),
        signature: signature, signingInput: Data("\(parts[0]).\(parts[1])".utf8))
    } catch let error as OpenID4VPRefusal { throw error } catch { throw refusal(.jarUnparseable) }
  }

  private static func parseObject(_ bytes: Data) throws -> [String: Any] {
    do { return try CanonicalJSON.parseObject(bytes, field: "JAR JSON") } catch {
      throw refusal(.jarUnparseable)
    }
  }

  private static func decodeStandardBase64(_ value: String) throws -> Data {
    guard !value.isEmpty, let result = Data(base64Encoded: value),
      result.base64EncodedString() == value
    else { throw refusal(.jarUnparseable) }
    return result
  }

  private static func verifyProjection(_ projection: SignedRelyingPartyProjection) throws {
    let payload = try projectionPayload(projection)
    if projection.signature.count != 64
      || !WalletECDSA.verifyRaw(
        projection.signature, data: payload, publicKey: projection.signerPublicKey)
    {
      throw refusal(.projectionSignatureInvalid)
    }
  }

  private static func projectionPayload(_ p: SignedRelyingPartyProjection) throws -> Data {
    try CanonicalJSON.encode([
      "allowed_attributes": p.allowedAttributes.sorted(),
      "certificate_status": p.certificateStatus.rawValue, "domain": "BGOW_SIGNED_RP_PROJECTION_V1",
      "intended_use": p.intendedUse, "leaf_der_sha256": p.leafDERSHA256,
      "leaf_spki_sha256": p.leafSPKISHA256,
      "pid_authority_key_identifier": WalletEncoding.base64URL(p.pidAuthorityKeyIdentifier),
      "policy_version": p.policyVersion, "response_uri_prefix": p.responseURIPrefix,
      "rp_id": p.rpID, "service_id": p.serviceID, "service_instance_id": p.serviceInstanceID,
      "valid_from": p.validFrom, "valid_until": p.validUntil,
    ])
  }

  private static func validPolicyProjection(_ p: SignedRelyingPartyProjection) -> Bool {
    !p.rpID.isEmpty && !p.serviceID.isEmpty && !p.serviceInstanceID.isEmpty
      && !p.intendedUse.isEmpty && !p.policyVersion.isEmpty
      && p.responseURIPrefix == "https://egov-login.rp.bg-open-wallet.test/oid4vp/response/"
      && p.allowedAttributes == Set(claims) && !p.pidAuthorityKeyIdentifier.isEmpty
      && p.validFrom < p.validUntil
  }

  private static func validateDCQL(_ dcql: [String: Any], projection: SignedRelyingPartyProjection)
    throws
  {
    do {
      guard Set(dcql.keys) == ["credentials"], let credentials = dcql["credentials"] as? [Any],
        credentials.count == 1, let credential = credentials[0] as? [String: Any],
        Set(credential.keys) == ["claims", "format", "id", "meta", "trusted_authorities"],
        try string(credential, "format") == "dc+sd-jwt", try string(credential, "id") == "pid"
      else { throw refusal(.dcqlNotSatisfied) }
      let meta = try object(credential, "meta")
      guard Set(meta.keys) == ["vct_values"],
        try stringArray(meta, "vct_values") == ["urn:eudi:pid:1"]
      else { throw refusal(.dcqlNotSatisfied) }
      guard let authorities = credential["trusted_authorities"] as? [Any], authorities.count == 1,
        let authority = authorities[0] as? [String: Any],
        Set(authority.keys) == ["type", "values"], try string(authority, "type") == "aki",
        try stringArray(authority, "values") == [
          WalletEncoding.base64URL(projection.pidAuthorityKeyIdentifier)
        ]
      else { throw refusal(.dcqlNotSatisfied) }
      guard let claimRows = credential["claims"] as? [Any] else { throw refusal(.dcqlNotSatisfied) }
      let requested = try claimRows.map { row -> String in
        guard let claim = row as? [String: Any], Set(claim.keys) == ["id", "path"] else {
          throw refusal(.dcqlNotSatisfied)
        }
        let id = try string(claim, "id")
        guard try stringArray(claim, "path") == [id] else { throw refusal(.dcqlNotSatisfied) }
        return id
      }
      guard requested == claims, Set(requested) == projection.allowedAttributes else {
        throw refusal(.dcqlNotSatisfied)
      }
    } catch let error as OpenID4VPRefusal { throw error } catch { throw refusal(.dcqlNotSatisfied) }
  }

  private static func validateClientMetadata(_ metadata: [String: Any]) throws -> (
    String, WalletECPublicKey
  ) {
    guard
      Set(metadata.keys) == [
        "encrypted_response_enc_values_supported", "jwks", "vp_formats_supported",
      ]
    else { throw refusal(.responseEncryptionDowngrade) }
    let encryptions = try stringArray(metadata, "encrypted_response_enc_values_supported")
    guard encryptions == ["A256GCM", "A128GCM"] else { throw refusal(.responseEncryptionDowngrade) }
    let jwks = try object(metadata, "jwks")
    guard Set(jwks.keys) == ["keys"], let keys = jwks["keys"] as? [Any], keys.count == 1,
      let key = keys[0] as? [String: Any]
    else { throw refusal(.unsupportedResponseAlgorithm) }
    if try string(key, "alg") != "ECDH-ES" { throw refusal(.unsupportedResponseAlgorithm) }
    if try string(key, "crv") != "P-256" || string(key, "kty") != "EC" {
      throw refusal(.unsupportedResponseCurve)
    }
    guard Set(key.keys) == ["alg", "crv", "kid", "kty", "use", "x", "y"],
      try string(key, "use") == "enc"
    else { throw refusal(.unsupportedResponseAlgorithm) }
    let kid = try string(key, "kid")
    _ = try exactBase64URL(kid, bytes: 16, reason: .unsupportedResponseAlgorithm)
    let x = try exactBase64URL(string(key, "x"), bytes: 32, reason: .unsupportedResponseCurve)
    let y = try exactBase64URL(string(key, "y"), bytes: 32, reason: .unsupportedResponseCurve)
    let formats = try object(metadata, "vp_formats_supported")
    guard Set(formats.keys) == ["dc+sd-jwt"], let format = formats["dc+sd-jwt"] as? [String: Any],
      Set(format.keys) == ["kb-jwt_alg_values", "sd-jwt_alg_values"],
      try stringArray(format, "kb-jwt_alg_values") == ["ES256"],
      try stringArray(format, "sd-jwt_alg_values") == ["ES256"]
    else { throw refusal(.dcqlNotSatisfied) }
    do { return (kid, try WalletECDSA.publicKey(x: x, y: y)) } catch {
      throw refusal(.unsupportedResponseCurve)
    }
  }

  private static func exactBase64URL(_ value: String, bytes: Int, reason: OpenID4VPRejection) throws
    -> Data
  {
    do {
      let decoded = try WalletEncoding.decodeBase64URL(value, field: "OpenID4VP value")
      if decoded.count != bytes { throw refusal(reason) }
      return decoded
    } catch let error as OpenID4VPRefusal { throw error } catch { throw refusal(reason) }
  }
  private static func string(_ object: [String: Any], _ key: String) throws -> String {
    guard let value = object[key] as? String else { throw refusal(.jarUnparseable) }
    return value
  }
  private static func stringArray(_ object: [String: Any], _ key: String) throws -> [String] {
    guard let values = object[key] as? [Any], values.allSatisfy({ $0 is String }) else {
      throw refusal(.jarUnparseable)
    }
    return values.compactMap { $0 as? String }
  }
  private static func object(_ object: [String: Any], _ key: String) throws -> [String: Any] {
    guard let value = object[key] as? [String: Any] else { throw refusal(.jarUnparseable) }
    return value
  }
  private static func int64(_ object: [String: Any], _ key: String) throws -> Int64 {
    guard let number = object[key] as? NSNumber, String(cString: number.objCType) != "c" else {
      throw refusal(.jarUnparseable)
    }
    let value = number.int64Value
    guard NSNumber(value: value) == number else { throw refusal(.jarUnparseable) }
    return value
  }
  private static func refusal(_ reason: OpenID4VPRejection) -> OpenID4VPRefusal {
    OpenID4VPRefusal(reason: reason)
  }
}

#if os(Linux)
enum OpenID4VPX509 {
  private static let policyCheckAndAnchorSignatureFlags: UInt64 = 0x80 | 0x4000

  static func validate(
    chainWithoutRoot: [Data], acceptedRootDER: Data, intervalStart: Int64, intervalEnd: Int64,
    leafEKU: String? = X509SyntheticIssuer.readerAuthEKUOID
  ) throws
    -> Data
  {
    if Set(try chainWithoutRoot.map(WalletEncoding.sha256Hex)).count != chainWithoutRoot.count {
      throw OpenID4VPRefusal(reason: .x5cChainInvalid)
    }
    var certificates: [OpaquePointer] = []
    defer { certificates.forEach(oid4vpX509Free) }
    for raw in chainWithoutRoot {
      certificates.append(try parse(raw))
    }
    let root = try parse(acceptedRootDER)
    defer { oid4vpX509Free(root) }
    let canonicalChainDER = try certificates.map(exportDER)
    let canonicalRootDER = try exportDER(root)
    for (raw, canonical) in zip(chainWithoutRoot, canonicalChainDER) {
      if canonical != raw {
        throw OpenID4VPRefusal(reason: .x5cChainInvalid)
      }
    }
    if canonicalRootDER != acceptedRootDER {
      throw OpenID4VPRefusal(reason: .x5cChainInvalid)
    }
    if canonicalChainDER.contains(canonicalRootDER) || canonicalChainDER.contains(acceptedRootDER) {
      throw OpenID4VPRefusal(reason: .x5cRootIncluded)
    }
    if Set(canonicalChainDER).count != canonicalChainDER.count {
      throw OpenID4VPRefusal(reason: .x5cChainInvalid)
    }
    do {
      guard oid4vpX509NameCompare(oid4vpX509Subject(root), oid4vpX509Issuer(root)) == 0,
        oid4vpX509CheckCA(root) > 0, let rootKey = oid4vpX509GetPublicKey(root)
      else { throw OpenID4VPRefusal(reason: .x5cChainInvalid) }
      defer { oid4vpEVPKeyFree(rootKey) }
      guard oid4vpX509Verify(root, rootKey) == 1 else {
        throw OpenID4VPRefusal(reason: .x5cChainInvalid)
      }
      for index in certificates.indices {
        let child = certificates[index]
        let parent = index + 1 < certificates.count ? certificates[index + 1] : root
        guard oid4vpX509NameCompare(oid4vpX509Issuer(child), oid4vpX509Subject(parent)) == 0,
          let parentKey = oid4vpX509GetPublicKey(parent)
        else { throw OpenID4VPRefusal(reason: .x5cChainInvalid) }
        defer { oid4vpEVPKeyFree(parentKey) }
        guard oid4vpX509Verify(child, parentKey) == 1 else {
          throw OpenID4VPRefusal(reason: .x5cChainInvalid)
        }
      }
      let leaf = certificates[0]
      guard oid4vpX509CheckCA(leaf) == 0, oid4vpX509KeyUsage(leaf) == 0x80,
        try leafEKU.map({ try hasExactEKU(leaf, purpose: $0) }) ?? permitsCredentialSignerEKU(leaf)
      else { throw OpenID4VPRefusal(reason: .x5cChainInvalid) }
      for issuer in certificates.dropFirst() {
        guard oid4vpX509CheckCA(issuer) > 0, oid4vpX509KeyUsage(issuer) & 0x04 != 0 else {
          throw OpenID4VPRefusal(reason: .x5cChainInvalid)
        }
      }
      guard oid4vpX509KeyUsage(root) & 0x04 != 0 else {
        throw OpenID4VPRefusal(reason: .x5cChainInvalid)
      }
      try validatePKIX(certificates: certificates, root: root, validationTime: intervalStart)
      try validatePKIX(certificates: certificates, root: root, validationTime: intervalEnd)
      guard let leafKey = oid4vpX509GetPublicKey(leaf) else {
        throw OpenID4VPRefusal(reason: .x5cChainInvalid)
      }
      defer { oid4vpEVPKeyFree(leafKey) }
      return try exportSPKI(leafKey)
    } catch let error as OpenID4VPRefusal { throw error } catch {
      throw OpenID4VPRefusal(reason: .x5cChainInvalid)
    }
  }
  private static func parse(_ der: Data) throws -> OpaquePointer {
    guard !der.isEmpty else { throw OpenID4VPRefusal(reason: .x5cChainInvalid) }
    var consumedAll = false
    let certificate: OpaquePointer? = der.withUnsafeBytes { bytes in
      let start = bytes.bindMemory(to: UInt8.self).baseAddress
      var cursor = start
      let parsed = oid4vpD2IX509(nil, &cursor, der.count)
      consumedAll = parsed != nil && cursor == start?.advanced(by: der.count)
      return parsed
    }
    guard let certificate else { throw OpenID4VPRefusal(reason: .x5cChainInvalid) }
    guard consumedAll else {
      oid4vpX509Free(certificate)
      throw OpenID4VPRefusal(reason: .x5cChainInvalid)
    }
    return certificate
  }
  private static func exportDER(_ certificate: OpaquePointer) throws -> Data {
    let count = Int(oid4vpI2DX509(certificate, nil))
    guard count > 0 else { throw OpenID4VPRefusal(reason: .x5cChainInvalid) }
    var output = [UInt8](repeating: 0, count: count)
    let written = output.withUnsafeMutableBufferPointer { buffer -> Int32 in
      var cursor = buffer.baseAddress
      return oid4vpI2DX509(certificate, &cursor)
    }
    guard written == count else { throw OpenID4VPRefusal(reason: .x5cChainInvalid) }
    return Data(output)
  }
  private static func hasExactEKU(_ certificate: OpaquePointer, purpose expectedPurpose: String) throws -> Bool {
    guard let object = "2.5.29.37".withCString({
      oid4vpObjectTextToObject($0, 0)
    }) else { return false }
    defer { oid4vpASN1ObjectFree(object) }
    let index = oid4vpX509ExtensionIndex(certificate, object, -1)
    guard index >= 0, oid4vpX509ExtensionIndex(certificate, object, index) < 0,
      let extensionValue = oid4vpX509Extension(certificate, index),
      let octets = oid4vpX509ExtensionData(extensionValue),
      let bytes = oid4vpASN1StringData(octets)
    else { return false }
    let count = Int(oid4vpASN1StringLength(octets))
    guard count > 0 else { return false }
    var extensionReader = DERReader(Data(bytes: bytes, count: count))
    let purposes = try extensionReader.read(tag: 0x30)
    guard extensionReader.isAtEnd else { return false }
    var purposeReader = DERReader(purposes)
    let purpose = try purposeReader.read(tag: 0x06)
    guard purposeReader.isAtEnd else { return false }
    var expectedReader = DERReader(DerEncoding.oid(expectedPurpose))
    return purpose == (try expectedReader.read(tag: 0x06)) && expectedReader.isAtEnd
  }
  /// RFC 5280 §4.2.1.12: if EKU is absent, allow; if present (critical or noncritical), require
  /// document-signer EKU (1.0.18013.5.1.2) or anyExtendedKeyUsage (2.5.29.37.0).
  private static func permitsCredentialSignerEKU(_ certificate: OpaquePointer) throws -> Bool {
    guard let object = "2.5.29.37".withCString({
      oid4vpObjectTextToObject($0, 0)
    }) else { return false }
    defer { oid4vpASN1ObjectFree(object) }
    let index = oid4vpX509ExtensionIndex(certificate, object, -1)
    if index < 0 { return true }
    guard oid4vpX509ExtensionIndex(certificate, object, index) < 0,
      let extensionValue = oid4vpX509Extension(certificate, index),
      let octets = oid4vpX509ExtensionData(extensionValue),
      let bytes = oid4vpASN1StringData(octets)
    else { return false }
    let count = Int(oid4vpASN1StringLength(octets))
    guard count > 0 else { return false }
    var extensionReader = DERReader(Data(bytes: bytes, count: count))
    let purposes = try extensionReader.read(tag: 0x30)
    guard extensionReader.isAtEnd else { return false }
    let allowed: Set<Data> = Set(try [X509SyntheticIssuer.documentSignerEKUOID, "2.5.29.37.0"].map {
      var reader = DERReader(DerEncoding.oid($0))
      let oidBytes = try reader.read(tag: 0x06)
      guard reader.isAtEnd else { throw OpenID4VPRefusal(reason: .x5cChainInvalid) }
      return oidBytes
    })
    var purposeReader = DERReader(purposes)
    var seenAny = false
    var permitted = false
    while !purposeReader.isAtEnd {
      let oidBytes = try purposeReader.read(tag: 0x06)
      seenAny = true
      if allowed.contains(oidBytes) { permitted = true }
    }
    return seenAny && permitted
  }
  private static func validatePKIX(
    certificates: [OpaquePointer], root: OpaquePointer, validationTime: Int64
  ) throws {
    guard let store = oid4vpStoreNew(), let stack = oid4vpStackNew(),
      let context = oid4vpStoreContextNew()
    else { throw OpenID4VPRefusal(reason: .x5cChainInvalid) }
    defer {
      oid4vpStoreContextFree(context)
      oid4vpStackFree(stack)
      oid4vpStoreFree(store)
    }
    guard oid4vpStoreAddCertificate(store, root) == 1 else {
      throw OpenID4VPRefusal(reason: .x5cChainInvalid)
    }
    for intermediate in certificates.dropFirst() {
      guard oid4vpStackPush(stack, intermediate) > 0 else {
        throw OpenID4VPRefusal(reason: .x5cChainInvalid)
      }
    }
    guard oid4vpStoreContextInitialize(context, store, certificates[0], stack) == 1 else {
      throw OpenID4VPRefusal(reason: .x5cChainInvalid)
    }
    guard let parameters = oid4vpStoreContextParameters(context),
      oid4vpVerificationParametersSetFlags(parameters, policyCheckAndAnchorSignatureFlags) == 1
    else { throw OpenID4VPRefusal(reason: .x5cChainInvalid) }
    oid4vpStoreContextSetTime(context, 0, Int(validationTime))
    guard oid4vpVerifyCertificate(context) == 1 else {
      throw OpenID4VPRefusal(reason: .x5cChainInvalid)
    }
  }
  private static func exportSPKI(_ key: OpaquePointer) throws -> Data {
    let count = Int(oid4vpI2DPublicKey(key, nil))
    guard count > 0 else { throw OpenID4VPRefusal(reason: .x5cChainInvalid) }
    var output = [UInt8](repeating: 0, count: count)
    let written = output.withUnsafeMutableBufferPointer { buffer -> Int32 in
      var cursor = buffer.baseAddress
      return oid4vpI2DPublicKey(key, &cursor)
    }
    guard written == count else { throw OpenID4VPRefusal(reason: .x5cChainInvalid) }
    return Data(output)
  }
}

#else
enum OpenID4VPX509 {
    static func validate(
        chainWithoutRoot: [Data], acceptedRootDER: Data, intervalStart: Int64, intervalEnd: Int64,
        leafEKU: String? = X509SyntheticIssuer.readerAuthEKUOID
    ) throws -> Data {
        let refusal = OpenID4VPRefusal(reason: .x5cChainInvalid)
        do {
            let all = chainWithoutRoot + [acceptedRootDER]
            guard all.count >= 2, Set(all).count == all.count else { throw refusal }
            let certificates = try all.map { der in
                guard let cert = SecCertificateCreateWithData(nil, der as CFData),
                      (SecCertificateCopyData(cert) as Data) == der else { throw refusal }
                return cert
            }
            if certificates.dropLast().contains(where: { (SecCertificateCopyData($0) as Data) == acceptedRootDER }) {
                throw OpenID4VPRefusal(reason: .x5cRootIncluded)
            }
            let extensions = try all.map(certificateExtensions)
            let keyUsage = DerEncoding.oid("2.5.29.15")
            let constraints = DerEncoding.oid("2.5.29.19")
            let eku = DerEncoding.oid("2.5.29.37")
            let leaf = extensions[0]
            let ekuAllowed: Bool
            if let requiredEKU = leafEKU {
                ekuAllowed = leaf[eku] == DerEncoding.sequence(DerEncoding.oid(requiredEKU))
            } else if let presentEKU = leaf[eku] {
                var extensionReader = DERReader(presentEKU)
                let purposes = try extensionReader.read(tag: 0x30)
                guard extensionReader.isAtEnd else { throw refusal }
                let allowed: Set<Data> = Set(try [X509SyntheticIssuer.documentSignerEKUOID, "2.5.29.37.0"].map {
                    var reader = DERReader(DerEncoding.oid($0))
                    let oidBytes = try reader.read(tag: 0x06)
                    guard reader.isAtEnd else { throw refusal }
                    return oidBytes
                })
                var purposeReader = DERReader(purposes)
                var seenAny = false
                var permitted = false
                while !purposeReader.isAtEnd {
                    let oidBytes = try purposeReader.read(tag: 0x06)
                    seenAny = true
                    if allowed.contains(oidBytes) { permitted = true }
                }
                ekuAllowed = seenAny && permitted
            } else {
                ekuAllowed = true
            }
            guard leaf[keyUsage] == DerEncoding.value(tag: 0x03, Data([7, 0x80])),
                  ekuAllowed
            else { throw refusal }
            if let basic = leaf[constraints] {
                var reader = DERReader(basic)
                var values = DERReader(try reader.read(tag: 0x30))
                if !values.isAtEnd {
                    guard try values.read(tag: 0x01) == Data([0]) else { throw refusal }
                }
                guard reader.isAtEnd, values.isAtEnd else { throw refusal }
            }
            for issuer in extensions.dropFirst() {
                guard let usage = issuer[keyUsage], let basic = issuer[constraints] else { throw refusal }
                var usageReader = DERReader(usage)
                let bits = try usageReader.read(tag: 0x03)
                var basicReader = DERReader(basic)
                var values = DERReader(try basicReader.read(tag: 0x30))
                guard usageReader.isAtEnd, bits.count >= 2, bits[1] & 0x04 != 0,
                      try values.read(tag: 0x01) == Data([0xff]) else { throw refusal }
            }
            guard let root = certificates.last else { throw refusal }
            for time in [intervalStart, intervalEnd] {
                var trust: SecTrust?
                guard SecTrustCreateWithCertificates(certificates as CFArray, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
                      let trust,
                      SecTrustSetAnchorCertificates(trust, [root] as CFArray) == errSecSuccess,
                      SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
                      SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
                      SecTrustSetVerifyDate(trust, Date(timeIntervalSince1970: Double(time)) as CFDate) == errSecSuccess,
                      SecTrustEvaluateWithError(trust, nil),
                      let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
                      chain.map({ SecCertificateCopyData($0) as Data }) == all else { throw refusal }
            }
            guard let key = SecCertificateCopyKey(certificates[0]),
                  let point = SecKeyCopyExternalRepresentation(key, nil) as Data?,
                  point.count == 65, point.first == 4 else { throw refusal }
            return try WalletECDSA.publicKey(x: Data(point[1..<33]), y: Data(point[33..<65])).spkiDER
        } catch let error as OpenID4VPRefusal { throw error } catch { throw refusal }
    }

    private static func certificateExtensions(_ der: Data) throws -> [Data: Data] {
        var envelope = DERReader(der)
        var certificate = DERReader(try envelope.read(tag: 0x30))
        var body = DERReader(try certificate.read(tag: 0x30))
        if body.nextTag == 0xa0 { _ = try body.read(tag: 0xa0) }
        _ = try body.read(tag: 0x02)
        for _ in 0..<5 { _ = try body.read(tag: 0x30) }
        for optional in [UInt8(0x81), 0x82] where body.nextTag == optional {
            _ = try body.read(tag: optional)
        }
        var wrapper = DERReader(try body.read(tag: 0xa3))
        var items = DERReader(try wrapper.read(tag: 0x30))
        var result: [Data: Data] = [:]
        while !items.isAtEnd {
            var item = DERReader(try items.read(tag: 0x30))
            let oid = DerEncoding.value(tag: 0x06, try item.read(tag: 0x06))
            if item.nextTag == 0x01 { _ = try item.read(tag: 0x01) }
            let value = try item.read(tag: 0x04)
            try requireContract(item.isAtEnd && result[oid] == nil, "invalid certificate extensions")
            result[oid] = value
        }
        try requireContract(wrapper.isAtEnd && body.isAtEnd && envelope.isAtEnd, "invalid certificate envelope")
        return result
    }
}
#endif

public enum OpenID4VPResponseEncryptor {
  public static func encrypt(
    request: ValidatedOpenID4VPRequest, pidPresentation: String, random: inout some RandomOctets
  ) throws -> Data {
    try WalletEncoding.requireVisibleASCII(
      pidPresentation, bytes: 1...1_000_000, field: "SD-JWT presentation")
    // The response key is not supplied through the random test seam: every call necessarily creates
    // a new OpenSSL P-256 key pair, which removes the response-key reuse hazard by construction.
    let ephemeral = try WalletECDSA.generate()
    let apu = try random.next(count: 16)
    let iv = try random.next(count: 12)
    try requireContract(apu.count == 16, "response APU entropy length mismatch")
    try requireContract(iv.count == 12, "response IV entropy length mismatch")
    let apv = Data(request.nonce.utf8)
    let header = try CanonicalJSON.encode([
      "alg": "ECDH-ES", "apu": WalletEncoding.base64URL(apu), "apv": WalletEncoding.base64URL(apv),
      "enc": "A256GCM",
      "epk": [
        "crv": "P-256", "kty": "EC", "x": WalletEncoding.base64URL(ephemeral.publicKey.x),
        "y": WalletEncoding.base64URL(ephemeral.publicKey.y),
      ], "kid": request.responseKeyID,
    ])
    let protected = WalletEncoding.base64URL(header)
    var plaintext = try CanonicalJSON.encode([
      "state": request.state, "vp_token": ["pid": [pidPresentation]],
    ])
    defer { plaintext.resetBytes(in: 0..<plaintext.count) }
    var shared = try WalletECDSA.sharedSecret(
      privateKey: ephemeral, peerPublicKey: request.responsePublicKey)
    defer { shared.resetBytes(in: 0..<shared.count) }
    var cek = try concatKDF(secret: shared, algorithm: "A256GCM", apu: apu, apv: apv, bits: 256)
    defer { cek.resetBytes(in: 0..<cek.count) }
    let encrypted = try WalletCrypto.aesGCMEncrypt(
      key: cek, iv: iv, aad: Data(protected.utf8), plaintext: plaintext)
    return Data(
      "\(protected)..\(WalletEncoding.base64URL(iv)).\(WalletEncoding.base64URL(encrypted.0)).\(WalletEncoding.base64URL(encrypted.1))"
        .utf8)
  }
  private static func concatKDF(secret: Data, algorithm: String, apu: Data, apv: Data, bits: UInt32)
    throws -> Data
  {
    let otherInfo =
      lengthPrefixed(Data(algorithm.utf8)) + lengthPrefixed(apu) + lengthPrefixed(apv)
      + uint32(bits)
    return Data(try WalletCrypto.sha256(uint32(1) + secret + otherInfo).prefix(Int(bits / 8)))
  }
  private static func lengthPrefixed(_ value: Data) -> Data { uint32(UInt32(value.count)) + value }
  private static func uint32(_ value: UInt32) -> Data {
    withUnsafeBytes(of: value.bigEndian) { Data($0) }
  }
}
