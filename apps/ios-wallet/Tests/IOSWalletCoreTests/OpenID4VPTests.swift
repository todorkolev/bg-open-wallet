import Foundation
import XCTest

@testable import IOSWalletCore

private let oid4vpCanon = try! CanonicalOpenID4VPProfile.load()
private let oid4vpClaims = oid4vpCanon.claims

private enum CanonLoadError: Error {
  case message(String)
}

private struct CanonicalOpenID4VPProfile: Sendable {
  let ttl: Int64
  let claims: [String]
  let clientIDPrefix: String
  let clientIDFormula: String
  let requestURITemplate: String
  let responseURITemplate: String
  let requestIDBytes: Int
  let nonceBytes: Int
  let stateBytes: Int
  let requestSigningAlgorithm: String
  let requestTyp: String
  let audience: String
  let responseType: String
  let responseMode: String
  let credentialFormat: String
  let credentialVCT: String
  let credentialID: String
  let trustedAuthorityType: String
  let responseJWEAlgorithm: String
  let responseJWECurve: String
  let responseJWEEncryption: String
  let verifierAdvertisedEncryption: [String]
  let walletEncryptionPreference: [String]
  let metadataEncryption: [String]
  let jwkType: String
  let jwkUse: String
  let jwkKidBytes: Int
  let jwkCoordinateBytes: Int
  let sdJWTAlgorithms: [String]
  let kbJWTAlgorithms: [String]
  let jweHeaderFields: [String]
  let jweAPUBytes: Int

  var responseURIPrefix: String {
    responseURITemplate.components(separatedBy: "{request_id}")[0]
  }
  func requestURI(_ requestID: String) -> String {
    requestURITemplate.replacingOccurrences(of: "{request_id}", with: requestID)
  }
  func responseURI(_ requestID: String) -> String {
    responseURITemplate.replacingOccurrences(of: "{request_id}", with: requestID)
  }
  func clientID(_ leafDER: Data) throws -> String {
    guard clientIDFormula.range(of: #"SHA256"#, options: .regularExpression) != nil,
      clientIDFormula.contains("BASE64URL_NO_PADDING"), clientIDFormula.contains("EXACT_LEAF_DER")
    else { throw CanonLoadError.message("unsupported canonical client_id formula: \(clientIDFormula)") }
    return "\(clientIDPrefix):\(b64(try WalletCrypto.sha256(leafDER)))"
  }

  static func load() throws -> CanonicalOpenID4VPProfile {
    let root = try CanonYAMLSection.openID4VP()
    let credential = try root.section("credential_query")
    let wire = try root.section("exact_wire_contract")
    let invocation = try wire.section("wallet_invocation")
    let jar = try wire.section("jar")
    let metadata = try wire.section("client_metadata")
    let dcql = try wire.section("dcql_query")
    let directPost = try wire.section("direct_post_jwt_response")
    guard let ttl = Int64(try root.scalar("request_uri_ttl_seconds")),
      try root.scalar("request_object_exp_rule") == "IAT_PLUS_EXACTLY_\(try root.scalar("request_uri_ttl_seconds"))_SECONDS"
    else { throw CanonLoadError.message("canonical OpenID4VP TTL and exp rule disagree") }
    let canon = CanonicalOpenID4VPProfile(
      ttl: ttl,
      claims: try dcql.list("claims_order"),
      clientIDPrefix: try root.scalar("client_id_prefix"),
      clientIDFormula: try root.scalar("client_id_formula"),
      requestURITemplate: try root.scalar("request_uri_template"),
      responseURITemplate: try jar.scalar("payload_response_uri"),
      requestIDBytes: try exactByteCount(invocation.scalar("request_uri")),
      nonceBytes: try exactByteCount(jar.scalar("payload_nonce")),
      stateBytes: try exactByteCount(jar.scalar("payload_state")),
      requestSigningAlgorithm: try root.scalar("request_object_signing_algorithm"),
      requestTyp: try root.scalar("request_object_typ"),
      audience: try jar.scalar("payload_aud"),
      responseType: try root.scalar("response_type"),
      responseMode: try root.scalar("response_mode"),
      credentialFormat: try credential.scalar("format"),
      credentialVCT: try credential.scalar("vct"),
      credentialID: try dcql.scalar("credential_query_id"),
      trustedAuthorityType: try dcql.scalar("trusted_authority_type"),
      responseJWEAlgorithm: try root.scalar("response_jwe_algorithm"),
      responseJWECurve: try root.scalar("response_jwe_ephemeral_curve"),
      responseJWEEncryption: try root.scalar("response_jwe_encryption"),
      verifierAdvertisedEncryption: try root.list("verifier_advertised_encryption"),
      walletEncryptionPreference: try root.list("wallet_supported_encryption_preference"),
      metadataEncryption: try metadata.list("encrypted_response_enc_values_supported"),
      jwkType: try metadata.scalar("jwk_kty"),
      jwkUse: try metadata.scalar("jwk_use"),
      jwkKidBytes: try exactByteCount(metadata.scalar("jwk_kid")),
      jwkCoordinateBytes: try exactByteCount(metadata.scalar("jwk_x_y")),
      sdJWTAlgorithms: try metadata.list("sd_jwt_alg_values"),
      kbJWTAlgorithms: try metadata.list("kb_jwt_alg_values"),
      jweHeaderFields: try directPost.list("jwe_protected_header_exact_fields"),
      jweAPUBytes: try exactByteCount(directPost.scalar("jwe_apu"))
    )
    guard canon.claims == (try credential.list("claim_paths")),
      canon.metadataEncryption == canon.walletEncryptionPreference,
      Set(canon.verifierAdvertisedEncryption) == Set(canon.walletEncryptionPreference),
      canon.walletEncryptionPreference.first == canon.responseJWEEncryption,
      try directPost.scalar("jwe_alg") == canon.responseJWEAlgorithm,
      try directPost.scalar("jwe_enc") == canon.responseJWEEncryption
    else { throw CanonLoadError.message("canonical OpenID4VP values disagree across profile sections") }
    return canon
  }

  private static func exactByteCount(_ rule: String) throws -> Int {
    let pattern = #"(\d+)_(?:OS_CSPRNG_)?OCTETS?"#
    guard let range = rule.range(of: pattern, options: .regularExpression),
      let value = Int(rule[range].prefix { $0.isNumber })
    else { throw CanonLoadError.message("canonical exact byte count is absent: \(rule)") }
    return value
  }
}

private struct CanonYAMLSection: Sendable {
  let lines: [String]
  let indent: Int

  func scalar(_ key: String) throws -> String {
    let prefix = String(repeating: " ", count: indent + 2) + "\(key):"
    let matches = lines.filter { leadingSpaces($0) == indent + 2 && $0.hasPrefix(prefix) }
    guard matches.count == 1, let line = matches.first else {
      throw CanonLoadError.message("canonical OpenID4VP scalar is absent or repeated: \(key)")
    }
    return unquote(String(line.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces))
  }

  func list(_ key: String) throws -> [String] {
    let block = try section(key)
    let values = block.lines.filter {
      leadingSpaces($0) == block.indent + 2 && $0.trimmingCharacters(in: .whitespaces).hasPrefix("- ")
    }.map {
      unquote(String($0.trimmingCharacters(in: .whitespaces).dropFirst(2)).trimmingCharacters(in: .whitespaces))
    }
    guard !values.isEmpty else { throw CanonLoadError.message("canonical OpenID4VP list is empty: \(key)") }
    return values
  }

  func section(_ key: String) throws -> CanonYAMLSection {
    let childIndent = indent + 2
    let marker = String(repeating: " ", count: childIndent) + "\(key):"
    guard let start = lines.firstIndex(of: marker) else {
      throw CanonLoadError.message("canonical OpenID4VP section is absent: \(key)")
    }
    let tail = lines.index(after: start)..<lines.endIndex
    let end = lines[tail].firstIndex { !$0.isEmpty && leadingSpaces($0) <= childIndent } ?? lines.endIndex
    return CanonYAMLSection(lines: Array(lines[lines.index(after: start)..<end]), indent: childIndent)
  }

  static func openID4VP() throws -> CanonYAMLSection {
    let environment = ProcessInfo.processInfo.environment
    let file: URL
    if let override = environment["BGOW_OPENID4VP_CANON"] {
      file = URL(fileURLWithPath: override)
    } else {
      let workspace = URL(fileURLWithPath: "/workspace/baseline/test-profiles/onboarding-synthetic-v1.yaml")
      if FileManager.default.fileExists(atPath: workspace.path) {
        file = workspace
      } else {
        var cursor = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        var found: URL?
        while cursor.path != "/" && found == nil {
          let candidate = cursor.appendingPathComponent("baseline/test-profiles/onboarding-synthetic-v1.yaml")
          if FileManager.default.fileExists(atPath: candidate.path) { found = candidate }
          cursor.deleteLastPathComponent()
        }
        guard let found else { throw CanonLoadError.message("canonical OpenID4VP profile is absent") }
        file = found
      }
    }
    let all = try String(contentsOf: file, encoding: .utf8).components(separatedBy: .newlines)
    guard let start = all.firstIndex(of: "  openid4vp:") else {
      throw CanonLoadError.message("canonical OpenID4VP section is absent")
    }
    let tail = all.index(after: start)..<all.endIndex
    let end = all[tail].firstIndex { !$0.isEmpty && leadingSpaces($0) <= 2 } ?? all.endIndex
    return CanonYAMLSection(lines: Array(all[all.index(after: start)..<end]), indent: 2)
  }
}

private func leadingSpaces(_ line: String) -> Int { line.prefix { $0 == " " }.count }
private func unquote(_ value: String) -> String {
  value.hasPrefix("\"") && value.hasSuffix("\"") ? String(value.dropFirst().dropLast()) : value
}
private let oid4vpObligationReasons: [String: Set<OpenID4VPRejection>] = [
  "AC1": [
    .jarAbsent, .jarUnparseable, .jarUnsigned, .jarSignatureInvalid, .x5cAbsent, .x5cChainInvalid,
    .x5cRootIncluded,
  ],
  "AC2": [.clientIDDigestMismatch],
  "AC3": [
    .projectionSignatureInvalid, .leafDERBindingMismatch, .leafSPKIBindingMismatch,
    .certificatePolicyMismatch, .requestURIMismatch, .requestProfileMismatch, .certificateStale,
    .certificateRevoked, .dcqlNotSatisfied,
  ],
  "AC4": [
    .kidProhibited, .iatMissing, .expMissing, .expNotIATPlus300, .iatInFuture,
    .requestObjectExpired,
  ],
  "AC5": [.unsupportedResponseAlgorithm, .unsupportedResponseCurve, .responseEncryptionDowngrade],
  "AC6": [],
]

final class OpenID4VPTests: XCTestCase {
  func testJARAbsentHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.jarAbsent) { try f.validate(Data()) }
  }
  func testJARUnparseableHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.jarUnparseable) { try f.validate(Data("not-a-JWS".utf8)) }
  }
  func testJARUnsignedHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    let parts = String(decoding: try f.jar(), as: UTF8.self).split(
      separator: ".", omittingEmptySubsequences: false)
    assertReject(.jarUnsigned) { try f.validate(Data("\(parts[0]).\(parts[1]).".utf8)) }
  }
  func testJARWrongLeafSignatureHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.jarSignatureInvalid) {
      try f.validate(try f.jar(signingKey: WalletECDSA.generate()))
    }
  }
  func testX5CAbsenceHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.x5cAbsent) { try f.validate(try f.jar { header, _ in header["x5c"] = [] }) }
  }
  func testX5COrderAndAdjacencyHaveOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.x5cChainInvalid) {
      try f.validate(try f.jar(), trust: try f.trust(acceptedRootDER: f.unrelatedRootDER()))
    }
  }
  func testX5CRootInclusionHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.x5cRootIncluded) {
      try f.validate(
        try f.jar { header, _ in
          header["x5c"] = [f.leafDER.base64EncodedString(), f.rootDER.base64EncodedString()]
        })
    }
  }
  func testX509HashKidProhibitionHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.kidProhibited) {
      try f.validate(try f.jar { header, _ in header["kid"] = "forbidden" })
    }
  }
  func testX509HashClientDigestHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.clientIDDigestMismatch) {
      try f.validate(
        try f.jar { _, payload in
          payload["client_id"] = "\(oid4vpCanon.clientIDPrefix):\(b64(Data(repeating: 7, count: 32)))"
        })
    }
  }
  func testSignedProjectionSignatureHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.projectionSignatureInvalid) {
      try f.validate(try f.jar(), trust: try f.trust(signatureCorrupt: true))
    }
  }
  func testLeafDERProjectionBindingHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.leafDERBindingMismatch) {
      try f.validate(
        try f.jar(), trust: try f.trust(leafDERDigest: String(repeating: "00", count: 32)))
    }
  }
  func testLeafSPKIProjectionBindingHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.leafSPKIBindingMismatch) {
      try f.validate(
        try f.jar(), trust: try f.trust(leafSPKIDigest: String(repeating: "11", count: 32)))
    }
  }
  func testCertificatePolicyBindingHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.certificatePolicyMismatch) {
      try f.validate(try f.jar(), trust: try f.trust(intendedUse: ""))
    }
  }
  func testRequestURIBindingHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.requestURIMismatch) {
      try f.validate(try f.jar(), requestURI: "https://attacker.test/oid4vp/request/\(f.requestID)")
    }
  }
  func testRequestProfileBindingHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.requestProfileMismatch) {
      try f.validate(try f.jar { _, payload in payload["aud"] = "attacker" })
    }
  }
  func testStaleCertificateProjectionHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.certificateStale) {
      try f.validate(try f.jar(), trust: try f.trust(validUntil: f.now))
    }
  }
  func testRevokedCertificateHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.certificateRevoked) {
      try f.validate(try f.jar(), trust: try f.trust(status: .revoked))
    }
  }
  func testMissingIATHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.iatMissing) {
      try f.validate(try f.jar { _, payload in payload.removeValue(forKey: "iat") })
    }
  }
  func testMissingEXPHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.expMissing) {
      try f.validate(try f.jar { _, payload in payload.removeValue(forKey: "exp") })
    }
  }
  func testEXPNotExactlyIATPlus300HasOwnReasonAndIndependentCanonOracle() throws {
    let f = try OpenID4VPFixture()
    assertReject(.expNotIATPlus300) {
      try f.validate(
        try f.jar { _, payload in
          payload["exp"] = (payload["iat"] as! Int64) + oid4vpCanon.ttl + 1
        })
    }
  }
  func testFutureIATHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.iatInFuture) {
      try f.validate(
        try f.jar { _, payload in
          payload["iat"] = f.now + 1
          payload["exp"] = f.now + 1 + oid4vpCanon.ttl
        })
    }
  }
  func testExpiredRequestObjectHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.requestObjectExpired) {
      try f.validate(
        try f.jar { _, payload in
          payload["iat"] = f.now - oid4vpCanon.ttl
          payload["exp"] = f.now
        })
    }
  }
  func testTrustAnchorPathLengthRejectsFullyReboundSubordinateCAChain() throws {
    let f = try OpenID4VPFixture()
    let path = try adversarialPath(now: f.now, rootPathLength: 0, includeIntermediate: true)
    assertReject(.x5cChainInvalid) { try f.validateBound(path) }
  }
  func testReaderAuthenticationEKUMustComeFromParsedEKUExtension() throws {
    let f = try OpenID4VPFixture()
    let path = try adversarialPath(
      now: f.now, leafExtendedKeyUsages: ["1.3.6.1.5.5.7.3.1"],
      includeReaderAuthenticationOIDDecoy: true)
    assertReject(.x5cChainInvalid) { try f.validateBound(path) }
  }
  func testEveryCertificateCoversCompleteRequestInterval() throws {
    let f = try OpenID4VPFixture()
    let path = try adversarialPath(now: f.now, leafValidUntil: f.now + 60)
    assertReject(.x5cChainInvalid) { try f.validateBound(path) }
  }
  func testCertificatePolicyProcessingRejectsUnsatisfiedExplicitPolicy() throws {
    let f = try OpenID4VPFixture()
    let path = try adversarialPath(
      now: f.now, includeIntermediate: true, intermediateRequiresExplicitPolicy: true)
    assertReject(.x5cChainInvalid) { try f.validateBound(path) }
  }
  func testDCQLMismatchHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.dcqlNotSatisfied) {
      try f.validate(
        try f.jar { _, payload in mutateCredential(&payload) { $0["format"] = "mso_mdoc" } })
    }
  }
  func testDCQLClaimOrderHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.dcqlNotSatisfied) {
      try f.validate(
        try f.jar { _, payload in
          mutateCredential(&payload) {
            $0["claims"] = oid4vpClaims.reversed().map { ["id": $0, "path": [$0]] }
          }
        })
    }
  }
  func testDCQLExactClaimSetHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.dcqlNotSatisfied) {
      try f.validate(
        try f.jar { _, payload in
          mutateCredential(&payload) {
            $0["claims"] = oid4vpClaims.dropLast().map { ["id": $0, "path": [$0]] }
          }
        })
    }
  }
  func testUnsupportedResponseAlgorithmHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.unsupportedResponseAlgorithm) {
      try f.validate(
        try f.jar { _, payload in mutateResponseKey(&payload) { $0["alg"] = "ECDH-1PU" } })
    }
  }
  func testUnsupportedResponseCurveHasOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.unsupportedResponseCurve) {
      try f.validate(
        try f.jar { _, payload in mutateResponseKey(&payload) { $0["crv"] = "P-384" } })
    }
  }
  func testResponseEncryptionDowngradeAndOutsideAdvertisedValuesHaveOwnReason() throws {
    let f = try OpenID4VPFixture()
    assertReject(.responseEncryptionDowngrade) {
      try f.validate(
        try f.jar { _, payload in
          var metadata = payload["client_metadata"] as! [String: Any]
          metadata["encrypted_response_enc_values_supported"] = [oid4vpCanon.walletEncryptionPreference.last!]
          payload["client_metadata"] = metadata
        })
    }
    assertReject(.responseEncryptionDowngrade) {
      try f.validate(
        try f.jar { _, payload in
          var metadata = payload["client_metadata"] as! [String: Any]
          metadata["encrypted_response_enc_values_supported"] =
            oid4vpCanon.metadataEncryption + ["OUTSIDE_ADVERTISED_SET"]
          payload["client_metadata"] = metadata
        })
    }
  }

  func testPublicPathAcceptsCanonAndEmitsFreshDecryptableECDHESP256A256GCM() throws {
    let first = try OpenID4VPFixture()
    var random = FixedOpenIDRandom(seed: 40)
    let response = try OpenID4VPResponseEncryptor.encrypt(
      request: first.validate(try first.jar()), pidPresentation: "issuer~disclosure~kb-jwt",
      random: &random)
    XCTAssertEqual(
      try first.decrypt(response),
      ["state": first.state, oid4vpCanon.credentialID: "issuer~disclosure~kb-jwt"])
    let protected = String(decoding: response, as: UTF8.self).split(
      separator: ".", omittingEmptySubsequences: false)[0]
    let header = try oracleObject(b64decode(String(protected)))
    XCTAssertEqual(Set(header.keys), Set(oid4vpCanon.jweHeaderFields))
    XCTAssertEqual(header["alg"] as? String, oid4vpCanon.responseJWEAlgorithm)
    XCTAssertEqual(header["enc"] as? String, oid4vpCanon.responseJWEEncryption)
    XCTAssertEqual((header["epk"] as? [String: Any])?["crv"] as? String, oid4vpCanon.responseJWECurve)
    XCTAssertEqual(b64decode(header["apu"] as! String).count, oid4vpCanon.jweAPUBytes)
    let second = try OpenID4VPFixture()
    var otherRandom = FixedOpenIDRandom(seed: 40)
    let another = try OpenID4VPResponseEncryptor.encrypt(
      request: second.validate(try second.jar()), pidPresentation: "issuer~disclosure~kb-jwt",
      random: &otherRandom)
    XCTAssertNotEqual(
      protected,
      String(decoding: another, as: UTF8.self).split(
        separator: ".", omittingEmptySubsequences: false)[0])
  }

  func testObligationMapCoversEveryReasonAndRejectionOracleCannotDiscardFailures() {
    XCTAssertEqual(Set(oid4vpObligationReasons.keys), ["AC1", "AC2", "AC3", "AC4", "AC5", "AC6"])
    let mapped = oid4vpObligationReasons.values.flatMap(Array.init)
    XCTAssertEqual(mapped.count, Set(mapped).count)
    XCTAssertEqual(Set(mapped), Set(OpenID4VPRejection.allCases))
    XCTAssertNil(caughtReason {})
    XCTAssertEqual(caughtReason { throw OpenID4VPRefusal(reason: .jarUnsigned) }, .jarUnsigned)
    XCTAssertNotEqual(caughtReason { throw OpenID4VPRefusal(reason: .jarUnsigned) }, .jarAbsent)
  }

  func testMOB01RejectsTrailingBytesInX5CRootAndDuplicateCertSmuggling() throws {
    let f = try OpenID4VPFixture()
    // Trailing-byte root smuggling: [leaf, root || 0x00] must be rejected with .x5cChainInvalid.
    assertReject(.x5cChainInvalid) {
      try f.validate(
        try f.jar { header, _ in
          header["x5c"] = [
            f.leafDER.base64EncodedString(),
            (f.rootDER + Data([0x00])).base64EncodedString(),
          ]
        })
    }
    // Trailing-byte duplicate leaf smuggling: [leaf, leaf || 0x00] must be rejected with .x5cChainInvalid.
    assertReject(.x5cChainInvalid) {
      try f.validate(
        try f.jar { header, _ in
          header["x5c"] = [
            f.leafDER.base64EncodedString(),
            (f.leafDER + Data([0x00])).base64EncodedString(),
          ]
        })
    }
    // Trailing-byte duplicate intermediate smuggling: [leaf, intermediate, intermediate || 0x00].
    let withIntermediate = try adversarialPath(now: f.now, includeIntermediate: true)
    let smuggled = AdversarialCertificatePath(
      leafKey: withIntermediate.leafKey,
      chain: withIntermediate.chain + [withIntermediate.chain.last! + Data([0x00])],
      root: withIntermediate.root)
    assertReject(.x5cChainInvalid) { try f.validateBound(smuggled) }
    // Trailing-byte acceptedRootDER must also be rejected with .x5cChainInvalid.
    assertReject(.x5cChainInvalid) {
      try f.validate(try f.jar(), trust: try f.trust(acceptedRootDER: f.rootDER + Data([0x00])))
    }
    // Exact root included remains rejected with .x5cRootIncluded.
    assertReject(.x5cRootIncluded) {
      try f.validate(
        try f.jar { header, _ in
          header["x5c"] = [f.leafDER.base64EncodedString(), f.rootDER.base64EncodedString()]
        })
    }
  }
}

final class OpenID4VPFixture {
  let now = Int64(Date().timeIntervalSince1970)
  let requestID = b64(Data((0..<oid4vpCanon.requestIDBytes).map { UInt8($0 + 1) }))
  lazy var requestURI = oid4vpCanon.requestURI(requestID)
  lazy var responseURI = oid4vpCanon.responseURI(requestID)
  let nonce = b64(Data((0..<oid4vpCanon.nonceBytes).map { UInt8($0 + 33) }))
  let state = b64(Data((0..<oid4vpCanon.stateBytes).map { UInt8($0 + 65) }))
  private let signingKey: WalletECDSAKey
  private let chain: SyntheticCertificateChain
  let leafDER: Data
  let rootDER: Data
  private let responseKey: WalletECDSAKey
  private let projectionKey: WalletECDSAKey
  let clientID: String
  private let aki = Data((91...110).map(UInt8.init))

  init() throws {
    signingKey = try WalletECDSA.generate()
    chain = try X509SyntheticIssuer.issue(
      publicKey: signingKey.publicKey, options: SyntheticLeafOptions(purpose: .readerAuth),
      now: Date())
    leafDER = chain.leafDER
    rootDER = chain.rootDER
    responseKey = try WalletECDSA.generate()
    projectionKey = try WalletECDSA.generate()
    clientID = try oid4vpCanon.clientID(leafDER)
  }

  func validate(
    _ jar: Data, trust: OpenID4VPTrust? = nil, requestURI: String? = nil,
    invocationClientID: String? = nil
  ) throws
    -> ValidatedOpenID4VPRequest
  {
    try OpenID4VPRequestValidator.validate(
      requestURI: requestURI ?? self.requestURI, invocationClientID: invocationClientID ?? clientID,
      jarBytes: jar,
      trust: trust ?? self.trust(), trustedNow: now)
  }

  fileprivate func validateBound(_ path: AdversarialCertificatePath) throws
    -> ValidatedOpenID4VPRequest
  {
    let boundClientID = try oid4vpCanon.clientID(path.chain[0])
    let jar = try self.jar(signingKey: path.leafKey) { header, payload in
      header["x5c"] = path.chain.map { $0.base64EncodedString() }
      payload["client_id"] = boundClientID
    }
    let trust = try self.trust(
      leafDERDigest: WalletEncoding.sha256Hex(path.chain[0]),
      leafSPKIDigest: WalletEncoding.sha256Hex(path.leafKey.publicKey.spkiDER),
      acceptedRootDER: path.root)
    return try validate(jar, trust: trust, invocationClientID: boundClientID)
  }

  func jar(
    signingKey: WalletECDSAKey? = nil,
    mutate: (inout [String: Any], inout [String: Any]) -> Void = { _, _ in }
  ) throws -> Data {
    var header: [String: Any] = [
      "alg": oid4vpCanon.requestSigningAlgorithm, "typ": oid4vpCanon.requestTyp,
      "x5c": [leafDER.base64EncodedString()],
    ]
    var payload = payloadValue()
    mutate(&header, &payload)
    let encodedHeader = b64(try oracleJSON(header))
    let encodedPayload = b64(try oracleJSON(payload))
    let input = Data("\(encodedHeader).\(encodedPayload)".utf8)
    let signature = try WalletECDSA.signRaw(input, with: signingKey ?? self.signingKey)
    return Data("\(encodedHeader).\(encodedPayload).\(b64(signature))".utf8)
  }

  func trust(
    leafDERDigest: String? = nil, leafSPKIDigest: String? = nil,
    intendedUse: String = "online identity authentication", validUntil: Int64? = nil,
    status: AccessCertificateStatus = .current, signatureCorrupt: Bool = false,
    acceptedRootDER: Data? = nil
  ) throws -> OpenID4VPTrust {
    let derDigest = try leafDERDigest ?? WalletEncoding.sha256Hex(leafDER)
    let spkiDigest = try leafSPKIDigest ?? WalletEncoding.sha256Hex(signingKey.publicKey.spkiDER)
    let until = validUntil ?? now + 600
    let fields = projectionFields(
      leafDERDigest: derDigest, leafSPKIDigest: spkiDigest, intendedUse: intendedUse,
      validUntil: until, status: status)
    var signature = try WalletECDSA.signRaw(oracleJSON(fields), with: projectionKey)
    if signatureCorrupt { signature[0] ^= 1 }
    return OpenID4VPTrust(
      acceptedRootDER: acceptedRootDER ?? rootDER,
      projection: SignedRelyingPartyProjection(
        rpID: "rp-syn-egov-login", serviceID: "egov-login", serviceInstanceID: "egov-login-primary",
        intendedUse: intendedUse, policyVersion: "rp-policy-v1",
        responseURIPrefix: oid4vpCanon.responseURIPrefix,
        allowedAttributes: Set(oid4vpClaims), pidAuthorityKeyIdentifier: aki,
        leafDERSHA256: derDigest, leafSPKISHA256: spkiDigest, validFrom: now - 60,
        validUntil: until, certificateStatus: status, signerPublicKey: projectionKey.publicKey,
        signature: signature))
  }

  func unrelatedRootDER() throws -> Data {
    try X509SyntheticIssuer.issue(
      publicKey: WalletECDSA.generate().publicKey,
      options: SyntheticLeafOptions(purpose: .readerAuth), now: Date()
    ).rootDER
  }

  func decrypt(_ compact: Data) throws -> [String: String] {
    let parts = String(decoding: compact, as: UTF8.self).split(
      separator: ".", omittingEmptySubsequences: false)
    XCTAssertEqual(parts.count, 5)
    XCTAssertTrue(parts[1].isEmpty)
    let header = try oracleObject(b64decode(String(parts[0])))
    let epk = header["epk"] as! [String: Any]
    let peer = try WalletECDSA.publicKey(
      x: b64decode(epk["x"] as! String), y: b64decode(epk["y"] as! String))
    let secret = try WalletECDSA.sharedSecret(privateKey: responseKey, peerPublicKey: peer)
    let apu = b64decode(header["apu"] as! String)
    let apv = b64decode(header["apv"] as! String)
    let cek = try concatKDF(secret: secret, apu: apu, apv: apv)
    let plaintext = try WalletCrypto.aesGCMDecrypt(
      key: cek, iv: b64decode(String(parts[2])), aad: Data(parts[0].utf8),
      ciphertext: b64decode(String(parts[3])), tag: b64decode(String(parts[4])))
    let value = try oracleObject(plaintext)
    let token = value["vp_token"] as! [String: Any]
    return [
      "state": value["state"] as! String,
      oid4vpCanon.credentialID: (token[oid4vpCanon.credentialID] as! [String]).first!,
    ]
  }

  private func payloadValue() -> [String: Any] {
    precondition(
      responseKey.publicKey.x.count == oid4vpCanon.jwkCoordinateBytes
        && responseKey.publicKey.y.count == oid4vpCanon.jwkCoordinateBytes)
    let key: [String: Any] = [
      "alg": oid4vpCanon.responseJWEAlgorithm, "crv": oid4vpCanon.responseJWECurve,
      "kid": b64(Data((0..<oid4vpCanon.jwkKidBytes).map { UInt8($0 + 3) })),
      "kty": oid4vpCanon.jwkType,
      "use": oid4vpCanon.jwkUse, "x": b64(responseKey.publicKey.x), "y": b64(responseKey.publicKey.y),
    ]
    let metadata: [String: Any] = [
      "encrypted_response_enc_values_supported": oid4vpCanon.metadataEncryption, "jwks": ["keys": [key]],
      "vp_formats_supported": [
        oid4vpCanon.credentialFormat: [
          "kb-jwt_alg_values": oid4vpCanon.kbJWTAlgorithms,
          "sd-jwt_alg_values": oid4vpCanon.sdJWTAlgorithms,
        ]
      ],
    ]
    let credential: [String: Any] = [
      "claims": oid4vpClaims.map { ["id": $0, "path": [$0]] },
      "format": oid4vpCanon.credentialFormat, "id": oid4vpCanon.credentialID,
      "meta": ["vct_values": [oid4vpCanon.credentialVCT]],
      "trusted_authorities": [["type": oid4vpCanon.trustedAuthorityType, "values": [b64(aki)]]],
    ]
    let issuedAt = now - 1
    return [
      "aud": oid4vpCanon.audience, "client_id": clientID, "client_metadata": metadata,
      "dcql_query": ["credentials": [credential]], "exp": issuedAt + oid4vpCanon.ttl,
      "iat": issuedAt, "nonce": nonce,
      "response_mode": oid4vpCanon.responseMode, "response_type": oid4vpCanon.responseType,
      "response_uri": responseURI,
      "state": state,
    ]
  }

  private func projectionFields(
    leafDERDigest: String, leafSPKIDigest: String, intendedUse: String, validUntil: Int64,
    status: AccessCertificateStatus
  ) -> [String: Any] {
    [
      "allowed_attributes": oid4vpClaims.sorted(), "certificate_status": status.rawValue,
      "domain": "BGOW_SIGNED_RP_PROJECTION_V1", "intended_use": intendedUse,
      "leaf_der_sha256": leafDERDigest, "leaf_spki_sha256": leafSPKIDigest,
      "pid_authority_key_identifier": b64(aki), "policy_version": "rp-policy-v1",
      "response_uri_prefix": oid4vpCanon.responseURIPrefix,
      "rp_id": "rp-syn-egov-login", "service_id": "egov-login",
      "service_instance_id": "egov-login-primary", "valid_from": now - 60,
      "valid_until": validUntil,
    ]
  }
}

fileprivate struct AdversarialCertificatePath {
  let leafKey: WalletECDSAKey
  let chain: [Data]
  let root: Data
}

private func adversarialPath(
  now: Int64, rootPathLength: UInt64? = nil, includeIntermediate: Bool = false,
  intermediateRequiresExplicitPolicy: Bool = false,
  leafExtendedKeyUsages: [String] = [X509SyntheticIssuer.readerAuthEKUOID],
  includeReaderAuthenticationOIDDecoy: Bool = false, leafValidUntil: Int64? = nil
) throws -> AdversarialCertificatePath {
  let rootKey = try WalletECDSA.generate()
  let intermediateKey = try WalletECDSA.generate()
  let leafKey = try WalletECDSA.generate()
  let rootName = testCertificateName("adversarial-root")
  let intermediateName = testCertificateName("adversarial-intermediate")
  let leafName = testCertificateName("adversarial-leaf")
  let notBefore = Date(timeIntervalSince1970: TimeInterval(now - 60))
  let notAfter = Date(timeIntervalSince1970: TimeInterval(now + 3_600))
  var rootConstraintValues = [DerEncoding.boolean(true)]
  if let rootPathLength { rootConstraintValues.append(DerEncoding.integer(rootPathLength)) }
  let root = try testCertificate(
    publicKey: rootKey.publicKey, signingKey: rootKey, issuer: rootName, subject: rootName,
    serial: Data([1]), notBefore: notBefore, notAfter: notAfter,
    extensions: [
      testExtension(
        oid: "2.5.29.19", critical: true,
        inner: DerEncoding.value(tag: 0x30, DerEncoding.join(rootConstraintValues))),
      testExtension(
        oid: "2.5.29.15", critical: true,
        inner: DerEncoding.bitString(Data([0x04]), unusedBits: 2)),
    ])
  let issuerName: Data
  let issuerKey: WalletECDSAKey
  var intermediates = [Data]()
  if includeIntermediate {
    var intermediateExtensions = [
      testExtension(
        oid: "2.5.29.19", critical: true,
        inner: DerEncoding.sequence(DerEncoding.boolean(true))),
      testExtension(
        oid: "2.5.29.15", critical: true,
        inner: DerEncoding.bitString(Data([0x04]), unusedBits: 2)),
    ]
    if intermediateRequiresExplicitPolicy {
      intermediateExtensions.append(testExtension(
        oid: "2.5.29.36", critical: true,
        inner: DerEncoding.sequence(DerEncoding.value(tag: 0x80, Data([0])))))
    }
    intermediates.append(try testCertificate(
      publicKey: intermediateKey.publicKey, signingKey: rootKey, issuer: rootName,
      subject: intermediateName, serial: Data([2]), notBefore: notBefore, notAfter: notAfter,
      extensions: intermediateExtensions))
    issuerName = intermediateName
    issuerKey = intermediateKey
  } else {
    issuerName = rootName
    issuerKey = rootKey
  }
  var leafExtensions = [
    testExtension(oid: "2.5.29.19", critical: true, inner: DerEncoding.sequence()),
    testExtension(
      oid: "2.5.29.15", critical: true,
      inner: DerEncoding.bitString(Data([0x80]), unusedBits: 7)),
    testExtension(
      oid: "2.5.29.37", critical: false,
      inner: DerEncoding.value(
        tag: 0x30, DerEncoding.join(leafExtendedKeyUsages.map(DerEncoding.oid)))),
  ]
  if includeReaderAuthenticationOIDDecoy {
    leafExtensions.append(testExtension(
      oid: "1.3.6.1.4.1.55555.1", critical: false,
      inner: DerEncoding.sequence(DerEncoding.oid(X509SyntheticIssuer.readerAuthEKUOID))))
  }
  let leaf = try testCertificate(
    publicKey: leafKey.publicKey, signingKey: issuerKey, issuer: issuerName, subject: leafName,
    serial: Data([3]), notBefore: notBefore,
    notAfter: Date(timeIntervalSince1970: TimeInterval(leafValidUntil ?? now + 3_600)),
    extensions: leafExtensions)
  return AdversarialCertificatePath(leafKey: leafKey, chain: [leaf] + intermediates, root: root)
}

private func testCertificate(
  publicKey: WalletECPublicKey, signingKey: WalletECDSAKey, issuer: Data, subject: Data,
  serial: Data, notBefore: Date, notAfter: Date, extensions: [Data]
) throws -> Data {
  let algorithm = DerEncoding.sequence(DerEncoding.oid(X509SyntheticIssuer.ecdsaSHA256OID))
  let tbs = DerEncoding.sequence(
    DerEncoding.context(0, DerEncoding.integer(2)), DerEncoding.unsignedInteger(serial), algorithm,
    issuer, DerEncoding.sequence(DerEncoding.utcTime(notBefore), DerEncoding.utcTime(notAfter)),
    subject, publicKey.spkiDER,
    DerEncoding.context(3, DerEncoding.value(tag: 0x30, DerEncoding.join(extensions))))
  return DerEncoding.sequence(
    tbs, algorithm, DerEncoding.bitString(try WalletECDSA.signDER(tbs, with: signingKey)))
}

private func testExtension(oid: String, critical: Bool, inner: Data) -> Data {
  if critical {
    return DerEncoding.sequence(
      DerEncoding.oid(oid), DerEncoding.boolean(true), DerEncoding.octetString(inner))
  }
  return DerEncoding.sequence(DerEncoding.oid(oid), DerEncoding.octetString(inner))
}

private func testCertificateName(_ commonName: String) -> Data {
  DerEncoding.sequence(DerEncoding.set(DerEncoding.sequence(
    DerEncoding.oid("2.5.4.3"), DerEncoding.utf8(commonName))))
}

private struct FixedOpenIDRandom: RandomOctets {
  var seed: UInt8
  mutating func next(count: Int) throws -> Data {
    Data(
      (0..<count).map { _ in
        defer { seed &+= 1 }
        return seed
      })
  }
}

private func assertReject(_ reason: OpenID4VPRejection, _ body: () throws -> Any) {
  XCTAssertEqual(caughtReason(body), reason, "expected \(reason.rawValue)")
}
private func caughtReason(_ body: () throws -> Any) -> OpenID4VPRejection? {
  do {
    _ = try body()
    return nil
  } catch let error as OpenID4VPRefusal { return error.reason } catch { return nil }
}

private func mutateCredential(
  _ payload: inout [String: Any], _ mutation: (inout [String: Any]) -> Void
) {
  var dcql = payload["dcql_query"] as! [String: Any]
  var credentials = dcql["credentials"] as! [[String: Any]]
  var credential = credentials[0]
  mutation(&credential)
  credentials[0] = credential
  dcql["credentials"] = credentials
  payload["dcql_query"] = dcql
}
private func mutateResponseKey(
  _ payload: inout [String: Any], _ mutation: (inout [String: Any]) -> Void
) {
  var metadata = payload["client_metadata"] as! [String: Any]
  var jwks = metadata["jwks"] as! [String: Any]
  var keys = jwks["keys"] as! [[String: Any]]
  var key = keys[0]
  mutation(&key)
  keys[0] = key
  jwks["keys"] = keys
  metadata["jwks"] = jwks
  payload["client_metadata"] = metadata
}
private func oracleJSON(_ value: Any) throws -> Data {
  try JSONSerialization.data(
    withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])
}
private func oracleObject(_ data: Data) throws -> [String: Any] {
  try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
}
private func b64(_ value: Data) -> String {
  value.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(
    of: "/", with: "_"
  ).replacingOccurrences(of: "=", with: "")
}
private func b64decode(_ value: String) -> Data {
  Data(
    base64Encoded: value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(
      of: "_", with: "/") + String(repeating: "=", count: (4 - value.count % 4) % 4))!
}
private func uint32(_ value: UInt32) -> Data { withUnsafeBytes(of: value.bigEndian) { Data($0) } }
private func concatKDF(secret: Data, apu: Data, apv: Data) throws -> Data {
  func lp(_ value: Data) -> Data { uint32(UInt32(value.count)) + value }
  guard oid4vpCanon.responseJWEEncryption.hasPrefix("A"),
    oid4vpCanon.responseJWEEncryption.hasSuffix("GCM"),
    let keyBits = UInt32(oid4vpCanon.responseJWEEncryption.dropFirst().dropLast(3))
  else {
    throw CanonLoadError.message(
      "unsupported canonical content encryption: \(oid4vpCanon.responseJWEEncryption)")
  }
  return try WalletCrypto.sha256(
    uint32(1) + secret + lp(Data(oid4vpCanon.responseJWEEncryption.utf8)) + lp(apu) + lp(apv)
      + uint32(keyBits))
}
