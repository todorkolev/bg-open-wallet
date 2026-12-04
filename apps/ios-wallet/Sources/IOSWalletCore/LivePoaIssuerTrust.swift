import Foundation

public protocol LivePoaCRLStore: Sendable {
    func load() throws -> Data?
    func save(_ der: Data) throws
}

public struct PartitionedLivePoaCRLStore: LivePoaCRLStore {
    private let storage: any DemoWalletStorage

    public init(storage: any DemoWalletStorage) {
        self.storage = storage
    }

    public func load() throws -> Data? {
        try storage.load(.poaDocumentCRL)
    }

    public func save(_ der: Data) throws {
        try storage.save(der, partition: .poaDocumentCRL)
    }
}

final class LivePoaCRLState: @unchecked Sendable {
    private let lock = NSLock()
    private var currentDER: Data
    private var currentNumber: Data?
    private var currentDigest: String
    private var currentNextUpdate: Date?
    private let store: (any LivePoaCRLStore)?
    private let storeLoadFailed: Bool

    init(initialDER: Data, store: (any LivePoaCRLStore)?) {
        self.store = store
        let initialMeta = try? LivePoaIssuerTrust.inspectCRLMetadata(initialDER)
        var chosenDER = initialDER
        var chosenNumber = initialMeta?.crlNumber
        var chosenNext = initialMeta?.nextUpdate
        var failed = (initialMeta?.crlNumber == nil)
        if let store {
            do {
                if let storedDER = try store.load() {
                    if let storedMeta = try? LivePoaIssuerTrust.inspectCRLMetadata(storedDER),
                       let storedNumber = storedMeta.crlNumber {
                        if let existingNumber = chosenNumber {
                            let cmp = LivePoaIssuerTrust.compareUnsignedBigInt(storedNumber, existingNumber)
                            if cmp > 0 {
                                chosenDER = storedDER
                                chosenNumber = storedNumber
                                chosenNext = storedMeta.nextUpdate
                            } else if cmp == 0 {
                                let storedDigest = try? WalletEncoding.sha256Hex(storedDER)
                                let bundledDigest = try? WalletEncoding.sha256Hex(chosenDER)
                                if storedDigest == nil || bundledDigest == nil || storedDigest != bundledDigest {
                                    failed = true
                                }
                            }
                        } else {
                            chosenDER = storedDER
                            chosenNumber = storedNumber
                            chosenNext = storedMeta.nextUpdate
                        }
                    } else {
                        failed = true
                    }
                }
            } catch {
                failed = true
            }
        }
        self.storeLoadFailed = failed
        self.currentDER = chosenDER
        self.currentNumber = chosenNumber
        self.currentNextUpdate = chosenNext
        self.currentDigest = (try? WalletEncoding.sha256Hex(chosenDER)) ?? ""
    }

    func snapshotDER() throws -> Data {
        try lock.withLock {
            guard !storeLoadFailed, currentNumber != nil else {
                throw LiveWalletError.trustRequired
            }
            return currentDER
        }
    }

    func isExpired(at now: Date) -> Bool {
        lock.withLock {
            guard !storeLoadFailed, let next = currentNextUpdate else { return true }
            return now >= next
        }
    }

    func commitIfMonotonic(der: Data, number: Data, nextUpdate: Date) throws {
        let digest = try WalletEncoding.sha256Hex(der)
        try lock.withLock {
            guard !storeLoadFailed else { throw LiveWalletError.trustRequired }
            if let prior = currentNumber {
                let cmp = LivePoaIssuerTrust.compareUnsignedBigInt(number, prior)
                guard cmp > 0 || (cmp == 0 && digest == currentDigest) else {
                    throw LiveWalletError.trustRequired
                }
            }
            try store?.save(der)
            currentDER = der
            currentNumber = number
            currentDigest = digest
            currentNextUpdate = nextUpdate
        }
    }
}

/// Release-provisioned PoA trust. PID roots alone cannot admit proof-of-age mdocs.
public struct LivePoaIssuerTrust: Sendable {
    private static let retirementReceiptClaims: Set<String> = [
        "iss", "aud", "iat", "exp", "jti", "domain", "profile_id", "run_id",
        "family_dpop_jkt", "successor_batch_association_id",
        "successor_generation_id", "predecessor_generation_id",
        "ordered_30_predecessor_status_references", "target_status",
    ]

    public let plannedTeardown: Date?
    private let statusSigner: WalletECPublicKey?
    private let signerHistory: PIDSigningHistory?
    private let roots: [Data]
    private let trustOrigin: String?
    private let crlState: LivePoaCRLState?
    private let verifier: @Sendable (Data, WalletECPublicKey, String, Date) throws -> VerifiedIssuerSigned

    init(statusSigner: WalletECPublicKey? = nil, signerHistory: PIDSigningHistory? = nil,
         plannedTeardown: Date? = nil, roots: [Data] = [], trustOrigin: String? = nil,
         crlState: LivePoaCRLState? = nil,
         verifier: @escaping @Sendable (Data, WalletECPublicKey, String, Date) throws -> VerifiedIssuerSigned) {
        self.statusSigner = statusSigner
        self.signerHistory = signerHistory
        self.plannedTeardown = plannedTeardown
        self.roots = roots
        self.trustOrigin = trustOrigin
        self.crlState = crlState
        self.verifier = verifier
    }

    public init(roots: [Data], history: PIDSigningHistory, crl: Data, trustOrigin: String,
                statusSigner: WalletECPublicKey? = nil, pidRoots: [Data] = [],
                plannedTeardown: Date? = nil, crlStore: (any LivePoaCRLStore)? = nil) {
        let normalizedOrigin = trustOrigin.hasSuffix("/") ? String(trustOrigin.dropLast()) : trustOrigin
        let effectiveTeardown = plannedTeardown ?? history.plannedTeardown
        let state = LivePoaCRLState(initialDER: crl, store: crlStore)
        self.init(
            statusSigner: statusSigner,
            signerHistory: history,
            plannedTeardown: effectiveTeardown,
            roots: roots,
            trustOrigin: normalizedOrigin,
            crlState: state
        ) { encoded, target, run, now in
            guard let effectiveTeardown else { throw LiveWalletError.trustRequired }
            let pidSigners = Set(try pidRoots.map { try Certificate($0).spki })
            guard try roots.allSatisfy({ !pidSigners.contains(try Certificate($0).spki) })
            else { throw LiveWalletError.trustRequired }
            let admitted = try MdocIssuerSignedVerifier.verify(
                encoded,
                trustedIssuerRoots: roots,
                expectedDeviceKey: target,
                admittedDocTypes: [MdocIssuerSignedVerifier.ageDocType],
                now: now,
                plannedTeardown: effectiveTeardown
            )
            let row = try history.requireAuthorizedRow(
                runID: run,
                role: .poaMdoc,
                certificate: admitted.issuerSigningCertificate,
                spki: admitted.issuerSigningKeySPKI,
                issuedAt: admitted.validFrom
            )
            try MdocIssuerSignedVerifier.requireDeterministicValidity(
                validFrom: admitted.validFrom,
                validUntil: admitted.validUntil,
                expectedActivation: row.signingNotBefore,
                signerCertificate: admitted.issuerSigningCertificate,
                rootCertificate: admitted.matchedRootCertificate,
                plannedTeardown: effectiveTeardown
            )
            try Self.verifyCRL(try state.snapshotDER(), roots: roots, leaf: admitted.issuerSigningCertificate, now: now, run: run,
                          point: normalizedOrigin + "/mdoc/" + MdocIssuerSignedVerifier.ageDocType + "/crl/" + run + ".crl")
            return admitted
        }
    }

    func verify(_ encoded: Data, target: WalletECPublicKey, run: String, now: Date) throws -> VerifiedIssuerSigned {
        try verifier(encoded, target, run, now)
    }

    public func crlEndpoint(run: String) -> URL? {
        guard let trustOrigin else { return nil }
        return URL(string: trustOrigin + "/mdoc/" + MdocIssuerSignedVerifier.ageDocType + "/crl/" + run + ".crl")
    }

    public func isCRLExpired(at now: Date) -> Bool {
        crlState?.isExpired(at: now) ?? false
    }

    public func updateDocumentSignerCRL(_ crlDER: Data, run: String, now: Date) throws {
        guard let crlState, let trustOrigin else { throw LiveWalletError.trustRequired }
        let point = trustOrigin + "/mdoc/" + MdocIssuerSignedVerifier.ageDocType + "/crl/" + run + ".crl"
        let (crlNumber, nextUpdate) = try Self.validateCRLEnvelope(
            crlDER, roots: roots, now: now, run: run, point: point, requireNumber: true
        )
        guard let number = crlNumber else { throw LiveWalletError.trustRequired }
        try crlState.commitIfMonotonic(der: crlDER, number: number, nextUpdate: nextUpdate)
    }

    func requireRetirementReceipt(_ receipt: String, run: String, generation: Int64, references: [[String: Any]],
                                  familyKey: WalletECPublicKey, statusOrigin: String, now: Date) throws {
        guard let statusSigner, let signerHistory else { throw LiveWalletError.trustRequired }
        let parts = receipt.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3, parts.allSatisfy({ !$0.isEmpty && fullyMatches($0, "[A-Za-z0-9_-]+") }) else {
            throw LiveWalletError.unexpectedResponse
        }
        let headerBytes = try WalletEncoding.decodeBase64URL(parts[0], field: "retirement header")
        let payloadBytes = try WalletEncoding.decodeBase64URL(parts[1], field: "retirement claims")
        let signature = try WalletEncoding.decodeBase64URL(parts[2], field: "retirement signature")
        guard WalletEncoding.base64URL(headerBytes) == parts[0],
              WalletEncoding.base64URL(payloadBytes) == parts[1],
              WalletEncoding.base64URL(signature) == parts[2],
              LivePIDPairActivation.isLowSRaw(signature) else {
            throw LiveWalletError.unexpectedResponse
        }
        let header = try LiveResponseJSON.object(headerBytes)
        let claims = try LiveResponseJSON.object(payloadBytes)
        guard try CanonicalJSON.encode(header) == headerBytes,
              try CanonicalJSON.encode(claims) == payloadBytes else {
            throw LiveWalletError.unexpectedResponse
        }
        let algorithm = header["alg"] as? String
        let keyID = header["kid"] as? String
        let signerID = "poa-status-signer." + WalletEncoding.base64URL(try WalletCrypto.sha256(statusSigner.spkiDER))
        guard Set(header.keys) == ["alg", "kid", "typ"], algorithm == "ES256", keyID == signerID,
              header["typ"] as? String == "application/vnd.bg-open-wallet.proof-of-age-generation-retirement-authorization+jwt",
              Set(claims.keys) == Self.retirementReceiptClaims,
              let jti = claims["jti"] as? String, (1...128).contains(jti.count),
              jti.unicodeScalars.allSatisfy({ (0x21...0x7e).contains($0.value) }),
              let associationID = claims["successor_batch_association_id"] as? String,
              claims["iss"] as? String == statusOrigin, claims["aud"] as? String == "SVC-STATUS",
              claims["profile_id"] as? String == "onboarding-synthetic-v1",
              claims["domain"] as? String == "BGOW_PROOF_OF_AGE_GENERATION_RETIREMENT_AUTHORIZATION_V1",
              claims["run_id"] as? String == run, claims["target_status"] as? String == "INVALID",
              try claims["family_dpop_jkt"] as? String == familyKey.rfc7638Thumbprint,
              try LiveCredentialWire.integer(claims["predecessor_generation_id"]) == generation,
              try LiveCredentialWire.integer(claims["successor_generation_id"]) == generation + 1,
              let receiptRefs = claims["ordered_30_predecessor_status_references"] as? [[String: Any]],
              references.count == 30, try CanonicalJSON.encode(references) == CanonicalJSON.encode(receiptRefs)
        else { throw LiveWalletError.unexpectedResponse }
        _ = try LiveCredentialWire.canonicalBase64URL(associationID, bytes: 16)
        guard let plannedTeardown else { throw LiveWalletError.trustRequired }
        let issuedAt = try Date(timeIntervalSince1970: TimeInterval(LiveCredentialWire.integer(claims["iat"])))
        let expires = try Date(timeIntervalSince1970: TimeInterval(LiveCredentialWire.integer(claims["exp"])))
        guard Int64(expires.timeIntervalSince1970) == Int64(plannedTeardown.timeIntervalSince1970) else {
            throw LiveWalletError.unexpectedResponse
        }
        try signerHistory.requireAuthorized(runID: run, role: .poaStatus, spki: statusSigner.spkiDER, issuedAt: issuedAt)
        guard issuedAt <= now, now < expires, WalletECDSA.verifyRaw(signature,
                data: Data(parts.prefix(2).joined(separator: ".").utf8), publicKey: statusSigner)
        else { throw LiveWalletError.unexpectedResponse }
    }

    private struct Certificate {
        let issuer: Data
        let subject: Data
        let serial: Data
        let spki: Data
        let extensions: [Data: Data]

        init(_ encoded: Data) throws {
            var der = DERReader(encoded)
            var outer = DERReader(try der.read(tag: 0x30))
            var tbs = DERReader(try outer.read(tag: 0x30))
            if tbs.nextTag == 0xa0 { _ = try tbs.read(tag: 0xa0) }
            serial = try tbs.read(tag: 0x02)
            _ = try tbs.read(tag: 0x30)
            issuer = try tbs.read(tag: 0x30)
            _ = try tbs.read(tag: 0x30)
            subject = try tbs.read(tag: 0x30)
            spki = DerEncoding.sequence(try tbs.read(tag: 0x30))
            guard tbs.nextTag == 0xa3 else { throw LiveWalletError.trustRequired }
            extensions = try readExtensions(try tbs.read(tag: 0xa3), allowCritical: nil)
            try tbs.requirePoaEnd()
        }
    }

    struct CRLMetadata {
        let crlNumber: Data?
        let nextUpdate: Date
    }

    static func inspectCRLMetadata(_ encoded: Data) throws -> CRLMetadata {
        var der = DERReader(encoded)
        var outer = DERReader(try der.read(tag: 0x30))
        try der.requirePoaEnd()
        let tbsDER = try outer.read(tag: 0x30)
        var tbs = DERReader(tbsDER)
        guard try tbs.read(tag: 0x02) == Data([1]) else { throw LiveWalletError.trustRequired }
        _ = try tbs.read(tag: 0x30)
        _ = try tbs.read(tag: 0x30)
        _ = try MdocIssuerSignedVerifier.certificateDate(&tbs)
        let until = try MdocIssuerSignedVerifier.certificateDate(&tbs)
        if tbs.nextTag == 0x30 { _ = try tbs.read(tag: 0x30) }
        var crlNumber: Data?
        if tbs.nextTag == 0xa0 {
            let exts = try readExtensions(try tbs.read(tag: 0xa0), allowCritical: nil)
            if let raw = exts[DerEncoding.oid("2.5.29.20")] {
                crlNumber = try parseNonNegativeASN1Integer(raw)
            }
        }
        return CRLMetadata(crlNumber: crlNumber, nextUpdate: until)
    }

    static func compareUnsignedBigInt(_ lhs: Data, _ rhs: Data) -> Int {
        let a = lhs.drop(while: { $0 == 0 })
        let b = rhs.drop(while: { $0 == 0 })
        if a.count != b.count { return a.count < b.count ? -1 : 1 }
        for (x, y) in zip(a, b) where x != y {
            return x < y ? -1 : 1
        }
        return 0
    }

    private static func parseNonNegativeASN1Integer(_ raw: Data) throws -> Data {
        var reader = DERReader(raw)
        let bytes = try reader.read(tag: 0x02)
        try reader.requirePoaEnd()
        guard !bytes.isEmpty, bytes.count <= 20, (bytes[0] & 0x80) == 0 else {
            throw LiveWalletError.trustRequired
        }
        if bytes.count > 1 && bytes[0] == 0 && (bytes[1] & 0x80) == 0 {
            throw LiveWalletError.trustRequired
        }
        return bytes
    }

    private static func validateCRLEnvelope(
        _ encoded: Data, roots: [Data], now: Date, run: String, point: String, requireNumber: Bool
    ) throws -> (Data?, Date) {
        let fullName = DerEncoding.value(tag: 0xa0, DerEncoding.value(tag: 0xa0,
            DerEncoding.value(tag: 0x86, Data(point.utf8))))
        var der = DERReader(encoded)
        var outer = DERReader(try der.read(tag: 0x30))
        try der.requirePoaEnd()
        let tbsDER = try outer.read(tag: 0x30)
        let algorithm = DerEncoding.oid("1.2.840.10045.4.3.2")
        guard try outer.read(tag: 0x30) == algorithm else { throw LiveWalletError.trustRequired }
        let bits = try outer.read(tag: 0x03)
        try outer.requirePoaEnd()
        guard bits.first == 0 else { throw LiveWalletError.trustRequired }
        let signature = try ECDSASignatureCodec.derToRawLowS(Data(bits.dropFirst()))
        var tbs = DERReader(tbsDER)
        guard try tbs.read(tag: 0x02) == Data([1]), try tbs.read(tag: 0x30) == algorithm else { throw LiveWalletError.trustRequired }
        let issuer = try tbs.read(tag: 0x30)
        let from = try MdocIssuerSignedVerifier.certificateDate(&tbs)
        let until = try MdocIssuerSignedVerifier.certificateDate(&tbs)
        guard from <= now, now < until, until.timeIntervalSince(from) <= 86_400 else { throw LiveWalletError.trustRequired }
        if tbs.nextTag == 0x30 {
            var entries = DERReader(try tbs.read(tag: 0x30))
            while !entries.isAtEnd {
                var entry = DERReader(try entries.read(tag: 0x30))
                _ = try entry.read(tag: 0x02)
                _ = try MdocIssuerSignedVerifier.certificateDate(&entry)
                if entry.nextTag == 0x30 { _ = try entry.read(tag: 0x30) }
                try entry.requirePoaEnd()
            }
        }
        let pointOID = DerEncoding.oid("2.5.29.28")
        let namespaceOID = DerEncoding.oid("1.3.6.1.4.1.55555.1.1")
        let crlNumberOID = DerEncoding.oid("2.5.29.20")
        let extensions = try readExtensions(try tbs.read(tag: 0xa0), allowCritical: [pointOID])
        try tbs.requirePoaEnd()
        let idp = extensions[pointOID]
        let namespace = extensions[namespaceOID]
        guard idp != nil || namespace != nil, idp == nil || idp == DerEncoding.sequence(fullName)
        else { throw LiveWalletError.trustRequired }
        let number = try extensions[crlNumberOID].map(parseNonNegativeASN1Integer)
        if requireNumber && number == nil { throw LiveWalletError.trustRequired }
        let matched = try roots.filter { rootDER in
            let root = try Certificate(rootDER)
            guard root.subject == issuer, let usage = root.extensions[DerEncoding.oid("2.5.29.15")]
            else { return false }
            var keyUsage = DERReader(usage)
            let flags = try keyUsage.read(tag: 0x03)
            guard flags.count >= 2, flags[1] & 0x02 != 0 else { return false }
            let version = "poa-mdoc-iaca." + WalletEncoding.base64URL(try WalletCrypto.sha256(root.spki))
            let runBinding = DerEncoding.sequence(["onboarding-synthetic-v1", run, version, point]
                .map { DerEncoding.value(tag: 0x0c, Data($0.utf8)) }.reduce(Data(), +))
            guard namespace == nil || namespace == runBinding else { return false }
            return try WalletECDSA.verifyRaw(signature, data: DerEncoding.sequence(tbsDER),
                                             publicKey: WalletECDSA.publicKey(fromSPKI: root.spki))
        }
        guard matched.count == 1 else { throw LiveWalletError.trustRequired }
        return (number, until)
    }

    private static func verifyCRL(_ encoded: Data, roots: [Data], leaf leafDER: Data, now: Date, run: String, point: String) throws {
        let leaf = try Certificate(leafDER)
        let fullName = DerEncoding.value(tag: 0xa0, DerEncoding.value(tag: 0xa0,
            DerEncoding.value(tag: 0x86, Data(point.utf8))))
        guard leaf.extensions[DerEncoding.oid("2.5.29.31")] == DerEncoding.sequence(DerEncoding.sequence(fullName))
        else { throw LiveWalletError.trustRequired }
        _ = try validateCRLEnvelope(encoded, roots: roots, now: now, run: run, point: point, requireNumber: true)
        var der = DERReader(encoded)
        var outer = DERReader(try der.read(tag: 0x30))
        let tbsDER = try outer.read(tag: 0x30)
        var tbs = DERReader(tbsDER)
        _ = try tbs.read(tag: 0x02)
        _ = try tbs.read(tag: 0x30)
        let issuer = try tbs.read(tag: 0x30)
        guard issuer == leaf.issuer else { throw LiveWalletError.trustRequired }
        _ = try MdocIssuerSignedVerifier.certificateDate(&tbs)
        _ = try MdocIssuerSignedVerifier.certificateDate(&tbs)
        if tbs.nextTag == 0x30 {
            var entries = DERReader(try tbs.read(tag: 0x30))
            while !entries.isAtEnd {
                var entry = DERReader(try entries.read(tag: 0x30))
                guard try entry.read(tag: 0x02) != leaf.serial else { throw LiveWalletError.trustRequired }
                _ = try MdocIssuerSignedVerifier.certificateDate(&entry)
                if entry.nextTag == 0x30 { _ = try entry.read(tag: 0x30) }
                try entry.requirePoaEnd()
            }
        }
        let matched = try roots.filter { rootDER in
            let root = try Certificate(rootDER)
            guard root.subject == issuer else { return false }
            return (try? MdocIssuerSignedVerifier.documentSignerSPKI([leafDER], roots: [rootDER], now: now)) != nil
        }
        guard matched.count == 1 else { throw LiveWalletError.trustRequired }
    }

    private static func readExtensions(_ encoded: Data, allowCritical: Set<Data>?) throws -> [Data: Data] {
        var der = DERReader(encoded)
        var sequence = DERReader(try der.read(tag: 0x30))
        try der.requirePoaEnd()
        var values: [Data: Data] = [:]
        while !sequence.isAtEnd {
            var item = DERReader(try sequence.read(tag: 0x30))
            let oid = DerEncoding.value(tag: 0x06, try item.read(tag: 0x06))
            if item.nextTag == 0x01 {
                guard try item.read(tag: 0x01) == Data([0xff]), allowCritical?.contains(oid) != false
                else { throw LiveWalletError.trustRequired }
            }
            guard values.updateValue(try item.read(tag: 0x04), forKey: oid) == nil else { throw LiveWalletError.trustRequired }
            try item.requirePoaEnd()
        }
        return values
    }
}

private extension DERReader {
    func requirePoaEnd() throws {
        guard isAtEnd else { throw LiveWalletError.trustRequired }
    }
}
