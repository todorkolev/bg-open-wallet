import Foundation

public enum CatalogueAdmissionError: String, Error, Sendable, CaseIterable {
    case missing, invalidSignature, digestMismatch, malformed, notYetEffective, expired
    case unknown, conflict, rollback, withdrawn, storeUnavailable, proofBlocked
}

public struct CatalogueSnapshotInput: Sendable {
    public let releaseManifest: String
    public let profileIndex: Data
    public let documents: [String: Data]

    public init(releaseManifest: String, profileIndex: Data, documents: [String: Data]) {
        self.releaseManifest = releaseManifest
        self.profileIndex = profileIndex
        self.documents = documents
    }

    public init(envelope: Data) throws {
        guard envelope.count <= 2_500_000 else { throw CatalogueAdmissionError.malformed }
        let object = try CanonicalJSON.parseObject(envelope, field: "catalogue envelope")
        let names: Set = ["definition", "state", "deployment"]
        guard Set(object.keys).subtracting(["proof_profile"]) == names.union(["release_manifest", "profile_index"])
        else { throw CatalogueAdmissionError.unknown }
        func decode(_ key: String, from object: [String: Any]) throws -> Data {
            try WalletEncoding.decodeBase64URL(CanonicalJSON.string(object, key), field: key)
        }
        var documents = try Dictionary(uniqueKeysWithValues: names.map { ($0, try decode($0, from: object)) })
        if let proof = object["proof_profile"] {
            guard let fields = proof as? [String: Any], Set(fields.keys) == names
            else { throw CatalogueAdmissionError.malformed }
            for name in names { documents["proof_\(name)"] = try decode(name, from: fields) }
        }
        self.init(releaseManifest: try CanonicalJSON.string(object, "release_manifest"),
                  profileIndex: try decode("profile_index", from: object), documents: documents)
    }
}

public struct CatalogueCheckpoint: Equatable, Codable, Sendable {
    public let version: Int
    public let digest: String
    public let releaseIssuedAt: Date
    public let releaseDigest: String
    public let runID: String?
    public let releaseKeyFingerprint: String?

    public init(
        version: Int,
        digest: String,
        releaseIssuedAt: Date,
        releaseDigest: String,
        runID: String? = nil,
        releaseKeyFingerprint: String? = nil
    ) {
        self.version = version
        self.digest = digest
        self.releaseIssuedAt = releaseIssuedAt
        self.releaseDigest = releaseDigest
        self.runID = runID
        self.releaseKeyFingerprint = releaseKeyFingerprint
    }
}

public protocol CatalogueCheckpointStore: Sendable {
    func read() throws -> CatalogueCheckpoint?
    func commit(expected: CatalogueCheckpoint?, next: CatalogueCheckpoint) throws -> Bool
}

public final class LocalCatalogueCheckpoints: CatalogueCheckpointStore {
    private let state = NSLock()
    nonisolated(unsafe) private var checkpoint: CatalogueCheckpoint?

    public init() {}

    public func read() -> CatalogueCheckpoint? { state.withLock { checkpoint } }

    public func commit(expected: CatalogueCheckpoint?, next: CatalogueCheckpoint) -> Bool {
        state.withLock {
            guard checkpoint == expected else { return false }
            checkpoint = next
            return true
        }
    }
}

public struct AdmittedCatalogueSnapshot: Sendable {
    public let checkpoint: CatalogueCheckpoint
    public let validFrom: Date
    public let validUntil: Date
    public let migrationSchemaDigest: String?
    public let membershipIssuer: String?
    public let membershipKeyID: String?
    public let membershipModes: Set<String>
    public let sourceProfiles: Set<String>
    fileprivate let previous: String
    fileprivate let withdrawn: Bool
    fileprivate let documents: [String: Data]

    public func document(_ name: String) throws -> Data {
        guard let document = documents[name] else { throw CatalogueAdmissionError.unknown }
        return document
    }
}

/// Serializes refresh and commits the rollback checkpoint before exposing any document.
public actor CatalogueAdmission {
    private let runID: String
    private let releaseKey: WalletECPublicKey
    private let checkpoints: any CatalogueCheckpointStore
    private let minimumVersion: Int
    private let clock: @Sendable () -> Date
    private var snapshot: AdmittedCatalogueSnapshot?
    private var failure: CatalogueAdmissionError = .missing

    public init(runID: String, releaseKey: WalletECPublicKey, checkpoints: any CatalogueCheckpointStore,
                minimumVersion: Int = 1, clock: @escaping @Sendable () -> Date = Date.init) {
        self.runID = runID
        self.releaseKey = releaseKey
        self.checkpoints = checkpoints
        self.minimumVersion = minimumVersion
        self.clock = clock
    }

    @discardableResult
    public func refresh(_ input: CatalogueSnapshotInput?) throws -> AdmittedCatalogueSnapshot {
        try replace {
            guard let input else { throw CatalogueAdmissionError.missing }
            return input
        }
    }

    @discardableResult
    public func refresh(envelope: Data) throws -> AdmittedCatalogueSnapshot {
        try replace { try CatalogueSnapshotInput(envelope: envelope) }
    }

    public func current() throws -> AdmittedCatalogueSnapshot {
        guard let snapshot else { throw failure }
        try Self.requireCurrent(clock(), from: snapshot.validFrom, until: snapshot.validUntil)
        return snapshot
    }

    private func replace(_ input: () throws -> CatalogueSnapshotInput) throws -> AdmittedCatalogueSnapshot {
        snapshot = nil
        do {
            let prior = try readCheckpoint()
            let next = try admit(input(), now: clock())
            try checkSuccessor(prior: prior, next: next)
            let committed: Bool
            do { committed = try checkpoints.commit(expected: prior, next: next.checkpoint) }
            catch { throw CatalogueAdmissionError.storeUnavailable }
            guard committed else { throw CatalogueAdmissionError.conflict }
            guard !next.withdrawn else { throw CatalogueAdmissionError.withdrawn }
            snapshot = next
            return next
        } catch {
            failure = error as? CatalogueAdmissionError ?? .malformed
            throw failure
        }
    }

    private func readCheckpoint() throws -> CatalogueCheckpoint? {
        do { return try checkpoints.read() }
        catch { throw CatalogueAdmissionError.storeUnavailable }
    }

    private func checkSuccessor(prior: CatalogueCheckpoint?, next snapshot: AdmittedCatalogueSnapshot) throws {
        let next = snapshot.checkpoint
        guard next.version >= max(1, minimumVersion) else { throw CatalogueAdmissionError.rollback }
        guard let prior else { return }
        if (prior.runID != nil && prior.runID != next.runID) ||
            (prior.releaseKeyFingerprint != nil && prior.releaseKeyFingerprint != next.releaseKeyFingerprint) {
            return
        }
        guard next.version >= prior.version, next.releaseIssuedAt >= prior.releaseIssuedAt
        else { throw CatalogueAdmissionError.rollback }
        if next.version == prior.version {
            guard next.digest == prior.digest,
                  next.releaseIssuedAt != prior.releaseIssuedAt || next.releaseDigest == prior.releaseDigest
            else { throw CatalogueAdmissionError.conflict }
        } else {
            guard next.version == prior.version + 1, snapshot.previous == prior.digest
            else { throw CatalogueAdmissionError.conflict }
        }
    }

    private func admit(_ input: CatalogueSnapshotInput, now: Date) throws -> AdmittedCatalogueSnapshot {
        let (release, releaseDigest) = try verifiedRelease(input.releaseManifest)
        guard fullyMatches(runID, "[A-Za-z0-9_-]{1,96}"),
              release["run_id"] as? String == runID, Self.isFull(release)
        else { throw CatalogueAdmissionError.unknown }
        let issued = try Self.date(release, "issued_at")
        let expiry = try Self.date(release, "expires_at")
        try Self.requireCurrent(now, from: issued, until: expiry)

        try Self.checkDigest(input.profileIndex, CanonicalJSON.string(release, "active_local_profile_manifest_digest"))
        let index = try Self.object(input.profileIndex)
        guard index["namespace"] as? String == "urn:bg-open-wallet:synthetic:catalogue:1"
        else { throw CatalogueAdmissionError.unknown }
        let names = ["definition", "state", "deployment"]
        let digestKeys = Set(names.map { "\($0)_sha256" })
        guard Set(index.keys).subtracting(["proof_profile", "migration_profile"]) ==
            digestKeys.union(["namespace", "snapshot_version", "previous_snapshot_reference"])
        else { throw CatalogueAdmissionError.unknown }
        var digests = try Dictionary(uniqueKeysWithValues: names.map { ($0, try CanonicalJSON.string(index, "\($0)_sha256")) })
        if let proof = index["proof_profile"] {
            guard let fields = proof as? [String: Any], Set(fields.keys) == digestKeys
            else { throw CatalogueAdmissionError.malformed }
            for name in names { digests["proof_\(name)"] = try CanonicalJSON.string(fields, "\(name)_sha256") }
        }
        guard Set(digests.keys).isSubset(of: Set(input.documents.keys)) else { throw CatalogueAdmissionError.missing }
        guard Set(digests.keys) == Set(input.documents.keys) else { throw CatalogueAdmissionError.unknown }
        for (name, bytes) in input.documents { try Self.checkDigest(bytes, digests[name] ?? "") }
        let documents = try input.documents.mapValues(Self.object)
        if index["proof_profile"] != nil { try Self.validateProof(documents, digests: digests) }

        let version = try CanonicalJSON.integer(index, "snapshot_version")
        let previous = try CanonicalJSON.string(index, "previous_snapshot_reference")
        guard (1...9_007_199_254_740_991).contains(version),
              version == 1 ? previous == "NONE_INITIAL" : Self.isDigest(previous)
        else { throw CatalogueAdmissionError.malformed }
        let definition = try Self.definition(documents["definition"] ?? [:])
        let state = documents["state"] ?? [:]
        let deployment = documents["deployment"] ?? [:]
        guard Set(state.keys) == ["definition_sha256", "state", "effective_from", "effective_until"],
              Set(deployment.keys) == ["definition_sha256", "profile_id", "execution_overlay"]
        else { throw CatalogueAdmissionError.malformed }
        guard state["definition_sha256"] as? String == digests["definition"],
              deployment["definition_sha256"] as? String == digests["definition"]
        else { throw CatalogueAdmissionError.conflict }
        guard Self.isFull(deployment) else { throw CatalogueAdmissionError.unknown }
        let from = try Self.date(state, "effective_from")
        let until = try Self.date(state, "effective_until")
        try Self.requireCurrent(now, from: from, until: until)
        let lifecycle = try CanonicalJSON.string(state, "state")
        guard ["APPROVED", "WITHDRAWN"].contains(lifecycle) else { throw CatalogueAdmissionError.unknown }
        let migrationDigest = try Self.migrationDigest(index)
        let checkpoint = CatalogueCheckpoint(
            version: version,
            digest: try WalletEncoding.sha256Hex(input.profileIndex),
            releaseIssuedAt: issued,
            releaseDigest: releaseDigest,
            runID: runID,
            releaseKeyFingerprint: try WalletEncoding.sha256Hex(releaseKey.spkiDER)
        )
        return AdmittedCatalogueSnapshot(
            checkpoint: checkpoint, validFrom: max(issued, from), validUntil: min(expiry, until),
            migrationSchemaDigest: migrationDigest, membershipIssuer: definition.issuer, membershipKeyID: definition.key,
            membershipModes: definition.modes, sourceProfiles: definition.sources, previous: previous,
            withdrawn: lifecycle == "WITHDRAWN", documents: input.documents
        )
    }

    private func verifiedRelease(_ compact: String) throws -> ([String: Any], String) {
        guard !compact.isEmpty else { throw CatalogueAdmissionError.missing }
        let segments = compact.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard compact.utf8.count <= 350_000, segments.count == 3,
              let signature = try? WalletEncoding.decodeBase64URL(segments[2], field: "release signature")
        else { throw CatalogueAdmissionError.invalidSignature }
        let signed = Data("\(segments[0]).\(segments[1])".utf8)
        guard WalletECDSA.verifyRaw(signature, data: signed, publicKey: releaseKey)
        else { throw CatalogueAdmissionError.invalidSignature }
        let header = try Self.object(WalletEncoding.decodeBase64URL(segments[0], field: "release header"))
        let pin = "release-manifest-signer." + WalletEncoding.base64URL(try WalletCrypto.sha256(releaseKey.spkiDER))
        guard Set(header.keys) == ["alg", "kid", "typ"], header["alg"] as? String == "ES256",
              header["kid"] as? String == pin,
              header["typ"] as? String == "application/vnd.bg-open-wallet.release-manifest.v1+jws"
        else { throw CatalogueAdmissionError.invalidSignature }
        return (try Self.object(WalletEncoding.decodeBase64URL(segments[1], field: "release payload")),
                try WalletEncoding.sha256Hex(signed))
    }

    private static func definition(_ row: [String: Any]) throws -> (issuer: String?, key: String?, modes: Set<String>, sources: Set<String>) {
        guard Set(row.keys) == ["membership", "provider_roles", "source_profiles"]
        else { throw CatalogueAdmissionError.malformed }
        let roles = try tokens(row, "provider_roles")
        guard roles.isSubset(of: ["WRP_REGISTRAR", "WALLET_PROVIDER", "PID_PROVIDER", "RP_ACCESS_CA", "DEMO_MEMBERSHIP"])
        else { throw CatalogueAdmissionError.unknown }
        let sources = try tokens(row, "source_profiles")
        if row["membership"] is NSNull { return (nil, nil, [], sources) }
        let type = "urn:bg-open-wallet:synthetic:demo-membership:1"
        let issuer = "https://membership.issuer.bg-open-wallet.test"
        guard let membership = row["membership"] as? [String: Any],
              Set(membership.keys) == ["issuer", "issuer_key_id", "profile_id", "vct", "rulebook", "schema", "standard_pin", "disclosure_claims", "modes"],
              membership["issuer"] as? String == issuer, membership["profile_id"] as? String == "synthetic-generic-attestation-v1",
              membership["vct"] as? String == type, membership["schema"] as? String == type,
              let key = membership["issuer_key_id"] as? String, fullyMatches(key, #"membership-credential-signer\.[A-Za-z0-9_-]{43}"#),
              isDigest(membership["standard_pin"] as? String ?? ""),
              let rulebook = membership["rulebook"] as? String, !rulebook.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              try tokens(membership, "disclosure_claims").isSubset(of: ["member"])
        else { throw CatalogueAdmissionError.unknown }
        return (issuer, key, try tokens(membership, "modes"), sources)
    }

    private static func validateProof(_ docs: [String: [String: Any]], digests: [String: String]) throws {
        let kinds = ["definition": "ProfileDefinition", "state": "ProfileState", "deployment": "ProfileDeploymentPolicy"]
        for (name, kind) in kinds {
            guard let row = docs["proof_\(name)"], row["kind"] as? String == kind,
                  row["profile_id"] as? String == "bg.openwallet.zkp.age-over-18.mdoc",
                  try CanonicalJSON.integer(row, "version") == 1 else { throw CatalogueAdmissionError.unknown }
        }
        let definition = docs["proof_definition"] ?? [:]
        let state = docs["proof_state"] ?? [:]
        let deployment = docs["proof_deployment"] ?? [:]
        guard state["definition_sha256"] as? String == digests["proof_definition"],
              deployment["definition_sha256"] as? String == digests["proof_definition"],
              deployment["state_sha256"] as? String == digests["proof_state"]
        else { throw CatalogueAdmissionError.conflict }
        guard deployment["execution_overlay"] as? String == "SYNTHETIC_FULL_V1",
              let crypto = definition["cryptography"] as? [String: Any],
              isDigest(crypto["circuit_sha256"] as? String ?? ""),
              crypto["proof_system_version"] is String, crypto["parameter_set"] is String,
              state["lifecycle"] is String, deployment["mode"] is String,
              let builds = deployment["allowed_builds"] as? [[String: Any]], builds.count <= 32,
              let limits = deployment["limits"] as? [String: Any],
              (1...1_048_576).contains(try CanonicalJSON.integer(limits, "max_proof_bytes")),
              try date(state, "effective_from") < date(state, "effective_until")
        else { throw CatalogueAdmissionError.malformed }
        for build in builds {
            guard Set(build.keys) == ["platform", "build_sha256", "sdk", "abi"],
                  ["ANDROID", "JVM", "IOS"].contains(build["platform"] as? String ?? ""),
                  isDigest(build["build_sha256"] as? String ?? ""),
                  (1...Int(Int32.max)).contains(try CanonicalJSON.integer(build, "sdk")),
                  let abi = build["abi"] as? String, !abi.isEmpty
            else { throw CatalogueAdmissionError.unknown }
        }
    }

    private static func migrationDigest(_ index: [String: Any]) throws -> String? {
        guard let field = index["migration_profile"] else { return nil }
        guard let row = field as? [String: Any], Set(row.keys) == ["profile_id", "schema_sha256"],
              row["profile_id"] as? String == TS10Migration.profileID,
              let digest = row["schema_sha256"] as? String, isDigest(digest)
        else { throw CatalogueAdmissionError.unknown }
        return digest
    }

    private static func tokens(_ row: [String: Any], _ key: String) throws -> Set<String> {
        let values = try CanonicalJSON.strings(row, key)
        guard values.count <= 128, values.allSatisfy({ fullyMatches($0, "[A-Za-z0-9_-]{1,96}") })
        else { throw CatalogueAdmissionError.malformed }
        let unique = Set(values)
        guard values.count == unique.count else { throw CatalogueAdmissionError.conflict }
        return unique
    }

    private static func object(_ bytes: Data) throws -> [String: Any] {
        guard (2...262_144).contains(bytes.count) else { throw CatalogueAdmissionError.malformed }
        return try CanonicalJSON.parseObject(bytes, field: "catalogue document")
    }

    private static func isFull(_ row: [String: Any]) -> Bool {
        row["profile_id"] as? String == "synthetic-full-v1" &&
        row["execution_overlay"] as? String == "SYNTHETIC_FULL_V1"
    }

    private static func checkDigest(_ bytes: Data, _ expected: String) throws {
        guard (2...262_144).contains(bytes.count) else { throw CatalogueAdmissionError.malformed }
        guard isDigest(expected), try WalletEncoding.sha256Hex(bytes) == expected
        else { throw CatalogueAdmissionError.digestMismatch }
    }

    private static func isDigest(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    private static func date(_ row: [String: Any], _ field: String) throws -> Date {
        let value = try CanonicalJSON.string(row, field)
        let formatter = ISO8601DateFormatter()
        if let date = formatter.date(from: value) { return date }
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        guard let date = formatter.date(from: value) else { throw CatalogueAdmissionError.malformed }
        return date
    }

    private static func requireCurrent(_ now: Date, from: Date, until: Date) throws {
        guard from < until else { throw CatalogueAdmissionError.malformed }
        guard now >= from else { throw CatalogueAdmissionError.notYetEffective }
        guard now < until else { throw CatalogueAdmissionError.expired }
    }
}
