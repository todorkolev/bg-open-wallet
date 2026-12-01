import Foundation

extension SyntheticDemoGateway {
    public func issuers() async throws -> [FullIssuer] {
        let admitted = try await admittedCatalogue()
        return FullIssuer.admitted(by: admitted).filter { $0 == .crossBorder || admitted.membershipKeyID == membershipIssuer.keyID }
    }

    public func startMembership(issuer: FullIssuer, mode: MembershipMode) async throws -> MembershipProgress {
        guard issuer.country == "BG" else { throw WalletIssue.crossBorderBlocked }
        let admitted = try await admittedCatalogue()
        try requireActive()
        guard FullIssuer.admitted(by: admitted).contains(issuer), admitted.membershipKeyID == membershipIssuer.keyID,
              admitted.membershipModes.contains(mode.rawValue) else { throw WalletIssue.invalidIssuanceMode }
        let existing = vault.documents.contains { $0.kind == .membership && $0.issuer == issuer.rawValue }
        guard existing == (mode == .reissue) else { throw WalletIssue.invalidIssuanceMode }
        guard try currentDeferredMembership() == nil else { throw WalletIssue.invalidTransition }
        let reference = try walletReference()
        if mode == .deferred {
            let expires = clock().addingTimeInterval(120)
            var next = vault
            next.deferredMembership = DemoDeferredMembership(reference: reference, issuer: issuer, expires: expires)
            try saveVault(next)
            return MembershipProgress(reference: reference, issuer: issuer, pending: true, count: 0,
                                      authorizationExpiresAt: expires)
        }
        return try installMembership(issuer: issuer, count: mode == .batch ? 2 : 1, reference: reference)
    }

    public func pendingMembership() async -> MembershipProgress? {
        guard let deferred = try? currentDeferredMembership() else { return nil }
        return MembershipProgress(reference: deferred.reference, issuer: deferred.issuer, pending: true, count: 0,
                                  authorizationExpiresAt: deferred.expires)
    }

    private func currentDeferredMembership() throws -> DemoDeferredMembership? {
        guard let deferred = vault.deferredMembership else { return nil }
        if clock() < deferred.expires { return deferred }
        var next = vault
        next.deferredMembership = nil
        try saveVault(next)
        return nil
    }

    public func finishMembership(reference: String) async throws -> MembershipProgress {
        try requireActive()
        if let installed = installedMembership(reference: reference) { return installed }
        guard try currentDeferredMembership()?.reference == reference else { throw WalletIssue.requestExpired }
        let admitted = try await admittedCatalogue()
        if let installed = installedMembership(reference: reference) { return installed }
        guard let deferred = try currentDeferredMembership(), deferred.reference == reference,
              FullIssuer.admitted(by: admitted).contains(deferred.issuer), admitted.membershipKeyID == membershipIssuer.keyID,
              admitted.membershipModes.contains(MembershipMode.deferred.rawValue)
        else { throw WalletIssue.requestExpired }
        return try installMembership(issuer: deferred.issuer, count: 1, reference: reference)
    }

    private func installedMembership(reference: String) -> MembershipProgress? {
        guard let installed = vault.documents.first(where: { $0.kind == .membership && $0.id == reference }),
              let issuer = FullIssuer(rawValue: installed.issuer) else { return nil }
        return MembershipProgress(reference: reference, issuer: issuer, pending: false, count: installed.count)
    }

    private func installMembership(issuer: FullIssuer, count: Int, reference: String) throws -> MembershipProgress {
        let now = clock()
        let expiry = now.addingTimeInterval(86_400)
        let attestation = try (0..<count).map { _ in try membershipIssuer.issue(issuer: issuer, expires: expiry) }
        let document = WalletDocument(id: reference, kind: .membership, issuer: issuer.rawValue,
                                      issuedAt: now, expires: expiry, formats: ["JWT VC JSON"], receipt: nil, count: count)
        try updateVault(.issuance, transactionID: reference) {
            for existing in $0.documents where existing.kind == .membership && existing.issuer == issuer.rawValue {
                $0.membership[existing.id] = nil
            }
            $0.documents.removeAll { $0.kind == .membership && $0.issuer == issuer.rawValue }
            $0.documents.append(document)
            $0.membership[reference] = attestation
            $0.deferredMembership = nil
        }
        return MembershipProgress(reference: reference, issuer: issuer, pending: false, count: count)
    }

    public func startPeer() async throws -> PeerEngagement {
        try requireActive()
        _ = try activeAge()
        return try peer.start(now: clock())
    }

    public func authorizePeer(qrURI: String, trust: PeerTrust, consent: Bool) async throws -> PeerDisclosure? {
        try requireActive()
        let hasHardwareBinding = hardware != nil || vault.ageProofs.contains { $0.hardwareKeyID != nil }
        guard consent, hasHardwareBinding else {
            return try recorded(.peer, denied: !consent) {
                _ = try activeAge()
                return try peer.authorize(qrURI: qrURI, trust: trust, consent: consent, clock: clock)
            }
        }
        var flow = peer
        defer { peer = flow }
        do {
            let document = try activeAge()
            guard let hardware else { throw WalletIssue.reauthentication }
            let issuer = membershipIssuer.key.publicKey
            let clock = self.clock
            return try consumeAgeHolder(activity: .peer) { ordinal, entry, keyID in
                guard let disclosure = try flow.authorize(qrURI: qrURI, trust: trust, consent: true, clock: clock, makeHolderProof: {
                    let handle = try hardware.openKey(id: keyID, purpose: .holder)
                    let key = try WalletECDSA.publicKey(fromSPKI: hardware.publicKey(for: handle))
                    try DemoAgeProof.verifyHolder(entry: entry, holder: key, document: document, ordinal: ordinal,
                                                  issuer: issuer)
                    let message = try PeerAgeHolderProof.message(qrURI: qrURI, attestation: entry.attestation)
                    let signature = try hardware.signFresh(message, with: handle)
                    guard document.isValid(at: clock()) else { throw WalletIssue.requestExpired }
                    return PeerAgeHolderProof(attestation: entry.attestation, publicKey: key, signature: signature)
                }) else { throw WalletIssue.invalidTransition }
                return disclosure
            }
        } catch {
            try record(.peer, .failure, reason: WalletIssuePresentation.code(for: error))
            throw error
        }
    }

    public func verifyFixturePeer(trust: PeerTrust) async throws -> PeerDisclosure {
        try requireActive()
        return try recorded(.peer) {
            let now = clock()
            var raw = try peer.fixture(trust: trust, now: now)
            return try peer.verify(&raw, now: now)
        }
    }

    public func beginAgePredicate() async throws -> AgePredicateRequest {
        let admitted = try await admittedCatalogue()
        try DemoAgeProof.requireAdmitted(admitted, now: clock())
        try requireActive()
        let credential = try activeAge()
        return try predicate.begin(available: credential.count - vault.ageUses, now: clock())
    }

    public func finishAgePredicate(id: String, consent: Bool) async throws -> AgePredicateProof? {
        let admitted = try await admittedCatalogue()
        try DemoAgeProof.requireAdmitted(admitted, now: clock())
        try requireActive()
        do {
            let credential = try activeAge()
            let remaining = credential.count - vault.ageUses
            var flow = predicate
            defer { predicate = flow }
            let proof = try flow.finish(id: id, consent: consent, available: remaining, now: clock()) { request in
                let ordinal = vault.ageUses
                guard vault.ageProofs.indices.contains(ordinal) else { throw WalletIssue.predicateReplay }
                let entry = vault.ageProofs[ordinal]
                try replacingHolderKeys(retiring: entry.hardwareKeyID.map { [$0] } ?? [], keeping: []) {
                    try DemoAgeProof.prove(request: request, document: credential, ordinal: ordinal, entry: entry,
                                           issuer: membershipIssuer.key.publicKey, hardware: hardware)
                    try updateVault(.predicate, transactionID: request.id) {
                        $0.ageProofs[ordinal].key.eraseWalletBytes()
                        $0.ageProofs[ordinal].hardwareKeyID = nil
                        $0.ageUses += 1
                    }
                }
            }
            if proof == nil { try record(.predicate, .failure, reason: WalletIssue.denied.rawValue) }
            return proof
        } catch {
            try record(.predicate, .failure, reason: WalletIssuePresentation.code(for: error))
            throw error
        }
    }

    public func beginPayment(type: PaymentType, scenario: PaymentScenario) async throws -> PaymentReview {
        try requireActive()
        do { return try payment.begin(type, scenario: scenario, now: clock()) }
        catch {
            try record(.payment, .failure, reason: (error as? WalletIssue)?.rawValue)
            throw error
        }
    }

    public func authorizePayment(review: PaymentReview, possession: WalletDeviceEvidence, pin: Data,
                                 unsignedConfirmed: Bool) async throws -> PaymentAuthorization {
        try requireActive()
        return try recorded(.payment) {
            try verifyUserProof(possession, scope: .payment(review.id))
            var mutablePIN = pin.withUnsafeBytes { Data($0) }
            var flow = payment
            defer { payment = flow }
            return try flow.authorize(review, hasPossession: true, pin: &mutablePIN,
                                      unsignedConfirmed: unsignedConfirmed, now: clock(),
                                      failures: vault.paymentPINFailures ?? [],
                                      storedPINHash: vault.paymentPINHash) { failures in
                var next = vault
                next.paymentPINFailures = failures
                try saveVault(next)
            }
        }
    }

    public func confirmPaymentWithDevice(review: PaymentReview, authKind: PaymentDeviceAuthKind,
                                         authorization: WalletDeviceEvidence,
                                         unsignedConfirmed: Bool = false) async throws -> PaymentAuthorization {
        try requireActive()
        return try recorded(.payment) {
            try verifyUserProof(authorization, scope: .payment(review.id))
            var flow = payment
            defer { payment = flow }
            return try flow.confirmPaymentWithDevice(
                review,
                authKind: authKind,
                hasPossession: true,
                unsignedConfirmed: unsignedConfirmed,
                now: clock()
            )
        }
    }

    public func configurePaymentPIN(currentPIN: Data?, newPIN: Data, authorization: WalletDeviceEvidence?) async throws {
        try requireActive()
        if let authorization {
            try verifyUserProof(authorization, scope: .pinConfiguration)
        } else if hardware != nil {
            throw WalletIssue.reauthentication
        }
        var mutableCurrent = currentPIN.map { $0.withUnsafeBytes { Data($0) } }
        var mutableNew = newPIN.withUnsafeBytes { Data($0) }
        let hash = try PaymentFlow.configurePIN(
            currentPIN: &mutableCurrent,
            newPIN: &mutableNew,
            storedHash: vault.paymentPINHash,
            now: clock(),
            failures: vault.paymentPINFailures ?? []
        ) { failures in
            var next = vault
            next.paymentPINFailures = failures
            try saveVault(next)
        }
        var next = vault
        next.paymentPINHash = hash
        try saveVault(next)
    }

    public func acceptPayment(_ response: PaymentAuthorization, status: PaymentStatus) async throws -> PaymentOutcome {
        var flow = payment
        defer { payment = flow }
        return try flow.accept(response, status: status, replay: vault.paymentReplay, now: clock()) { next in
            try updateVault(.payment, status == .current ? .success : .failure) { $0.paymentReplay = next }
        }
    }

    public func cancelPayment(reviewID: String) async throws {
        if payment.cancel(reviewID: reviewID) { try record(.payment, .failure, reason: WalletIssue.denied.rawValue) }
    }

    public func beginSecondDevice() async throws -> SecondDeviceEnrollment {
        try requireActive()
        if let reference = secondDevice.pendingChallenge { try abandonSecondDevice(reference) }
        var flow = secondDevice
        let pending = try flow.begin(units: vault.units, now: clock())
        try enrollmentKeys?.stage(pending.challenge)
        secondDevice = flow
        return pending
    }

    public func enrollSecondDevice(challenge: String, evidence: WalletDeviceEvidence, confirmedRecovery: Bool) async throws {
        try requireActive()
        guard enrollmentKeys == nil || evidence.keyReference == challenge else { throw WalletIssue.reauthentication }
        try verifyEnrollmentKey(evidence, challenge: challenge)
        let digest = try evidence.verify(challenge: challenge)
        guard !vault.units.contains(where: { $0.keyReference == evidence.keyReference })
        else { throw WalletIssue.cloningForbidden }
        var enrollment = secondDevice
        let result = try enrollment.finish(challenge, units: vault.units, keyDigest: digest,
                                           independentRecovery: confirmedRecovery, now: clock())
        let unit = WalletUnitSummary(id: result.id, keyDigest: digest, keyReference: evidence.keyReference)
        try updateVault(.secondDevice) { $0.units.append(unit) }
        secondDevice = enrollment
        try? enrollmentKeys?.resolve(challenge, committed: true)
    }

    public func cancelSecondDevice(challenge: String) async {
        guard secondDevice.pendingChallenge == challenge else { return }
        try? abandonSecondDevice(challenge)
    }

    func abandonSecondDevice(_ challenge: String) throws {
        secondDevice.cancel()
        try enrollmentKeys?.resolve(challenge, committed: false)
    }

    public func exportMigration(choices: [String: MigrationChoice], passphrase: Data,
                                authorization: WalletDeviceEvidence) async throws -> MigrationExport {
        let admitted = try await admittedCatalogue()
        try requireActive()
        guard !choices.isEmpty, choices.keys.allSatisfy({ key in vault.documents.contains { $0.id == key } })
        else { throw WalletIssue.invalidTransition }
        try verifyUserProof(authorization, scope: .migration(choices))
        let rows = vault.documents.compactMap { document -> MigrationExportItem? in
            guard let choice = choices[document.id] else { return nil }
            let info = migrationInfo(document)
            let tokens = vault.membership[document.id]
            return MigrationExportItem(info: info, deviceBound: document.kind != .membership || tokens?.count != 1,
                                       choice: choice, credential: tokens?.first)
        }
        let transaction = try walletReference()
        let codec = TS10Migration(catalogue: admitted, trust: membershipIssuer, destination: LocalMigrationInventory(),
                                  history: migrationHistory, clock: clock)
        var secret = passphrase.withUnsafeBytes { Data($0) }
        var random = OSRandomOctets()
        do {
            let result = try codec.export(transactionID: transaction, items: rows, password: &secret,
                                          random: &random, authorize: { _ in true })
            try record(.migrationExport, transactionID: transaction)
            return result
        } catch {
            try record(.migrationExport, .failure, reason: (error as? MigrationReason)?.rawValue, transactionID: transaction)
            throw error
        }
    }

    public func importMigration(compact: Data, lock: MigrationOwnerLock, passphrase: Data) async throws -> MigrationImportResult {
        let admitted = try await admittedCatalogue()
        try requireActive()
        let id = try walletReference()
        let inventory = LocalMigrationInventory()
        let codec = TS10Migration(catalogue: admitted, trust: membershipIssuer, destination: inventory,
                                  history: migrationHistory, clock: clock)
        var secret = passphrase.withUnsafeBytes { Data($0) }
        do {
            let result = try codec.importBytes(transactionID: id, compact: compact, ownerLock: lock, password: &secret)
            var next = vault
            let entries = try result.items.map { item -> MigrationImportedItem in
                let marker = "\(lock.objectSHA256):\(item.position)"
                if let existing = next.migrationItems[marker], existing.disposition == .success { return existing }
                next.migrationItems[marker] = item
                next.migrationReissuance[marker] = inventory.reissuance(for: lock.objectSHA256, position: item.position)
                guard item.disposition == .success,
                      let bytes = inventory.credential(for: lock.objectSHA256, position: item.position)
                else { return item }
                let fields = try TS10Migration.verifiedMembershipFields(bytes)
                guard let provider = membershipIssuer.issuer(for: fields.issuer) else { throw MigrationReason.unauthorizedIssuer }
                if let existing = next.documents.first(where: { $0.kind == .membership && $0.issuer == provider.rawValue }) {
                    if next.membership[existing.id]?.contains(bytes) == true { return item }
                    let refused = MigrationImportedItem(position: item.position, credentialType: item.credentialType,
                                                        disposition: .failure, reason: .storageFailure)
                    next.migrationItems[marker] = refused
                    return refused
                }
                if next.documents.contains(where: { $0.id == fields.id }) {
                    let refused = MigrationImportedItem(position: item.position, credentialType: item.credentialType,
                                                        disposition: .failure, reason: .storageFailure)
                    next.migrationItems[marker] = refused
                    return refused
                }
                let document = WalletDocument(id: fields.id, kind: .membership, issuer: provider.rawValue,
                                              issuedAt: clock(), expires: fields.expires, formats: ["JWT VC JSON"], receipt: nil, count: 1)
                next.documents.append(document)
                next.membership[fields.id] = [bytes]
                return item
            }
            let committed = MigrationImportResult(items: entries)
            let reason = committed.disposition == .pending && entries.contains { $0.disposition == .success }
                ? MigrationReason.partialImport : entries.compactMap(\.reason).first
            try updateVault(.migrationImport, committed.disposition, reason: reason?.rawValue, transactionID: id) { $0 = next }
            return committed
        } catch {
            try record(.migrationImport, .failure, reason: (error as? MigrationReason)?.rawValue, transactionID: id)
            throw error
        }
    }

    private func migrationInfo(_ document: WalletDocument) -> MigrationCredentialInfo {
        switch document.kind {
        case .membership:
            if let issuer = FullIssuer(rawValue: document.issuer) { return membershipIssuer.info(for: issuer) }
            return MigrationCredentialInfo(
                credentialIdentifier: DemoMembershipIssuer.type, format: "jwt_vc_json",
                issuerIdentifier: [.init(type: "synthetic", identifier: document.issuer)],
                issuerType: "NonQEAAProvider", issuerName: document.issuer,
                supplyPointURL: DemoMembershipIssuer.origin
            )
        case .pid:
            return MigrationCredentialInfo(
                credentialIdentifier: "eu.europa.ec.eudi.pid.1", format: "mso_mdoc",
                issuerIdentifier: [.init(type: "synthetic", identifier: "pid")],
                issuerType: "PIDProvider", issuerName: "Synthetic Bulgarian PID Issuer",
                supplyPointURL: "https://pid.bg-open-wallet.test"
            )
        case .mdl:
            return MigrationCredentialInfo(
                credentialIdentifier: DemoMDLIssuer.docType, format: "mso_mdoc",
                issuerIdentifier: [.init(type: "synthetic", identifier: "mdl")],
                issuerType: "QEAAProvider", issuerName: "Synthetic Bulgarian Driving Licence Issuer",
                supplyPointURL: DemoMDLIssuer.issuerURI
            )
        case .ehic:
            return MigrationCredentialInfo(
                credentialIdentifier: DemoEHICIssuer.vct, format: "dc+sd-jwt",
                issuerIdentifier: [.init(type: "synthetic", identifier: "ehic")],
                issuerType: "PubEAAProvider", issuerName: "Synthetic Bulgarian Health Insurance Issuer",
                supplyPointURL: DemoEHICIssuer.issuerURI
            )
        case .age:
            return MigrationCredentialInfo(
                credentialIdentifier: DisclosureMinimizer.ageDocumentType, format: "mso_mdoc",
                issuerIdentifier: [.init(type: "synthetic", identifier: "age")],
                issuerType: "NonQEAAProvider", issuerName: "Synthetic Proof of Age Issuer",
                supplyPointURL: "https://attest.bg-open-wallet.test"
            )
        }
    }

    private func recorded<T>(_ kind: ActivityKind, denied: Bool = false, run: () throws -> T) throws -> T {
        let result: T
        do { result = try run() }
        catch {
            try record(kind, .failure, reason: WalletIssuePresentation.code(for: error))
            throw error
        }
        try record(kind, denied ? .failure : .success, reason: denied ? WalletIssue.denied.rawValue : nil)
        return result
    }
}
