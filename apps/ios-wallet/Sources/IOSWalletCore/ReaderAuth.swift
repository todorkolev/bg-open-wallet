import Foundation

public enum HolderReaderAlgorithm: CaseIterable, Sendable { case es256 }
public enum HolderReaderKeyPurpose: CaseIterable, Sendable { case readerAuthOnly }

public struct HolderReaderBinding: Sendable {
    public let rpID: String
    public let serviceInstanceID: String
    public let certificateReference: String
    public let keyPurpose: HolderReaderKeyPurpose

    public init(
        rpID: String, serviceInstanceID: String, certificateReference: String,
        keyPurpose: HolderReaderKeyPurpose
    ) {
        self.rpID = rpID
        self.serviceInstanceID = serviceInstanceID
        self.certificateReference = certificateReference
        self.keyPurpose = keyPurpose
    }
}

public struct ValidatedHolderReaderAuth: Sendable {
    public let algorithm: HolderReaderAlgorithm
    public let certificateReference: String
    public let transcriptDigest: String
}

public enum HolderReaderAuthVerifier {
    public static func verify(
        binding: HolderReaderBinding,
        readerAuthenticationBytes: Data,
        detachedCoseSign1: Data,
        readerChain: SyntheticCertificateChain,
        acceptedRPAccessRoot: SyntheticCertificate,
        now: Date = Date()
    ) throws -> ValidatedHolderReaderAuth {
        try WalletEncoding.requireVisibleASCII(binding.rpID, bytes: 1...128, field: "ReaderAuth RP ID")
        try WalletEncoding.requireVisibleASCII(binding.serviceInstanceID, bytes: 1...128, field: "ReaderAuth service instance")
        try WalletEncoding.requireVisibleASCII(binding.certificateReference, bytes: 1...128, field: "ReaderAuth certificate reference")
        try requireContract(binding.keyPurpose == .readerAuthOnly, "ReaderAuth key purpose is not isolated")
        try requireContract(!readerAuthenticationBytes.isEmpty, "ReaderAuthentication bytes are absent")
        try requireContract(!detachedCoseSign1.isEmpty, "ReaderAuth COSE_Sign1 is absent")
        try requireContract(
            readerChain.rootDER == acceptedRPAccessRoot.der,
            "ReaderAuth leaf does not chain to the accepted RP-access root"
        )
        try X509SyntheticIssuer.validateChain(readerChain, now: now, purpose: .readerAuth)
        let leaf = readerChain.leaf
        try requireContract(leaf.subjectCommonName == "Synthetic Test Signer No Identity", "ReaderAuth leaf subject is not identity-free")
        try requireContract(leaf.digitalSignatureOnly, "ReaderAuth leaf KeyUsage is not digitalSignature-only")
        try requireContract(leaf.readerAuthEKU, "ReaderAuth leaf EKU is not the ISO reader-auth purpose")
        try requireContract(!leaf.containsQCStatements, "ReaderAuth leaf contains QCStatements")
        try requireContract(
            leaf.notAfter.timeIntervalSince(leaf.notBefore) <= 30 * 86_400,
            "ReaderAuth access leaf validity exceeds 30 days"
        )
        try requireContract(
            CoseSign1.verifyDetached(detachedCoseSign1, payload: readerAuthenticationBytes, publicKey: leaf.publicKey),
            "ReaderAuth COSE_Sign1 detached signature is invalid"
        )
        return ValidatedHolderReaderAuth(
            algorithm: .es256,
            certificateReference: binding.certificateReference,
            transcriptDigest: WalletEncoding.lowercaseHex(try WalletCrypto.sha256(readerAuthenticationBytes))
        )
    }
}
