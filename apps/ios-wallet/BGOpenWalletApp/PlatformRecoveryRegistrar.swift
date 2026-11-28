import AuthenticationServices
import Foundation
import IOSWalletCore
import UIKit

@MainActor
final class PlatformRecoveryRegistrar: NSObject, LiveRecoveryRegistrar,
    ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
    private enum Credential: Sendable {
        case registration(Data, LiveWebAuthnRegistration)
        case assertion(id: Data, clientData: Data, authenticatorData: Data, signature: Data)
    }

    private static let relyingParty = "selfcare.bg-open-wallet.test"
    private let transport: any WalletHTTPTransport
    private let passkeys = ASAuthorizationPlatformPublicKeyCredentialProvider(
        relyingPartyIdentifier: PlatformRecoveryRegistrar.relyingParty
    )
    private var authorization: (id: UUID, controller: ASAuthorizationController, window: UIWindow,
                                completion: CheckedContinuation<Credential, any Error>)?

    init(transport: any WalletHTTPTransport) { self.transport = transport }

    func enroll(attemptID: String, unitHandle: String, webauthnChallenge: String) async throws -> LiveWebAuthnRegistration {
        let (_, registration) = try await register(user: unitHandle, challenge: webauthnChallenge)
        return registration
    }

    func confirmSelfCareEnrollment(attemptID: String, accountHandle: String, bindingSecret: String) async throws {
        struct Enrollment: Decodable {
            let challenge: String
            let confirmation: String
            let csrfToken: String
            let expiresAt: Int64
        }
        struct Receipt: Decodable { let state: String }

        let binding = ["attemptId": attemptID, "accountReference": accountHandle]
        var start = binding
        start["bindingSecret"] = bindingSecret
        let enrollment: Enrollment = try await selfCare("start", fields: start)
        try WalletEncoding.requireVisibleASCII(enrollment.csrfToken, bytes: 1...2048, field: "self-care CSRF token")
        let expires = Date(timeIntervalSince1970: TimeInterval(enrollment.expiresAt) / 1000)
        guard Date() < expires else { throw WalletIssue.requestExpired }
        let (id, registration) = try await register(user: accountHandle, challenge: enrollment.challenge)
        let request = passkeys.createCredentialAssertionRequest(
            challenge: try WalletEncoding.decodeBase64URL(enrollment.confirmation, field: "recovery confirmation challenge")
        )
        request.allowedCredentials = [ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: id)]
        request.userVerificationPreference = .required
        guard case let .assertion(proofID, clientData, authenticatorData, signature) = try await authorize(request),
              proofID == id
        else { throw WalletIssue.reauthentication }
        guard Date() < expires else { throw WalletIssue.requestExpired }
        let complete = binding.merging([
            "challenge": enrollment.challenge,
            "credentialId": WalletEncoding.base64URL(id),
            "clientDataJSON": WalletEncoding.base64URL(registration.clientDataJSON),
            "attestationObject": WalletEncoding.base64URL(registration.attestationObject),
            "confirmationCredentialId": WalletEncoding.base64URL(proofID),
            "confirmationClientDataJSON": WalletEncoding.base64URL(clientData),
            "confirmationAuthenticatorData": WalletEncoding.base64URL(authenticatorData),
            "confirmationSignature": WalletEncoding.base64URL(signature),
        ], uniquingKeysWith: { _, value in value })
        let receipt: Receipt = try await selfCare("complete", fields: complete, csrfToken: enrollment.csrfToken)
        guard receipt.state == "ENROLLED" else { throw WalletIssue.reauthentication }
    }

    private func selfCare<Reply: Decodable>(_ action: String, fields: [String: String],
                                             csrfToken: String? = nil) async throws -> Reply {
        let origin = "https://" + Self.relyingParty
        guard let url = URL(string: origin + "/api/selfcare/enrollment/" + action)
        else { throw LiveWalletError.unexpectedResponse }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
        request.httpMethod = "POST"
        request.httpBody = try JSONEncoder().encode(fields)
        request.setValue(origin, forHTTPHeaderField: "Origin")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(csrfToken, forHTTPHeaderField: "X-CSRF-Token")
        let response = try await transport.exchange(request, limit: 16_384)
        guard response.status == 200, response.contentType?.split(separator: ";").first?.lowercased() == "application/json"
        else { throw WalletIssue.reauthentication }
        return try JSONDecoder().decode(Reply.self, from: response.body)
    }

    private func register(user: String, challenge: String) async throws -> (Data, LiveWebAuthnRegistration) {
        let challengeBytes = try WalletEncoding.decodeBase64URL(challenge, field: "recovery registration challenge")
        let userID = try WalletEncoding.decodeBase64URL(user, field: "recovery user identifier")
        let request = passkeys.createCredentialRegistrationRequest(challenge: challengeBytes, name: user, userID: userID)
        request.attestationPreference = .none
        request.userVerificationPreference = .required
        guard case let .registration(id, registration) = try await authorize(request)
        else { throw WalletIssue.reauthentication }
        return (id, registration)
    }

    private func authorize(_ request: ASAuthorizationRequest) async throws -> Credential {
        try Task.checkCancellation()
        guard authorization == nil,
              let window = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene })
                .first(where: { $0.activationState == .foregroundActive })?.keyWindow
        else { throw WalletIssue.reauthentication }
        let controller = ASAuthorizationController(authorizationRequests: [request])
        let id = UUID()
        controller.delegate = self
        controller.presentationContextProvider = self
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { completion in
                authorization = (id, controller, window, completion)
                controller.performRequests()
            }
        } onCancel: {
            Task { @MainActor in
                guard let operation = self.authorization, operation.id == id else { return }
                let controller = operation.controller
                self.finish(controller, result: .failure(CancellationError()))
                controller.cancel()
            }
        }
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        authorization?.window ?? ASPresentationAnchor()
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization result: ASAuthorization) {
        switch result.credential {
        case let registration as ASAuthorizationPlatformPublicKeyCredentialRegistration:
            guard let attestation = registration.rawAttestationObject else {
                finish(controller, result: .failure(WalletIssue.reauthentication))
                return
            }
            let evidence = LiveWebAuthnRegistration(clientDataJSON: registration.rawClientDataJSON, attestationObject: attestation)
            finish(controller, result: .success(.registration(registration.credentialID, evidence)))
        case let proof as ASAuthorizationPlatformPublicKeyCredentialAssertion:
            guard let authenticatorData = proof.rawAuthenticatorData, let signature = proof.signature else {
                finish(controller, result: .failure(WalletIssue.reauthentication))
                return
            }
            finish(controller, result: .success(.assertion(id: proof.credentialID, clientData: proof.rawClientDataJSON,
                                                          authenticatorData: authenticatorData, signature: signature)))
        default:
            finish(controller, result: .failure(WalletIssue.reauthentication))
        }
    }

    func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: any Error) {
        if (error as? ASAuthorizationError)?.code == .canceled {
            finish(controller, result: .failure(CancellationError()))
        } else {
            finish(controller, result: .failure(WalletIssue.reauthentication))
        }
    }

    private func finish(_ controller: ASAuthorizationController, result: Result<Credential, any Error>) {
        guard let operation = authorization, operation.controller === controller else { return }
        authorization = nil
        operation.completion.resume(with: result)
    }
}
