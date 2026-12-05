import AuthenticationServices
import SwiftUI
import UIKit

/// Principal class of the AutoFill Credential Provider extension (NSExtensionPrincipalClass).
/// The explicit ObjC name keeps the Info.plist value independent of the Swift module name.
@objc(CredentialProviderViewController)
public final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let model = AutoFillModel()
    private var hosting: UIHostingController<AutoFillRootView>?

    public override func viewDidLoad() {
        super.viewDidLoad()
        AutoFillLog.log.info("viewDidLoad")
        model.actions = makeActions()
        let host = UIHostingController(rootView: AutoFillRootView(model: model))
        addChild(host)
        host.view.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
        host.didMove(toParent: self)
        hosting = host
    }

    private func makeActions() -> AutoFillActions {
        AutoFillActions(
            completePassword: { [weak self] user, password in
                self?.extensionContext.completeRequest(
                    withSelectedCredential: ASPasswordCredential(user: user, password: password),
                    completionHandler: nil)
            },
            completeOneTimeCode: { [weak self] code in
                self?.completeOneTimeCode(code)
            },
            completePasskeyAssertion: { [weak self] result in
                self?.completePasskeyAssertion(result)
            },
            completePasskeyRegistration: { [weak self] result in
                guard let self else { return }
                // Offer the new passkey as a suggestion right away (the app republishes everything later).
                let identity = ASPasskeyCredentialIdentity(
                    relyingPartyIdentifier: result.relyingParty, userName: result.userName,
                    credentialID: result.credentialID, userHandle: result.userHandle,
                    recordIdentifier: result.recordIdentifier)
                ASCredentialIdentityStore.shared.saveCredentialIdentities([identity]) { _, error in
                    if let error { AutoFillLog.log.error("Publishing passkey identity failed: \(error.localizedDescription, privacy: .public)") }
                }
                self.extensionContext.completeRegistrationRequest(using: ASPasskeyRegistrationCredential(
                    relyingParty: result.relyingParty, clientDataHash: result.clientDataHash,
                    credentialID: result.credentialID, attestationObject: result.attestationObject))
            },
            cancel: { [weak self] in
                self?.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
            },
            fail: { [weak self] notFound in
                self?.extensionContext.cancelRequest(withError: ASExtensionError(notFound ? .credentialIdentityNotFound : .failed))
            },
            finishConfiguration: { [weak self] in
                self?.extensionContext.completeExtensionConfigurationRequest()
            }
        )
    }

    private func completeOneTimeCode(_ code: String) {
        if #available(iOS 18.0, *) {
            extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code), completionHandler: nil)
        } else {
            extensionContext.cancelRequest(withError: ASExtensionError(.failed))
        }
    }

    private func completePasskeyAssertion(_ result: PasskeyAssertionResult) {
        extensionContext.completeAssertionRequest(using: ASPasskeyAssertionCredential(
            userHandle: result.userHandle, relyingParty: result.relyingParty, signature: result.signature,
            clientDataHash: result.clientDataHash, authenticatorData: result.authenticatorData,
            credentialID: result.credentialID))
    }

    private func start(_ request: AutoFillRequest) {
        AutoFillLog.log.info("start \(String(describing: request), privacy: .public)")
        if model.actions == nil { model.actions = makeActions() }
        model.start(request)
    }

    // MARK: Credential list

    public override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        AutoFillLog.log.info("prepareCredentialList")
        start(.credentialList(services: serviceIdentifiers.map(\.identifier)))
    }

    /// Called instead of prepareCredentialList(for:) when the page also accepts a passkey.
    public override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier],
                                        requestParameters: ASPasskeyCredentialRequestParameters) {
        AutoFillLog.log.info("prepareCredentialList(requestParameters:) rp=\(requestParameters.relyingPartyIdentifier, privacy: .public)")
        let passkeys = PasskeyAssertionRequest(relyingParty: requestParameters.relyingPartyIdentifier,
                                               clientDataHash: requestParameters.clientDataHash,
                                               allowedCredentials: requestParameters.allowedCredentials)
        start(.credentialList(services: serviceIdentifiers.map(\.identifier), passkeys: passkeys))
    }

    @available(iOS 18.0, *)
    public override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        start(.oneTimeCodeList(services: serviceIdentifiers.map(\.identifier)))
    }

    // MARK: QuickType suggestions

    /// Fills straight away while the database is unlocked in the app; otherwise the system shows our UI.
    public override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        AutoFillLog.log.info("provideCredentialWithoutUserInteraction(request)")
        guard let kind = provideKind(for: credentialRequest) else {
            extensionContext.cancelRequest(withError: ASExtensionError(.failed))
            return
        }
        provideSilently(record: credentialRequest.credentialIdentity.recordIdentifier, kind: kind)
    }

    public override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        provideSilently(record: credentialIdentity.recordIdentifier, kind: .password)
    }

    private func provideSilently(record: String?, kind: ProvideKind) {
        guard let (databaseID, entryID) = parseRecordIdentifier(record) else {
            extensionContext.cancelRequest(withError: ASExtensionError(.credentialIdentityNotFound))
            return
        }
        Task {
            let result = await Task.detached(priority: .userInitiated) {
                AutoFillModel.provideSilently(databaseID: databaseID, entryID: entryID, kind: kind)
            }.value
            switch result {
            case .password(let user, let password):
                extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password),
                                                 completionHandler: nil)
            case .oneTimeCode(let code):
                completeOneTimeCode(code)
            case .passkey(let assertion):
                completePasskeyAssertion(assertion)
            case nil:
                extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
            }
        }
    }

    public override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        AutoFillLog.log.info("prepareInterfaceToProvideCredential(request)")
        guard let kind = provideKind(for: credentialRequest),
              let (databaseID, entryID) = parseRecordIdentifier(credentialRequest.credentialIdentity.recordIdentifier) else {
            extensionContext.cancelRequest(withError: ASExtensionError(.credentialIdentityNotFound))
            return
        }
        start(.provide(databaseID: databaseID, entryID: entryID, kind: kind))
    }

    public override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        guard let (databaseID, entryID) = parseRecordIdentifier(credentialIdentity.recordIdentifier) else {
            extensionContext.cancelRequest(withError: ASExtensionError(.credentialIdentityNotFound))
            return
        }
        start(.provide(databaseID: databaseID, entryID: entryID, kind: .password))
    }

    /// What a QuickType request asks for: a password, a one-time code (iOS 18) or a passkey assertion.
    private func provideKind(for request: any ASCredentialRequest) -> ProvideKind? {
        if #available(iOS 18.0, *), request.type == .oneTimeCode { return .oneTimeCode }
        if request.type == .passkeyAssertion {
            guard let passkeyRequest = request as? ASPasskeyCredentialRequest,
                  let identity = passkeyRequest.credentialIdentity as? ASPasskeyCredentialIdentity else { return nil }
            return .passkey(PasskeyAssertionRequest(relyingParty: identity.relyingPartyIdentifier,
                                                    clientDataHash: passkeyRequest.clientDataHash,
                                                    allowedCredentials: [identity.credentialID]))
        }
        return .password
    }

    // MARK: Passkey registration

    public override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        AutoFillLog.log.info("prepareInterface(forPasskeyRegistration:)")
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            extensionContext.cancelRequest(withError: ASExtensionError(.failed))
            return
        }
        start(.registerPasskey(PasskeyRegistrationRequest(
            relyingParty: identity.relyingPartyIdentifier, userName: identity.userName,
            userHandle: identity.userHandle, clientDataHash: request.clientDataHash,
            supportedAlgorithms: request.supportedAlgorithms.map { $0.rawValue })))
    }

    // MARK: Configuration

    public override func prepareInterfaceForExtensionConfiguration() {
        start(.configuration)
    }
}
