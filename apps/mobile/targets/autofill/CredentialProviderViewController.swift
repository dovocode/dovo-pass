import AuthenticationServices
import DovoPasskeys
import LocalAuthentication
import UIKit

// AuthenticationServices supplies the RP and client-data hash after its browser /
// associated-domain checks. Never accept either from a URL or our own app UI.
class CredentialProviderViewController: ASCredentialProviderViewController, UITableViewDataSource, UITableViewDelegate {
    private enum Entry { case password(SnapshotPassword), passkey(SnapshotPasskey) }
    private struct Saved: Codable {
        let credentialId: String
        let rpId: String
        let userName: String
        let userDisplayName: String
        let state: String
    }
    private struct Created: Decodable {
        let credentialId: String
        let userHandle: String
        let attestationObject: String
        let saved: Saved
    }
    private struct Assertion: Decodable {
        let credentialId: String
        let userHandle: String
        let authenticatorData: String
        let signature: String
    }
    private struct Published: Decodable { let itemId: String; let vaultId: String; let title: String }
    private struct Envelope<T: Decodable>: Decodable { let value: T?; let error: String? }

    private let table = UITableView()
    private let worker = DispatchQueue(label: "com.dovocode.pass.provider", qos: .userInitiated)
    private let stateLock = NSLock()
    private var requestId: UUID?
    private var expiresAt = Date.distantPast
    private var context: LAContext?
    private var snapshot: CredentialSnapshot?
    private var entries = [Entry]()
    private var parameters: ASPasskeyCredentialRequestParameters?

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        table.frame = view.bounds
        table.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        table.dataSource = self
        table.delegate = self
        view.addSubview(table)
    }

    override func prepareInterfaceForExtensionConfiguration() {
        loadViewIfNeeded()
        let alert = UIAlertController(title: "Dovo Pass AutoFill", message: "Open Dovo Pass, unlock your account and choose Update system passwords & passkeys in account settings. Then enable Dovo Pass under AutoFill & Passwords. Saved credentials stay protected by device authentication when the vault locks.", preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "Done", style: .default) { _ in
            self.extensionContext.completeExtensionConfigurationRequest()
        })
        present(alert, animated: true)
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        unlock { self.list(serviceIdentifiers, parameters: nil) }
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier], requestParameters: ASPasskeyCredentialRequestParameters) {
        if #available(iOS 18.0, *), let input = requestParameters.extensionInput,
           input.largeBlob != nil || input.prf != nil { fail("This passkey extension is unsupported."); return }
        unlock { self.list(serviceIdentifiers, parameters: requestParameters) }
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) { requireInteraction() }
    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) { requireInteraction() }
    @available(iOS 18.0, *)
    override func performWithoutUserInteractionIfPossible(passkeyRegistration: ASPasskeyCredentialRequest) { requireInteraction() }

    private func requireInteraction() {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        unlock { self.selectPassword(credentialIdentity.recordIdentifier) }
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        if let request = credentialRequest as? ASPasskeyCredentialRequest,
           let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity {
            do { try checkExtensions(request) } catch { fail(error.localizedDescription); return }
            unlock {
                guard let key = self.snapshot?.passkeys.first(where: {
                    $0.rpId == identity.relyingPartyIdentifier &&
                    (try? CredentialSnapshot.decode($0.credentialId)) == identity.credentialID &&
                    (try? CredentialSnapshot.decode($0.userHandle)) == identity.userHandle
                }) else { self.fail("Refresh system credentials in Dovo Pass."); return }
                self.approveAssertion(key, rpId: identity.relyingPartyIdentifier, hash: request.clientDataHash, allowed: [key.credentialId])
            }
        } else if let identity = credentialRequest.credentialIdentity as? ASPasswordCredentialIdentity {
            unlock { self.selectPassword(identity.recordIdentifier) }
        } else { fail("This credential type is unsupported.") }
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        // iOS 18 exposes excluded credentials, which we must enforce ourselves.
        guard #available(iOS 18.0, *), let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            fail("Creating system passkeys requires iOS 18 or later."); return
        }
        do { try checkExtensions(request) } catch { fail(error.localizedDescription); return }
        unlock {
            guard let registration = self.snapshot?.registration else {
                self.fail("Select a writable vault and update system passwords and passkeys in Dovo Pass first."); return
            }
            self.confirm("Save a passkey", "Passkey domain: \(identity.relyingPartyIdentifier)\nAccount: \(identity.userName)\nVault: \(registration.vault.name)") { id, context, snapshot in
                let existing = snapshot.passkeys.filter { $0.rpId == identity.relyingPartyIdentifier }.map { $0.engineValue }
                let created: Created = try self.engine([
                    "operation": "create", "request": [
                        "rpId": identity.relyingPartyIdentifier, "rpName": identity.relyingPartyIdentifier,
                        "userName": identity.userName, "userDisplayName": identity.userName,
                        "userHandle": CredentialSnapshot.encode(identity.userHandle),
                        "clientDataHash": CredentialSnapshot.encode(request.clientDataHash),
                        "algorithms": request.supportedAlgorithms.map { $0.rawValue },
                        "excludedCredentialIds": (request.excludedCredentials ?? []).map { CredentialSnapshot.encode($0.credentialID) },
                        "existing": existing
                    ]
                ])
                try self.checkLive(id)
                try CredentialSnapshot.requireCurrent(snapshot.id, context: context)
                let published: Published = try self.engine([
                    "operation": "publish", "registration": try self.object(registration), "saved": try self.object(created.saved)
                ])
                try self.checkLive(id)
                var updated = snapshot
                updated.id = UUID().uuidString.lowercased()
                updated.passkeys.append(SnapshotPasskey(credentialId: created.saved.credentialId, rpId: created.saved.rpId,
                    userName: created.saved.userName, userDisplayName: created.saved.userDisplayName, state: created.saved.state,
                    itemId: published.itemId, vaultId: published.vaultId, title: published.title, userHandle: created.userHandle))
                try CredentialSnapshot.replace(updated, expectedId: snapshot.id, context: context)
                let credential = try ASPasskeyRegistrationCredential(relyingParty: identity.relyingPartyIdentifier,
                    clientDataHash: request.clientDataHash, credentialID: CredentialSnapshot.decode(created.credentialId),
                    attestationObject: CredentialSnapshot.decode(created.attestationObject))
                updated.updateIndex { success, error in
                    DispatchQueue.main.async {
                        guard self.live(id) else { return }
                        guard success else { self.fail(error?.localizedDescription ?? "Sync Dovo Pass and refresh system credentials."); return }
                        self.extensionContext.completeRegistrationRequest(using: credential, completionHandler: nil)
                        self.invalidate()
                    }
                }
            }
        }
    }

    private func checkExtensions(_ request: ASPasskeyCredentialRequest) throws {
        if #available(iOS 18.0, *) {
            switch request.extensionInput {
            case .none: break
            case .assertion(let input):
                if input.largeBlob != nil || input.prf != nil { throw CredentialSnapshot.failure("This passkey extension is unsupported.") }
            case .registration(let input):
                if input.largeBlob != nil || input.prf != nil { throw CredentialSnapshot.failure("This passkey extension is unsupported.") }
            @unknown default: throw CredentialSnapshot.failure("This passkey extension is unsupported.")
            }
        }
    }

    private func unlock(_ next: @escaping () -> Void) {
        loadViewIfNeeded()
        invalidate()
        let id = UUID(), context = LAContext()
        context.localizedReason = "Unlock Dovo Pass system credentials"
        context.touchIDAuthenticationAllowableReuseDuration = 0
        self.context = context
        stateLock.lock(); requestId = id; expiresAt = Date().addingTimeInterval(120); stateLock.unlock()
        worker.async {
            do {
                let snapshot = try CredentialSnapshot.read(context: context)
                DispatchQueue.main.async {
                    guard self.live(id) else { return }
                    self.snapshot = snapshot
                    next()
                }
            } catch { DispatchQueue.main.async { if self.live(id) { self.fail(error.localizedDescription) } } }
        }
    }

    private func list(_ services: [ASCredentialServiceIdentifier], parameters: ASPasskeyCredentialRequestParameters?) {
        self.parameters = parameters
        let hosts = services.compactMap { service -> String? in
            service.type == .domain ? service.identifier.lowercased() : URL(string: service.identifier)?.host?.lowercased()
        }
        entries = (snapshot?.passwords ?? []).filter { record in
            guard let url = URL(string: record.url), url.scheme == "https", let host = url.host?.lowercased() else { return false }
            return hosts.isEmpty || hosts.contains(host)
        }.map { .password($0) }
        if let parameters {
            entries += (snapshot?.passkeys ?? []).filter {
                $0.rpId == parameters.relyingPartyIdentifier &&
                (parameters.allowedCredentials.isEmpty || parameters.allowedCredentials.contains((try? CredentialSnapshot.decode($0.credentialId)) ?? Data()))
            }.map { .passkey($0) }
        }
        if entries.isEmpty {
            let label = UILabel()
            label.text = "No matching credentials. Update system passwords and passkeys in Dovo Pass."
            label.textAlignment = .center; label.numberOfLines = 0
            table.backgroundView = label
        } else { table.backgroundView = nil }
        table.reloadData()
    }

    private func selectPassword(_ id: String?) {
        guard let record = snapshot?.passwords.first(where: { $0.id == id }) else { fail("Refresh system credentials in Dovo Pass."); return }
        approvePassword(record)
    }

    private func approvePassword(_ record: SnapshotPassword) {
        confirm("Fill password", "\(record.url)\nAccount: \(record.username)") { id, context, snapshot in
            try CredentialSnapshot.requireCurrent(snapshot.id, context: context)
            DispatchQueue.main.async {
                guard self.live(id) else { return }
                self.extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: record.username, password: record.password), completionHandler: nil)
                self.invalidate()
            }
        }
    }

    private func approveAssertion(_ key: SnapshotPasskey, rpId: String, hash: Data, allowed: [String]) {
        confirm("Approve passkey sign-in", "Passkey domain: \(rpId)\nAccount: \(key.userName)") { id, context, snapshot in
            try CredentialSnapshot.requireCurrent(snapshot.id, context: context)
            let assertion: Assertion = try self.engine(["operation": "get", "request": [
                "rpId": rpId, "clientDataHash": CredentialSnapshot.encode(hash), "allowCredentialIds": allowed, "state": key.state
            ]])
            let credential = try ASPasskeyAssertionCredential(userHandle: CredentialSnapshot.decode(assertion.userHandle), relyingParty: rpId,
                signature: CredentialSnapshot.decode(assertion.signature), clientDataHash: hash,
                authenticatorData: CredentialSnapshot.decode(assertion.authenticatorData), credentialID: CredentialSnapshot.decode(assertion.credentialId))
            try CredentialSnapshot.requireCurrent(snapshot.id, context: context)
            DispatchQueue.main.async {
                guard self.live(id) else { return }
                self.extensionContext.completeAssertionRequest(using: credential, completionHandler: nil)
                self.invalidate()
            }
        }
    }

    private func confirm(_ title: String, _ message: String, operation: @escaping (UUID, LAContext, CredentialSnapshot) throws -> Void) {
        guard let id = requestId, let context, let snapshot, live(id) else { fail("This request expired."); return }
        let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "Cancel", style: .cancel) { _ in self.cancel() })
        alert.addAction(UIAlertAction(title: "Approve", style: .default) { _ in
            self.worker.async {
                do { try self.checkLive(id); try operation(id, context, snapshot) }
                catch { DispatchQueue.main.async { if self.live(id) { self.fail(error.localizedDescription) } } }
            }
        })
        present(alert, animated: true)
    }

    private func object<T: Encodable>(_ value: T) throws -> Any { try JSONSerialization.jsonObject(with: JSONEncoder().encode(value)) }
    private func engine<T: Decodable>(_ command: [String: Any]) throws -> T {
        let input = try JSONSerialization.data(withJSONObject: command)
        let output = DovoPasskeysExecute(String(decoding: input, as: UTF8.self))
        let response = try JSONDecoder().decode(Envelope<T>.self, from: Data(output.utf8))
        guard let value = response.value else { throw CredentialSnapshot.failure(response.error ?? "The credential operation failed.") }
        return value
    }
    private func live(_ id: UUID) -> Bool {
        stateLock.lock(); defer { stateLock.unlock() }
        return requestId == id && Date() < expiresAt
    }
    private func checkLive(_ id: UUID) throws { guard live(id) else { throw CredentialSnapshot.failure("This request expired. Sync Dovo Pass before trying again.") } }
    private func invalidate() {
        stateLock.lock(); requestId = nil; stateLock.unlock()
        context?.invalidate(); context = nil; snapshot = nil; entries.removeAll(); parameters = nil
    }
    private func cancel() {
        invalidate()
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue))
    }
    private func fail(_ message: String) {
        loadViewIfNeeded()
        let alert = UIAlertController(title: "Dovo Pass", message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "Close", style: .default) { _ in self.cancel() })
        present(alert, animated: true)
    }
    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int { entries.count }
    func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = UITableViewCell(style: .subtitle, reuseIdentifier: nil)
        switch entries[indexPath.row] {
        case .password(let record): cell.textLabel?.text = record.title; cell.detailTextLabel?.text = record.username
        case .passkey(let key): cell.textLabel?.text = "\(key.rpId) · Passkey"; cell.detailTextLabel?.text = key.userName
        }
        return cell
    }
    func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        switch entries[indexPath.row] {
        case .password(let record): approvePassword(record)
        case .passkey(let key):
            guard let parameters else { cancel(); return }
            approveAssertion(key, rpId: parameters.relyingPartyIdentifier, hash: parameters.clientDataHash,
                allowed: parameters.allowedCredentials.map { CredentialSnapshot.encode($0) })
        }
    }
    override func viewDidDisappear(_ animated: Bool) { super.viewDidDisappear(animated); invalidate() }
}
