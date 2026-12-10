import AuthenticationServices
import Foundation
import LocalAuthentication
import Security

struct SnapshotPassword: Codable {
    let id: String
    let title: String
    let url: String
    let username: String
    let password: String
}

struct SnapshotPasskey: Codable {
    let credentialId: String
    let rpId: String
    let userName: String
    let userDisplayName: String
    let state: String
    let itemId: String
    let vaultId: String
    let title: String
    let userHandle: String

    var engineValue: [String: Any] {
        ["credentialId": credentialId, "rpId": rpId, "userName": userName,
         "userDisplayName": userDisplayName, "state": state]
    }
}

struct SnapshotRegistration: Codable {
    struct Vault: Codable {
        let id: String
        let name: String
        let epoch: Int
        let key: String
    }
    let apiUrl: String
    let accountId: String
    let signKey: String
    let signPrivate: String
    let vault: Vault
    let allowInsecure: Bool
}

struct CredentialSnapshot: Codable {
    let version: Int
    var id: String
    let passwords: [SnapshotPassword]
    var passkeys: [SnapshotPasskey]
    let registration: SnapshotRegistration?

    static func parse(_ data: Data) throws -> CredentialSnapshot {
        guard data.count <= 4 * 1024 * 1024 else { throw failure("System credentials are too large.") }
        let decoder = JSONDecoder()
        if data.first(where: { ![9, 10, 13, 32].contains($0) }) == 91 {
            return CredentialSnapshot(version: 1, id: "legacy", passwords: try decoder.decode([SnapshotPassword].self, from: data), passkeys: [], registration: nil)
        }
        let snapshot = try decoder.decode(CredentialSnapshot.self, from: data)
        guard snapshot.version == 2, UUID(uuidString: snapshot.id) != nil else {
            throw failure("Refresh system credentials in Dovo Pass.")
        }
        return snapshot
    }

    static func failure(_ message: String) -> NSError {
        NSError(domain: "DovoPass", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }

    static func decode(_ value: String) throws -> Data {
        let padded = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard let result = Data(base64Encoded: padded + String(repeating: "=", count: (4 - padded.count % 4) % 4)) else {
            throw failure("Invalid encoded credential data.")
        }
        return result
    }

    static func encode(_ value: Data) -> String {
        value.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    private static func query() throws -> [String: Any] {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "DovoKeychainAccessGroup") as? String else {
            throw failure("Missing shared Keychain entitlement.")
        }
        return [kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "com.dovocode.pass.autofill",
                kSecAttrAccount as String: "snapshot-v1", kSecAttrAccessGroup as String: group]
    }

    // The provider uses a fresh LAContext for every request.
    static func read(context: LAContext) throws -> CredentialSnapshot {
        var q = try query()
        q[kSecReturnData as String] = true
        q[kSecUseAuthenticationContext as String] = context
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        guard status == errSecSuccess, var data = result as? Data else {
            throw failure("Unlock system credentials, or update them in Dovo Pass first.")
        }
        defer { data.resetBytes(in: 0..<data.count) }
        return try parse(data)
    }

    static func insert(_ snapshot: CredentialSnapshot) throws {
        var data = try JSONEncoder().encode(snapshot)
        defer { data.resetBytes(in: 0..<data.count) }
        guard data.count <= 4 * 1024 * 1024 else { throw failure("System credentials are too large.") }
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, &error) else {
            throw failure("Could not protect system credentials with device authentication.")
        }
        var insert = try query()
        insert[kSecValueData as String] = data
        insert[kSecAttrGeneric as String] = Data(snapshot.id.utf8)
        insert[kSecAttrAccessControl as String] = control
        let status = SecItemAdd(insert as CFDictionary, nil)
        guard status == errSecSuccess else { throw failure("System credentials changed. Refresh them again.") }
    }

    // Conditional update never recreates a cleared snapshot. Rotate the ID on every
    // mutation so concurrent provider registrations cannot overwrite one another.
    static func replace(_ snapshot: CredentialSnapshot, expectedId: String, context: LAContext) throws {
        var q = try query()
        q[kSecAttrGeneric as String] = Data(expectedId.utf8)
        q[kSecUseAuthenticationContext as String] = context
        var data = try JSONEncoder().encode(snapshot)
        defer { data.resetBytes(in: 0..<data.count) }
        guard data.count <= 4 * 1024 * 1024 else { throw failure("System credentials are too large.") }
        let status = SecItemUpdate(q as CFDictionary, [kSecValueData as String: data, kSecAttrGeneric as String: Data(snapshot.id.utf8)] as CFDictionary)
        guard status == errSecSuccess else { throw failure("System credentials changed. Sync Dovo Pass and refresh them before trying again.") }
    }

    static func requireCurrent(_ id: String, context: LAContext) throws {
        guard try read(context: context).id == id else { throw failure("System credentials changed. Try again.") }
    }

    static func exists() throws -> Bool {
        var q = try query()
        q[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUIFail
        let status = SecItemCopyMatching(q as CFDictionary, nil)
        if status == errSecItemNotFound { return false }
        guard status == errSecSuccess || status == errSecInteractionNotAllowed else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
        return true
    }

    static func clear() throws {
        let status = SecItemDelete(try query() as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
    }

    func updateIndex(completion: @escaping (Bool, Error?) -> Void) {
        let passwordIdentities = self.passwords.compactMap { record -> ASPasswordCredentialIdentity? in
            guard let url = URL(string: record.url), url.scheme == "https", let host = url.host else { return nil }
            return ASPasswordCredentialIdentity(serviceIdentifier: ASCredentialServiceIdentifier(identifier: host, type: .domain), user: record.username, recordIdentifier: record.id)
        }
        if #available(iOS 17.0, *) {
            var identities: [any ASCredentialIdentity] = passwordIdentities
            identities += passkeys.compactMap { key -> ASPasskeyCredentialIdentity? in
                guard let credentialId = try? Self.decode(key.credentialId), let userHandle = try? Self.decode(key.userHandle) else { return nil }
                return ASPasskeyCredentialIdentity(relyingPartyIdentifier: key.rpId, userName: key.userName, credentialID: credentialId, userHandle: userHandle, recordIdentifier: "\(key.itemId):\(key.credentialId)")
            }
            ASCredentialIdentityStore.shared.replaceCredentialIdentities(identities, completion: completion)
        } else {
            ASCredentialIdentityStore.shared.replaceCredentialIdentities(with: passwordIdentities, completion: completion)
        }
    }
}
