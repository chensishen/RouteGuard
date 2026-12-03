import Foundation
import LocalAuthentication
import Security

public protocol SecretStore: Sendable {
    func getSecret() throws -> String
    func setSecret(_ secret: String) throws
    func deleteSecret() throws
}

public enum SecretStoreError: Error, LocalizedError, Sendable {
    case keychainFailure(OSStatus)
    case invalidUTF8Data

    public var errorDescription: String? {
        switch self {
        case .keychainFailure(let status):
            if let message = SecCopyErrorMessageString(status, nil) as String? {
                return "Keychain 错误 (\(status)): \(message)"
            }
            return "Keychain 错误码: \(status)"
        case .invalidUTF8Data:
            return "Keychain 中的密钥数据不是有效的 UTF-8 字符串"
        }
    }
}

public final class KeychainSecretStore: SecretStore, @unchecked Sendable {
    private let service: String
    private let account: String
    private let lock = NSLock()

    public init(service: String = "com.routeguard.app", account: String = "clash-api-secret") {
        self.service = service
        self.account = account
    }

    public func getSecret() throws -> String {
        lock.lock()
        defer { lock.unlock() }

        let context = LAContext()
        context.interactionNotAllowed = true

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: context
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return ""
        }
        guard status == errSecSuccess else {
            throw SecretStoreError.keychainFailure(status)
        }
        guard let data = item as? Data, let value = String(data: data, encoding: .utf8) else {
            throw SecretStoreError.invalidUTF8Data
        }
        return value
    }

    public func setSecret(_ secret: String) throws {
        lock.lock()
        defer { lock.unlock() }

        let context = LAContext()
        context.interactionNotAllowed = true

        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseAuthenticationContext as String: context
        ]

        // Delete existing item first so ad-hoc re-signed local builds never block on an old ACL during SecItemUpdate.
        let delStatus = SecItemDelete(baseQuery as CFDictionary)
        guard delStatus == errSecSuccess || delStatus == errSecItemNotFound else {
            throw SecretStoreError.keychainFailure(delStatus)
        }

        if secret.isEmpty {
            return
        }

        let newItem: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: Data(secret.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock
        ]
        let addStatus = SecItemAdd(newItem as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw SecretStoreError.keychainFailure(addStatus)
        }
    }

    public func deleteSecret() throws {
        lock.lock()
        defer { lock.unlock() }
        try deleteSecretUnlocked()
    }

    private func deleteSecretUnlocked() throws {
        let context = LAContext()
        context.interactionNotAllowed = true
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseAuthenticationContext as String: context
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SecretStoreError.keychainFailure(status)
        }
    }
}

public final class InMemorySecretStore: SecretStore, @unchecked Sendable {
    private var secret: String
    private let lock = NSLock()

    public init(initialSecret: String = "") {
        self.secret = initialSecret
    }

    public func getSecret() throws -> String {
        lock.lock()
        defer { lock.unlock() }
        return secret
    }

    public func setSecret(_ secret: String) throws {
        lock.lock()
        defer { lock.unlock() }
        self.secret = secret
    }

    public func deleteSecret() throws {
        lock.lock()
        defer { lock.unlock() }
        self.secret = ""
    }
}
