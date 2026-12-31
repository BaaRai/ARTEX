import Foundation
#if SWIFT_PACKAGE
@testable import ARTEXCore
#endif
import Security
import CryptoKit

protocol CredentialStorage {
    func read(_ id: UUID) throws -> Credential?
    func save(_ value: Credential, id: UUID) throws
    func delete(_ id: UUID) throws
}

struct CredentialVault: CredentialStorage {
    private let service = "com.example.artex.mobile"
    func read(_ id: UUID) throws -> Credential? {
        var q = query(id); q[kSecReturnData as String] = true; q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw VaultError(status) }
        return try JSONDecoder().decode(Credential.self, from: data)
    }
    func save(_ value: Credential, id: UUID) throws {
        let data = try JSONEncoder().encode(value)
        let attrs: [String: Any] = [kSecValueData as String: data, kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        let status = SecItemUpdate(query(id) as CFDictionary, attrs as CFDictionary)
        if status == errSecItemNotFound {
            var q = query(id); attrs.forEach { q[$0.key] = $0.value }
            let added = SecItemAdd(q as CFDictionary, nil)
            guard added == errSecSuccess else { throw VaultError(added) }
        } else if status != errSecSuccess { throw VaultError(status) }
    }
    func delete(_ id: UUID) throws {
        let status = SecItemDelete(query(id) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw VaultError(status) }
    }
    private func query(_ id: UUID) -> [String: Any] { [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: id.uuidString, kSecAttrSynchronizable as String: false] }
    struct VaultError: LocalizedError { let status: OSStatus; init(_ status: OSStatus) { self.status = status }; var errorDescription: String? { AppLocalization.text("无法访问本机 Keychain（\(status)），请解锁手机后重试。", "Cannot access local Keychain (\(status)), please unlock your phone and retry.") } }
}

struct Snapshot<T: Codable>: Codable { var value: T; var savedAt: Date }

@MainActor class LocalStore {
    private let directory: URL?
    private var demoValues: [String: Data] = [:]
    init(demo: Bool, directory: URL? = nil) {
        guard !demo else { self.directory = nil; return }
        let directory = directory ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("ARTEX", isDirectory: true)
        self.directory = directory
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        var url = directory; var values = URLResourceValues(); values.isExcludedFromBackup = true; try? url.setResourceValues(values)
    }
    // Prefix new cache files with their scope so a failed cleanup can be retried
    // after another account signs in. Older clients used only the digest.
    private func urls(_ key: String, in directory: URL) -> (current: URL, legacy: URL?) {
        let parts = key.split(separator: ":", maxSplits: 2)
        let source = parts.first.flatMap { UUID(uuidString: String($0)) }
        let parent = source.map { directory.appendingPathComponent($0.uuidString, isDirectory: true) } ?? directory
        let digest = SHA256.hash(data: Data(key.utf8)).map { String(format: "%02x", $0) }.joined()
        let file = parent.appendingPathComponent(digest + ".json")
        guard source != nil, parts.count == 3, let scope = UUID(uuidString: String(parts[1])) else { return (file, nil) }
        return (parent.appendingPathComponent(scope.uuidString + "." + file.lastPathComponent), file)
    }
    func load<T: Codable>(_ type: T.Type, key: String) -> T? {
        let data: Data?
        if let directory {
            let files = urls(key, in: directory)
            do { data = try Data(contentsOf: files.current) }
            catch CocoaError.fileReadNoSuchFile { data = files.legacy.flatMap { try? Data(contentsOf: $0) } }
            catch { return nil }
        } else { data = demoValues[key] }
        guard let data else { return nil }
        return try? JSONDecoder().decode(type, from: data)
    }
    func save<T: Codable>(_ value: T, key: String) throws {
        let data = try JSONEncoder().encode(value)
        if let directory {
            let files = urls(key, in: directory)
            try FileManager.default.createDirectory(at: files.current.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.complete])
            #if os(macOS) && SWIFT_PACKAGE
            // SwiftPM filesystem tests run outside the iOS data protection container.
            try data.write(to: files.current, options: .atomic)
            #else
            try data.write(to: files.current, options: [.atomic, .completeFileProtection])
            #endif
            if let legacy = files.legacy { try? FileManager.default.removeItem(at: legacy) }
        } else { demoValues[key] = data }
    }
    func remove(_ key: String) {
        if let directory {
            let files = urls(key, in: directory)
            if let legacy = files.legacy { try? FileManager.default.removeItem(at: legacy) }
            try? FileManager.default.removeItem(at: files.current)
        } else { demoValues[key] = nil }
    }
    func clear(source: UUID, keeping scope: UUID? = nil) throws {
        let prefix = source.uuidString + ":"
        guard let directory else {
            demoValues = demoValues.filter { key, _ in
                !key.hasPrefix(prefix) || scope.map { key.hasPrefix(prefix + $0.uuidString + ":") } == true
            }
            return
        }
        let folder = directory.appendingPathComponent(source.uuidString, isDirectory: true)
        let manager = FileManager.default
        guard let scope else {
            do { try manager.removeItem(at: folder) }
            catch CocoaError.fileNoSuchFile { return }
            return
        }
        let files: [URL]
        do { files = try manager.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil) }
        catch CocoaError.fileReadNoSuchFile { return }
        for file in files where !file.lastPathComponent.hasPrefix(scope.uuidString + ".") {
            try manager.removeItem(at: file)
        }
    }
}
