import Foundation

struct Credential: Codable, Sendable {
    var token: String
    var kind: String
    var tokenID: String?
    var expiresAt: String?
    var cacheID: UUID?
    var accountID: Int64?
    var username: String?
    var address: String?
    var isSuppliedToken: Bool?

    func matches(_ source: RemoteSource) -> Bool {
        guard let endpoint = try? ServerEndpoint(source.address) else { return false }
        return address == endpoint.baseURL.absoluteString
    }

    // Save the namespace atomically with the verified credential in Keychain.
    // No previous credential (including after logout) can authorize cache reuse.
    func scoped(replacing previous: Credential?) -> Credential {
        var next = self
        next.cacheID = UUID()
        guard let previous, let scope = previous.cacheID,
              let address, address == previous.address else { return next }
        if isSuppliedToken == true {
            if previous.isSuppliedToken == true, token == previous.token { next.cacheID = scope }
        } else if let username, !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  username == previous.username,
                  let accountID, accountID > 0, accountID == previous.accountID {
            next.cacheID = scope
        }
        return next
    }
}

enum ServerFeature: String, CaseIterable, Sendable {
    case modelTelemetry = "model_telemetry_v1"
    case mobileTokens = "mobile_tokens_v1"
    case push = "mobile_push_v1"
    case intercepts = "mobile_intercepts_v1"
    case preserveDelete = "preserve_delete_v1"

    static func required(for path: String, method: String) -> Self? {
        if path.hasPrefix("mobile-push/") { return .push }
        if path.hasPrefix("mobile/intercepts/") { return .intercepts }
        if path == "llm/telemetry" { return .modelTelemetry }
        if method == "DELETE", path.hasPrefix("tasks/") { return .preserveDelete }
        return nil
    }

    static func advertised(by health: JSONValue) -> Set<Self> {
        guard health["ok"].bool, health["service"].string == "artex" else { return [] }
        return Set(allCases.filter { health["capabilities"][$0.rawValue].bool })
    }
}

enum LogoutResult { case sessionAccepted, appTokenRevoked, localOnly }

extension APIClient {
    // The public health response intentionally omits identity and capabilities.
    func liveness() async throws {
        let response = try await call("health")
        guard response["ok"].bool,
              response["service"] == .null || response["service"].string == "artex" else { throw APIError.invalidResponse }
    }

    static func signIn(endpoint: ServerEndpoint, username: String, password: String,
                       suppliedToken: String = "", session: URLSession? = nil) async throws -> (Credential, JSONValue) {
        let anonymous = APIClient(endpoint: endpoint, session: session)
        try await anonymous.liveness()
        let token: String
        if suppliedToken.isEmpty {
            let result = try await anonymous.call("auth/login", method: "POST", body: .object([
                "username": .string(username), "password": .string(password)
            ]))
            token = result["token"].string
        } else {
            token = suppliedToken.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard !token.isEmpty else { throw APIError.unauthenticated }
        var credential = Credential(token: token, kind: token.hasPrefix("artex_app_") ? "app" : "jwt")
        var client = APIClient(endpoint: endpoint, token: token, session: session)
        var health = try await client.health()
        if suppliedToken.isEmpty, ServerFeature.advertised(by: health).contains(.mobileTokens) {
            let issued = try await client.call("mobile-tokens", method: "POST", body: .object([
                "name": .string("ARTEX iOS"), "expires_in_days": .integer(90)
            ]))
            guard !issued["token"].string.isEmpty else { throw APIError.invalidResponse }
            credential = Credential(token: issued["token"].string, kind: "app",
                                    tokenID: issued["id"].string, expiresAt: issued["expires_at"].string)
            client = APIClient(endpoint: endpoint, token: credential.token, session: session)
            health = try await client.health()
        }
        _ = try await client.tasks()
        credential.address = endpoint.baseURL.absoluteString
        credential.isSuppliedToken = !suppliedToken.isEmpty
        if suppliedToken.isEmpty {
            // Only the final token's authenticated profile can establish account continuity.
            do {
                let profile = try await client.call("me")
                if case .integer(let id) = profile["id"], id > 0,
                   case .string(let name) = profile["username"],
                   !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    credential.accountID = id
                    credential.username = name
                }
            } catch APIError.unauthenticated { throw APIError.unauthenticated }
            catch is CancellationError { throw CancellationError() }
            catch { /* Keep a fresh cache namespace when identity cannot be confirmed. */ }
        }
        try Task.checkCancellation()
        return (credential, health)
    }

    func requestLogout(kind: String) async -> LogoutResult {
        do {
            switch kind {
            case "jwt":
                // Upstream also accepts legacy JWTs without a revocable session.
                try await postLogout()
                return .sessionAccepted
            case "app":
                let verified = try await health(fresh: true)
                guard ServerFeature.advertised(by: verified).contains(.mobileTokens) else { return .localOnly }
                try await revokeAppToken()
                return .appTokenRevoked
            default: return .localOnly
            }
        } catch { return .localOnly }
    }
}
