import Foundation

public enum AssetKind: String, CaseIterable, Sendable {
    case rootDomain = "root_domain", subdomain, ip, app, service, endpoint
    public var title: String { switch self { case .rootDomain: AppLocalization.text("根域名", "Root Domain"); case .subdomain: AppLocalization.text("子域名", "Subdomain"); case .ip: "IP"; case .app: AppLocalization.text("应用", "App"); case .service: AppLocalization.text("服务", "Service"); case .endpoint: AppLocalization.text("接口", "API") } }
    public var symbol: String { switch self { case .rootDomain: "globe"; case .subdomain: "network"; case .ip: "server.rack"; case .app: "app.dashed"; case .service: "shippingbox"; case .endpoint: "arrow.left.arrow.right" } }
}
public struct AssetRecord: Identifiable, Codable, Hashable, Sendable {
    public let raw: JSONValue
    public init(_ raw: JSONValue) throws {
        guard raw["id"].int > 0, case .object(var fields) = raw else { throw APIError.invalidResponse }
        fields.removeValue(forKey: "auth")
        self.raw = .object(fields)
    }
    public var id: String { raw["id"].string }
    public var kind: AssetKind? { AssetKind(rawValue: raw["type"].string) }
    public var title: String {
        let keys: [String] = switch kind { case .rootDomain, .subdomain: ["domain", "root_domain"]; case .ip: ["ip"]; case .app: ["app_name", "bundle_id", "url"]; case .service, .endpoint: ["url", "domain", "ip", "service_name"]; case nil: ["domain", "url", "ip"] }
        return keys.map { raw[$0].string }.first { !$0.isEmpty } ?? "Asset #\(id)"
    }
    public var subtitle: String {
        [raw["page_title"].string, raw["service_name"].string, raw["root_domain"].string, raw["ip"].string, raw["bundle_id"].string].first { !$0.isEmpty && $0 != title } ?? "Asset #\(id)"
    }
    public var taskIDs: [String] { raw["task_ids"].array.map(\.string).filter { !$0.isEmpty } }
}
