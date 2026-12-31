import Foundation

public struct PushRoute: Identifiable, Equatable, Sendable {
    public let id: String
    public let sourceID: UUID
    public let taskID: String
    public let findingID: String
    public let kind: String
    public init?(_ raw: JSONValue) {
        guard let source = UUID(uuidString: raw["source_id"].string), !raw["event_id"].string.isEmpty else { return nil }
        let kind = raw["kind"].string, task = raw["task_id"].string, finding = raw["finding_id"].string
        func validID(_ value: String) -> Bool { !value.isEmpty && value.count <= 19 && value.first != "0" && value.utf8.allSatisfy { $0 >= 48 && $0 <= 57 } }
        guard ["finding.high", "finding.critical", "task.idle", "task.done", "test"].contains(kind), task.isEmpty || validID(task) else { return nil }
        if kind.hasPrefix("finding.") { guard validID(finding) else { return nil } }
        if kind.hasPrefix("task.") { guard validID(task), finding.isEmpty else { return nil } }
        self.id = raw["event_id"].string; self.sourceID = source; self.taskID = task; self.findingID = finding; self.kind = kind
    }
}

// Only explicit choices can trigger device registration. Keep failed removals
// separate from never-enabled sources so the last opt-out can still be retried.
struct PushSubscriptions: Codable {
    private struct Preference: Codable {
        let cacheID: UUID
        let subscribed: Bool
    }
    private var preferences: [UUID: Preference] = [:]

    enum Action { case register, unregister, none }

    func enabled(_ source: RemoteSource) -> Bool {
        guard let choice = preferences[source.id] else { return false }
        return choice.cacheID == source.cacheID && choice.subscribed
    }

    func action(for source: RemoteSource, allowed: Bool) -> Action {
        guard let choice = preferences[source.id], choice.cacheID == source.cacheID else { return .none }
        return choice.subscribed && allowed ? .register : .unregister
    }

    mutating func setEnabled(_ value: Bool, for source: RemoteSource) {
        guard value || enabled(source) else { return }
        preferences[source.id] = Preference(cacheID: source.cacheID, subscribed: value)
    }

    mutating func didUnregister(_ source: RemoteSource) {
        if !enabled(source) { forget(source) }
    }

    mutating func forget(_ source: RemoteSource) {
        if preferences[source.id]?.cacheID == source.cacheID { preferences[source.id] = nil }
    }
}
