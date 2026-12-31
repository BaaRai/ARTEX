import Foundation

@MainActor enum SessionDiagnostics {
    static func record(_ phase: String) {
        #if DEBUG
        guard ProcessInfo.processInfo.arguments.contains("--session-diagnostics") else { return }
        let file = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0].appendingPathComponent("ARTEXSessionDiagnostics.txt")
        let line = "\(Date().timeIntervalSince1970) \(phase)\n"
        guard let data = line.data(using: .utf8) else { return }
        if let handle = try? FileHandle(forWritingTo: file) { defer { try? handle.close() }; _ = try? handle.seekToEnd(); try? handle.write(contentsOf: data) }
        else { try? data.write(to: file, options: [.atomic, .completeFileProtection]) }
        #endif
    }
}
