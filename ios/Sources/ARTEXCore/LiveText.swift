import Foundation

/// Reveals only text actually received from the server, preserving graphemes.
/// 仅逐步显示服务器已返回的文字，并保持组合字符完整。
public struct LiveText: Sendable {
    private var characters: [Character] = []
    private var visible = 0
    public init() {}
    public var text: String { String(characters.prefix(visible)) }
    public var complete: Bool { visible == characters.count }
    public mutating func update(_ value: String, immediate: Bool = false) {
        let incoming = Array(value)
        if !incoming.starts(with: characters.prefix(visible)) { visible = 0 }
        characters = incoming
        if immediate { visible = characters.count }
    }
    public mutating func advance() {
        visible = min(characters.count, visible + max(1, (characters.count - visible) / 8))
    }
}
