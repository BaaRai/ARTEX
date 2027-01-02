import Foundation

/// Uses the device's preferred app language for text supplied by the client.
/// 客户端文案跟随设备首选语言；服务端返回的内容保持原文。
public enum AppLocalization {
    public static func text(_ chinese: String, _ english: String, language: String? = nil) -> String {
        let preferred = language ?? Bundle.main.preferredLocalizations.first ?? Locale.preferredLanguages.first ?? "en"
        return preferred.lowercased().hasPrefix("zh") ? chinese : english
    }
}
