import Foundation

/// Passwords of the local services: from .env in the stack folder, else the defaults in docker-compose.yml.
enum Credentials {
    static var indexer: String { saved("INDEXER_PASSWORD") ?? "SecretPassword" }
    static var api: String { saved("API_PASSWORD") ?? "MyS3cr37P450r.*-" }
    static var areDefault: Bool { saved("INDEXER_PASSWORD") == nil || saved("API_PASSWORD") == nil }

    private static let file = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("PingfenceXDR/stack/.env")

    private static func saved(_ name: String) -> String? {
        guard let text = try? String(contentsOf: file, encoding: .utf8) else { return nil }
        let line = text.split(separator: "\n").last { $0.hasPrefix(name + "=") }
        return line.map { String($0.dropFirst(name.count + 1)) }.flatMap { $0.isEmpty ? nil : $0 }
    }
}
