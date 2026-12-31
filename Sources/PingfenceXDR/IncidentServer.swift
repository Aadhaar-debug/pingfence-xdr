import CryptoKit
import Foundation

/// An incident written by the engine (Resources/stack/xdr). Status, owner, verdict and notes belong to the analyst.
struct Incident: Decodable, Identifiable {
    struct Reason: Decodable, Hashable { let points: Double, text: String }
    struct Entity: Decodable, Hashable { let type: String, value: String; var events: Int?, points: Double? }
    struct Edge: Decodable, Hashable { let host: String, type: String, value: String, events: Int }
    struct Note: Codable, Hashable { let time: String, author: String, text: String }
    struct Event: Decodable, Identifiable {
        let id: String, time: String, host: String, level: Int, rule: String, title: String, detail: String
        let tactics: [String], techniques: [String], domain: String, count: Int, usual: String, entities: [Entity]
    }
    let id: String, title: String, score: Int, severity: String, first: String, last: String, alerts: Int
    let hosts: [String], users: [String], domains: [String], tactics: [String], techniques: [String], patterns: [String], reasons: [Reason]
    var status: String, owner: String, verdict: String
    var notes: [Note]?, entities: [Entity]?, edges: [Edge]?, timeline: [Event]?

    var isOpen: Bool { status != "closed" }
}

enum Incidents {
    static let statuses = [("new", "New"), ("investigating", "Investigating"), ("contained", "Contained"), ("closed", "Closed")]
    static let verdicts = [("", "Not decided"), ("real", "Real attack"), ("test", "Test or allowed"), ("false", "False alarm")]
    /// ATT&CK stages in the order an attack usually goes.
    static let stages = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
                         "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"]

    private static func decode(_ doc: [String: Any]) throws -> Incident {
        do { return try JSONDecoder().decode(Incident.self, from: JSONSerialization.data(withJSONObject: doc)) }
        catch { throw Response.Failure(text: "Incident \(doc["id"] as? String ?? "") has data this version of the app cannot read.") }
    }
    /// The incidents, and how many could not be read. One damaged entry must not hide the others.
    static func list(closed: Bool) async throws -> (incidents: [Incident], unreadable: Int) {
        let filter: [String: Any] = closed ? ["match_all": [String: Any]()] : ["bool": ["must_not": [["term": ["status": "closed"]]]]]
        let docs = try await Response.search("pingfence-incidents", ["size": 5000, "query": filter, "sort": [["score": "desc"], ["last": "desc"]],
            "_source": ["excludes": ["timeline", "edges", "entities", "notes"]]])
        let good = docs.compactMap { try? decode($0.doc) }
        return (good, docs.count - good.count)
    }
    static func load(_ id: String) async throws -> Incident {
        try decode(try await Response.indexer("GET", "/pingfence-incidents/_doc/\(id)")["_source"] as? [String: Any] ?? ["id": id])
    }
    static func update(_ id: String, _ fields: [String: Any]) async throws {
        try await Response.indexer("POST", "/pingfence-incidents/_update/\(id)?refresh=true&retry_on_conflict=5", ["doc": fields])
    }
    static func addNote(_ id: String, _ text: String) async throws {
        // Added on the server, so two people writing at once keep both notes.
        try await Response.indexer("POST", "/pingfence-incidents/_update/\(id)?refresh=true&retry_on_conflict=5", ["script": [
            "source": "if (ctx._source.notes == null) { ctx._source.notes = [] } ctx._source.notes.add(params.n)",
            "params": ["n": ["time": Audit.now(), "author": NSUserName(), "text": text]]]])
    }
    /// All times in incidents are UTC.
    static func date(_ s: String) -> Date {
        let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.timeZone = TimeZone(identifier: "UTC"); f.dateFormat = "yyyy-MM-dd'T'HH:mm:ss"
        return f.date(from: String(s.prefix(19))) ?? .distantPast
    }
}

/// Log of what analysts and playbooks did. Every entry holds the checksum of the one before it, so a changed or removed entry shows.
/// The same format is written by audit.py.
enum Audit {
    static func now() -> String { ISO8601DateFormatter().string(from: Date()) }
    static func checksum(_ parts: [String]) -> String {
        SHA256.hash(data: Data(parts.map { $0.replacingOccurrences(of: "\n", with: " ") }.joined(separator: "\n").utf8)).map { String(format: "%02x", $0) }.joined()
    }
    static func write(_ action: String, _ target: String, _ details: String = "") async throws {
        for _ in 0..<20 {
            // Without this check the indexer would create the index itself, with the wrong field types.
            guard let r = try? await Response.indexer("POST", "/pingfence-audit/_search", ["size": 1, "sort": [["seq": "desc"]]]) else {
                throw Response.Failure(text: "The \(appName) engine is not ready yet. Try again in a minute.")
            }
            let last = ((r["hits"] as? [String: Any])?["hits"] as? [[String: Any]])?.first?["_source"] as? [String: Any]
            let seq = (last?["seq"] as? Int ?? 0) + 1, prev = last?["hash"] as? String ?? "", time = now()
            let clean = [action, target, details].map { $0.replacingOccurrences(of: "\n", with: " ") }
            let hash = checksum(["\(seq)", time, NSUserName(), clean[0], clean[1], clean[2], prev])
            let doc: [String: Any] = ["seq": seq, "time": time, "actor": NSUserName(), "action": clean[0], "target": clean[1], "details": clean[2], "prev": prev, "hash": hash]
            // The number is the document id, so only one writer can take it.
            if (try? await Response.indexer("PUT", "/pingfence-audit/_create/\(seq)?refresh=true", doc)) != nil { return }
        }
        throw Response.Failure(text: "The action could not be written to the audit log.")
    }
}
