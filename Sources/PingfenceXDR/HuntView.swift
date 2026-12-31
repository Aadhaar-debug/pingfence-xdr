import SwiftUI
import UniformTypeIdentifiers

/// One query for every kind of data. Short names such as ip: or user: are translated to the real field names of each source.
enum Hunt {
    struct Source: Identifiable, Hashable {
        let id: String, name: String, index: String, time: String?
        let fields: [String: [String]]
        let title: [String]        // first field with a value is shown
    }
    private static let host = ["agent.name"], win = "data.win.eventdata."
    static let sources = [
        Source(id: "alerts", name: "Alerts", index: "wazuh-alerts-*", time: "timestamp", fields: [
            "host": host, "user": ["data.srcuser", "data.dstuser", "data.user", win + "targetUserName", win + "user", "data.sensor.user", "data.office365.UserId", "data.aws.userIdentity.userName"],
            "ip": ["data.srcip", "data.dstip", "data.src_ip", "data.dest_ip", win + "ipAddress", win + "destinationIp", win + "sourceIp", "data.sensor.remote_ip", "data.aws.sourceIPAddress", "data.office365.ClientIP"],
            "hash": ["syscheck.sha256_after", "syscheck.sha256_before", win + "hashes", "data.sensor.sha256"], "file": ["syscheck.path", win + "targetFilename", "data.sensor.file"],
            "process": [win + "image", "data.sensor.process", "data.audit.exe"], "command": [win + "commandLine", "data.sensor.command", "data.audit.command"],
            "domain": [win + "queryName", "data.dns.question.name", "data.sensor.domain", "data.url"],
            "rule": ["rule.id"], "level": ["rule.level"], "technique": ["rule.mitre.id"], "tactic": ["rule.mitre.tactic"], "group": ["rule.groups"], "cve": ["data.vulnerability.cve"]], title: ["rule.description"]),
        Source(id: "incidents", name: "Incidents", index: "pingfence-incidents", time: "last", fields: [
            "host": ["hosts"], "user": ["users"], "ip": ["entities.value"], "hash": ["entities.value"], "file": ["entities.value"], "process": ["entities.value"], "domain": ["entities.value"],
            "technique": ["techniques"], "tactic": ["tactics"]], title: ["title"]),
        Source(id: "processes", name: "Processes", index: "wazuh-states-inventory-processes-*", time: nil, fields: ["host": host, "process": ["process.name"], "command": ["process.command_line"]], title: ["process.command_line", "process.name"]),
        Source(id: "ports", name: "Connections", index: "wazuh-states-inventory-ports-*", time: nil, fields: ["host": host, "ip": ["source.ip", "destination.ip"], "port": ["source.port", "destination.port"], "process": ["process.name"]], title: ["process.name", "source.port"]),
        Source(id: "packages", name: "Software", index: "wazuh-states-inventory-packages-*", time: nil, fields: ["host": host, "package": ["package.name"], "file": ["package.path"]], title: ["package.name"]),
        Source(id: "services", name: "Services", index: "wazuh-states-inventory-services-*", time: nil, fields: ["host": host, "process": ["process.executable"], "file": ["file.path", "process.executable"]], title: ["service.name", "service.id"]),
        Source(id: "users", name: "Users", index: "wazuh-states-inventory-users-*", time: nil, fields: ["host": host, "user": ["user.name"]], title: ["user.name"]),
        Source(id: "vulnerabilities", name: "Vulnerabilities", index: "wazuh-states-vulnerabilities-*", time: nil, fields: ["host": host, "package": ["package.name"], "cve": ["vulnerability.id"]], title: ["vulnerability.id"]),
        Source(id: "audit", name: "Audit", index: "pingfence-audit", time: "time", fields: ["user": ["actor"], "host": ["target"]], title: ["action"]),
    ]
    static let names = ["host", "user", "ip", "hash", "file", "process", "command", "domain", "port", "package", "cve", "rule", "level", "technique", "tactic", "group"]

    private static let anyCase: Set = ["host", "user", "file", "process", "command", "domain", "package", "hash"]

    /// The query for one source, or nil if it uses a field this source does not have.
    static func translate(_ text: String, for s: Source) -> String? {
        var out = "", rest = Substring(text)
        /// Up to the end of a quoted text, a range, a group in brackets or a word.
        func take(_ r: inout Substring) -> String {
            var end = r.endIndex
            if r.first == "\"" { end = r.dropFirst().firstIndex(of: "\"").map { r.index(after: $0) } ?? r.endIndex }
            else if let c = r.first, "[{".contains(c), let e = r.firstIndex(where: { "]}".contains($0) }) { end = r.index(after: e) }
            else if r.first == "(" {
                var depth = 0, quoted = false
                for i in r.indices { if r[i] == "\"" { quoted.toggle() }; if !quoted { depth += r[i] == "(" ? 1 : r[i] == ")" ? -1 : 0 }; if depth == 0 { end = r.index(after: i); break } }
            } else { end = r.firstIndex { $0.isWhitespace || $0 == ")" } ?? r.endIndex }
            defer { r = r[end...] }
            return String(r[..<end])
        }
        /// A word for a field. Names are found in any case, and a program or account also without its folder or domain.
        func value(_ v: String, _ name: String) -> String {
            if v.hasPrefix("(") {
                var r = v.dropFirst().dropLast(v.hasSuffix(")") ? 1 : 0), parts: [String] = []
                while let c = r.first { if c.isWhitespace { r = r.dropFirst(); continue }; let w = take(&r); if w.isEmpty { return v }; parts.append(["AND", "OR", "NOT"].contains(w) ? w : value(w, name)) }
                return "(" + parts.joined(separator: " ") + ")"
            }
            let quoted = v.count > 1 && v.hasPrefix("\"") && v.hasSuffix("\""), plain = quoted ? String(v.dropFirst().dropLast()) : v
            if v == "*" || v.hasPrefix("[") || v.hasPrefix("{") { return v }
            if anyCase.contains(name), !plain.isEmpty, plain.count <= 200 {
                var x = name == "hash" ? ".*" : ["process", "user"].contains(name) && !plain.contains { "/\\*".contains($0) } ? "(.*[\\/\\\\])?" : ""
                for c in plain {
                    if !quoted, c == "*" { x += ".*" } else if !quoted, c == "?" { x += "." }
                    else if c.isLetter { let l = c.lowercased(), u = c.uppercased(); x += l == u || l.count > 1 || u.count > 1 ? String(c) : "[\(l)\(u)]" }
                    else { x += c.isNumber || c == " " || c == "_" || c == "-" ? String(c) : "\\\(c)" }
                }
                return "/" + x + (name == "hash" ? ".*" : "") + "/"
            }
            if quoted { return "\"" + plain.replacingOccurrences(of: "\\", with: "\\\\") + "\"" }
            if v.contains("*") || v.contains("?") { return v.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "/", with: "\\/").replacingOccurrences(of: ":", with: "\\:") }
            return v.contains("/") || v.contains(":") || v.contains("\\") ? "\"\(v.replacingOccurrences(of: "\\", with: "\\\\"))\"" : v
        }
        while let c = rest.first {
            if c == "\"" { out += take(&rest); continue }
            if c.isLetter, let colon = rest.firstIndex(where: { !$0.isLetter }), rest[colon] == ":", names.contains(rest[..<colon].lowercased()) {
                let name = rest[..<colon].lowercased()
                guard let f = s.fields[name] else { return nil }
                rest = rest[rest.index(after: colon)...]
                let v = value(take(&rest), name)
                guard !v.isEmpty else { return nil }
                out += "(" + f.map { "\($0):\(v)" }.joined(separator: " OR ") + ")"
                continue
            }
            // Copy one word as it is, so "xhost:" is not taken for "host:".
            let end = c.isLetter || c.isNumber ? rest.firstIndex { !($0.isLetter || $0.isNumber || "._-:@".contains($0)) } ?? rest.endIndex : rest.index(after: rest.startIndex)
            out += rest[..<end]; rest = rest[end...]
        }
        return out.trimmingCharacters(in: .whitespaces)
    }

    static func body(_ q: String, _ s: Source, days: Int, size: Int) -> [String: Any] {
        var filter: [[String: Any]] = [["query_string": ["query": q.isEmpty ? "*" : q, "default_operator": "AND", "lenient": true, "analyze_wildcard": true]]]
        if let t = s.time { filter.append(["range": [t: ["gte": "now-\(days)d"]]]) }
        return ["size": size, "track_total_hits": true, "query": ["bool": ["filter": filter]], "sort": s.time.map { [[$0: "desc"]] } ?? []]
    }
    static func get(_ d: [String: Any], _ path: String) -> String? {
        var v: Any? = d
        for p in path.split(separator: ".") { v = (v as? [String: Any])?[String(p)] }
        if let a = v as? [Any] { return a.map { "\($0)" }.joined(separator: ", ") }
        return v.map { "\($0)" }.flatMap { $0.isEmpty ? nil : $0 }
    }
    static func csv(_ rows: [[String]]) -> String {
        // A leading = + - @ would run as a formula in a spreadsheet.
        rows.map { $0.map { v in "\"" + ((["=", "+", "-", "@", "\t", "\r"].contains(v.prefix(1)) ? "'" : "") + v).replacingOccurrences(of: "\"", with: "\"\"") + "\"" }.joined(separator: ",") }.joined(separator: "\n") + "\n"
    }
}

struct HuntView: View {
    @EnvironmentObject var stack: StackManager
    @State private var text = ""
    @State private var days = 30
    @State private var picked = "alerts"
    @State private var hits: [String: [Row]] = [:]
    @State private var totals: [String: Int] = [:]
    @State private var skipped: Set<String> = []
    @State private var error: String?
    @State private var shown = (text: "", days: 30)      // the search that the list belongs to
    @State private var busy = false
    @State private var asking = false
    @State private var opened: Set<String> = []
    @AppStorage("savedHunts") private var saved = ""
    struct Row: Identifiable { let id: String, doc: [String: Any] }
    private static let examples = [("High alerts", "level:>=10"), ("Everything from one address", "ip:8.8.8.8"), ("Files in temporary folders", "file:*tmp*"), ("Password attacks", "technique:T1110*"), ("Listening services", "process:sshd OR process:launchd")]

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                TextField("Search everything, for example user:anna ip:8.8.8.8 level:>=7", text: $text).textFieldStyle(.roundedBorder).font(.body.monospaced()).onSubmit { run() }
                Picker("", selection: $days) { Text("1 day").tag(1); Text("7 days").tag(7); Text("30 days").tag(30); Text("1 year").tag(365) }.labelsHidden().fixedSize()
                if Assistant.available { Button(asking ? "Writing…" : "Write It for Me") { Task { asking = true; do { text = try await Assistant.search(text) } catch { self.error = "No search could be written. \(error.localizedDescription)" }; asking = false } }.disabled(asking || text.isEmpty).help("Type a question in your own words. The AI on this Mac turns it into a search that you can check before running it.") }
                Button("Search") { run() }.buttonStyle(.borderedProminent).tint(brandGreen).disabled(busy || !stack.anyRunning)
                Menu("Saved") {
                    ForEach(savedList, id: \.self) { q in Button(q) { text = q; run() } }
                    if !savedList.isEmpty { Divider() }
                    Button("Save This Search") { if !savedList.contains(text) { saved = (savedList + [text]).joined(separator: "\n") } }.disabled(text.isEmpty)
                    Button("Remove This Search") { saved = savedList.filter { $0 != text }.joined(separator: "\n") }.disabled(!savedList.contains(text))
                    Divider()
                    ForEach(Self.examples, id: \.1) { e in Button("Example: \(e.0)") { text = e.1; run() } }
                }.fixedSize()
                Menu("Export…") { Button("As JSON (all fields)…") { Task { await export("json") } }; Button("As CSV (for a spreadsheet)…") { Task { await export("csv") } } }.fixedSize().disabled((totals[picked] ?? 0) == 0)
            }
            Text("Names you can use: " + Hunt.names.map { $0 + ":" }.joined(separator: " ") + ". Combine with AND, OR, NOT and *.").font(.caption).foregroundStyle(.secondary)
            if let e = error { Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).textSelection(.enabled) }
            Picker("", selection: $picked) { ForEach(Hunt.sources) { s in Text(s.name + (skipped.contains(s.id) ? " –" : totals[s.id].map { " \($0)" } ?? "")).tag(s.id) } }.pickerStyle(.segmented).labelsHidden()
            List {
                let rows = hits[picked] ?? []
                if busy { ProgressView().controlSize(.small) }
                else if skipped.contains(picked) { Text("This kind of data has no field for part of your search.").foregroundStyle(.secondary) }
                else if rows.isEmpty { Text(totals[picked] == nil ? "Search alerts, incidents, inventory, vulnerabilities and the audit log together." : "Nothing found.").foregroundStyle(.secondary) }
                ForEach(rows) { r in row(r) }
                if let t = totals[picked], t > rows.count, !rows.isEmpty { Text("Showing \(rows.count) of \(t). Export gives up to 10,000.").font(.caption).foregroundStyle(.secondary) }
            }.listStyle(.inset).clipShape(RoundedRectangle(cornerRadius: 8))
        }.padding(20).navigationTitle("Hunt")
    }
    private var savedList: [String] { saved.split(separator: "\n").map(String.init) }
    private var source: Hunt.Source { Hunt.sources.first { $0.id == picked }! }
    private func title(_ d: [String: Any], _ s: Hunt.Source) -> String { s.title.lazy.compactMap { Hunt.get(d, $0) }.first ?? "" }
    private func hostName(_ d: [String: Any]) -> String { Hunt.get(d, "agent.name") ?? Hunt.get(d, "hosts") ?? Hunt.get(d, "target") ?? "" }

    private func row(_ r: Row) -> some View {
        DisclosureGroup(isExpanded: Binding(get: { opened.contains(r.id) }, set: { if $0 { opened.insert(r.id) } else { opened.remove(r.id) } })) {
            if opened.contains(r.id), let d = try? JSONSerialization.data(withJSONObject: r.doc, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]) {
                Text(String(decoding: d, as: UTF8.self)).font(.caption.monospaced()).textSelection(.enabled)
            }
        } label: {
            VStack(alignment: .leading, spacing: 1) {
                Text(title(r.doc, source)).lineLimit(1)
                Text([source.time.flatMap { Hunt.get(r.doc, $0) }.map { Incidents.date($0).formatted(date: .abbreviated, time: .standard) }, hostName(r.doc), Hunt.get(r.doc, "rule.level").map { "level \($0)" }, Hunt.get(r.doc, "package.version")]
                    .compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    func run() {
        guard !busy else { return }
        busy = true; error = nil; shown = (text, days); hits = [:]; totals = [:]; skipped = []; opened = []
        Task {
            await withTaskGroup(of: (String, [Row], Int, String?)?.self) { g in
                for s in Hunt.sources {
                    guard let q = Hunt.translate(text, for: s) else { skipped.insert(s.id); continue }
                    g.addTask {
                        do {
                            let r = try Response.complete(try await Response.indexer("POST", "/\(s.index)/_search?ignore_unavailable=true", Hunt.body(q, s, days: days, size: 200)))
                            let h = r["hits"] as? [String: Any] ?? [:]
                            let rows = (h["hits"] as? [[String: Any]] ?? []).compactMap { x in (x["_source"] as? [String: Any]).map { Row(id: "\(x["_index"] ?? "")\(x["_id"] ?? "")", doc: $0) } }
                            return (s.id, rows, (h["total"] as? [String: Any])?["value"] as? Int ?? rows.count, nil)
                        } catch { return (s.id, [], 0, error.localizedDescription) }
                    }
                }
                for await r in g { if let r { if let e = r.3 { error = "The search could not be completed. Check quotes and brackets. \(e)" } else { hits[r.0] = r.1; totals[r.0] = r.2 } } }
            }
            busy = false
        }
    }
    /// What the list shows, even if the text in the box was changed since.
    private func export(_ type: String) async {
        let s = source
        guard let q = Hunt.translate(shown.text, for: s) else { return }
        do {
            let r = try Response.complete(try await Response.indexer("POST", "/\(s.index)/_search?ignore_unavailable=true", Hunt.body(q, s, days: shown.days, size: 10000)))
            let docs = ((r["hits"] as? [String: Any])?["hits"] as? [[String: Any]] ?? []).compactMap { $0["_source"] as? [String: Any] }
            let p = NSSavePanel(); p.allowedContentTypes = [type == "csv" ? .commaSeparatedText : .json]; p.nameFieldStringValue = "\(s.id).\(type)"
            guard p.runModal() == .OK, let url = p.url else { return }
            if type == "csv" {
                let rows = docs.map { d in [s.time.flatMap { Hunt.get(d, $0) } ?? "", hostName(d), title(d, s), ["full_log", "package.name", "package.version", "vulnerability.severity", "actor", "details", "process.name", "source.port", "destination.ip"].compactMap { k in Hunt.get(d, k).map { k == "full_log" ? $0 : "\(k): \($0)" } }.joined(separator: "; ")] }
                try Hunt.csv([["time", "computer", "what", "details"]] + rows).write(to: url, atomically: true, encoding: .utf8)
            } else { try JSONSerialization.data(withJSONObject: docs, options: [.prettyPrinted, .withoutEscapingSlashes]).write(to: url) }
            try await Audit.write("export", s.name, "\(docs.count) entries: \(shown.text)")
        } catch { self.error = "Not exported. \(error.localizedDescription)" }
    }
}
