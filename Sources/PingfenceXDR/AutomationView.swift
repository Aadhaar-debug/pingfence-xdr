import CryptoKit
import SwiftUI

/// Settings and small lists that the engine keeps in the indexer.
enum EngineState {
    static func details(_ name: String) async throws -> [String: Any] {
        guard let d = try await Response.search("pingfence-state", ["size": 1, "query": ["ids": ["values": [name]]]]).first?.doc else { return [:] }
        return d["details"] as? [String: Any] ?? [:]
    }
    static func save(_ name: String, _ details: [String: Any]) async throws {
        try await Response.indexer("PUT", "/pingfence-state/_doc/\(name)?refresh=true", ["updated": Audit.now(), "details": details])
    }
    static func bundled<T: Decodable>(_ file: String) -> [T] {
        guard let u = Bundle.main.url(forResource: "stack", withExtension: nil)?.appendingPathComponent("xdr/detections/\(file).json"), let d = try? Data(contentsOf: u) else { return [] }
        return (try? JSONDecoder().decode([T].self, from: d)) ?? []
    }
}

struct PlaybooksView: View {
    struct Playbook: Decodable, Identifiable { let id: String, name: String, about: String, action: String }
    struct Action: Identifiable { let id: String, doc: [String: Any]; func s(_ k: String) -> String { doc[k] as? String ?? "" } }
    @EnvironmentObject var stack: StackManager
    @State private var actions: [Action] = []
    @State private var modes: [String: String] = [:]
    @State private var loaded = false
    @State private var error: String?
    @State private var auto: Playbook?
    @State private var saving: Set<String> = []
    private let books: [Playbook] = EngineState.bundled("playbooks")
    private static let undoable = ["block-address", "isolate", "quarantine"]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                if let e = error { Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).textSelection(.enabled) }
                let waiting = actions.filter { $0.s("status") == "waiting" }
                Text("Waiting for your approval").font(.headline)
                if waiting.isEmpty { Text(!stack.anyRunning ? "Start \(appName) first." : loaded ? "Nothing is waiting." : "Loading…").foregroundStyle(.secondary) }
                ForEach(waiting) { a in card(a) { Button("Reject") { decide(a, "rejected") }.disabled(saving.contains(a.id)); Button("Approve") { decide(a, "approved") }.buttonStyle(.borderedProminent).tint(brandGreen).disabled(saving.contains(a.id)) } }
                Text("Playbooks").font(.headline)
                Text("Each playbook suggests an action when an incident matches. It acts by itself only if you choose Automatic.").foregroundStyle(.secondary)
                ForEach(books) { b in
                    HStack {
                        VStack(alignment: .leading, spacing: 1) { Text(b.name).fontWeight(.medium); Text(b.about).font(.caption).foregroundStyle(.secondary) }
                        Spacer()
                        Picker("", selection: Binding(get: { modes[b.id] ?? "ask" }, set: { v in if v == "auto" { auto = b } else { set(b, v) } })) { Text("Off").tag("off"); Text("Ask first").tag("ask"); Text("Automatic").tag("auto") }
                            .labelsHidden().fixedSize().disabled(!loaded)
                    }
                }
                Text("Done").font(.headline)
                let done = actions.filter { $0.s("status") != "waiting" }
                if done.isEmpty { Text("No actions yet.").foregroundStyle(.secondary) }
                ForEach(done.prefix(100)) { a in
                    card(a) {
                        Text(["approved": "Starting…", "running": "Running…", "done": "Done", "undone": "Undone", "failed": "Failed", "rejected": "Rejected"][a.s("status")] ?? a.s("status")).foregroundStyle(a.s("status") == "failed" ? .red : .secondary)
                        if a.s("status") == "done", Self.undoable.contains(a.s("action")) { Button("Undo") { undo(a) }.disabled(saving.contains(a.id)) }
                    }
                }
            }.padding(24).frame(maxWidth: 900, alignment: .leading)
        }
        .navigationTitle("Playbooks")
        .task(id: stack.anyRunning) { while !Task.isCancelled { if stack.anyRunning { await load() }; try? await Task.sleep(nanoseconds: 5_000_000_000) } }
        .alert("Let “\(auto?.name ?? "")” act by itself?", isPresented: Binding(get: { auto != nil }, set: { if !$0 { auto = nil } }), presenting: auto) { b in
            Button("Act Automatically", role: .destructive) { set(b, "auto") }
            Button("Cancel", role: .cancel) {}
        } message: { b in Text(b.action == "isolate" ? "A computer will be cut off from the network without asking you, also at night. That can include this Mac. You can release it on the Respond page." : "The action runs without asking you. You can undo it here afterwards.") }
    }

    private func card<B: View>(_ a: Action, @ViewBuilder _ buttons: () -> B) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 1) {
                Text("\(a.s("name")): \(a.s("target").isEmpty ? a.s("host") : "\(a.s("action") == "quarantine" ? String(a.s("target").dropFirst(65)) : a.s("target")) on \(a.s("host"))")").fontWeight(.medium)
                Text([a.s("reason"), a.s("incident"), a.s("decided_by").isEmpty ? "" : "decided by \(a.s("decided_by"))", a.s("message"), Incidents.date(a.s("updated")).formatted(date: .abbreviated, time: .shortened)].filter { !$0.isEmpty }.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
            }.textSelection(.enabled)
            Spacer(); buttons()
        }.padding(10).background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
    }
    private func load() async {
        do {
            // All that wait, however old, and the newest of the others.
            let open: [String: Any] = ["term": ["status": "waiting"]]
            async let w = Response.search("pingfence-actions", ["size": 1000, "sort": [["updated": "desc"]], "query": open]), o = Response.search("pingfence-actions", ["size": 100, "sort": [["updated": "desc"]], "query": ["bool": ["must_not": [open]]]])
            actions = try await (w + o).map { Action(id: $0.id, doc: $0.doc) }
            modes = try await EngineState.details("playbooks") as? [String: String] ?? [:]
            loaded = true; error = nil
        } catch { loaded = false; self.error = "The playbooks could not be loaded. \(error.localizedDescription)" }
    }
    /// Changes the entry only if it is still in the state the user saw.
    private func change(_ a: Action, from: String, audit: String, _ script: String) {
        guard saving.insert(a.id).inserted else { return }
        Task {
            defer { saving.remove(a.id) }
            do {
                try await Audit.write(audit, a.s("host"), "\(a.s("action")) \(a.s("target")) for \(a.s("incident"))")
                try await Response.indexer("POST", "/pingfence-actions/_update/\(a.id)?refresh=true&retry_on_conflict=3", ["script": [
                    "source": "if (ctx._source.status == params.from) { \(script); ctx._source.updated = params.now; ctx._source.decided_by = params.by } else { ctx.op = 'none' }",
                    "params": ["from": from, "now": Audit.now(), "by": NSUserName()]]])
            } catch { self.error = "Not saved. \(error.localizedDescription)" }
            await load()
        }
    }
    private func decide(_ a: Action, _ to: String) { change(a, from: "waiting", audit: to == "approved" ? "playbook-approve" : "playbook-reject", "ctx._source.status = '\(to)'") }
    private func undo(_ a: Action) { change(a, from: "done", audit: "playbook-undo", "ctx._source.status = 'approved'; ctx._source.undo = true") }
    private func set(_ b: Playbook, _ mode: String) {
        Task {
            do {
                try await Audit.write("playbook-mode", b.id, mode)
                var m = try await EngineState.details("playbooks"); m[b.id] = mode
                try await EngineState.save("playbooks", m)
            } catch { self.error = "Not saved. \(error.localizedDescription)" }
            await load()
        }
    }
}

struct ThreatListView: View {
    struct Feed: Decodable, Identifiable { let id: String, name: String, about: String, url: String, terms: String }
    @EnvironmentObject var stack: StackManager
    @State private var mine: [(id: String, doc: [String: Any])] = []
    @State private var feeds: [String: Any] = [:]
    @State private var text = ""
    @State private var note = ""
    @State private var allowed = false
    @State private var message: String?
    @State private var loaded = false
    private let known: [Feed] = EngineState.bundled("feeds")

    /// Services that everybody uses, as in intel.py: one bad file there does not make the whole domain bad.
    static let shared: Set<String> = ["github.com", "raw.githubusercontent.com", "gitlab.com", "bitbucket.org", "google.com", "drive.google.com", "docs.google.com", "dropbox.com", "discord.com", "cdn.discordapp.com", "microsoft.com", "onedrive.live.com", "amazonaws.com", "s3.amazonaws.com", "cloudfront.net", "apple.com", "icloud.com", "pastebin.com", "archive.org", "telegram.org", "t.me"]
    /// Same rules as classify() in intel.py: public addresses, domains and SHA-256 checksums.
    static func classify(_ raw: String) -> (String, String)? {
        var v = raw.trimmingCharacters(in: .whitespaces).lowercased().replacingOccurrences(of: "[.]", with: ".").replacingOccurrences(of: "hxxp", with: "http")
        if v.contains("://") { v = URL(string: v)?.host() ?? "" }
        while v.hasSuffix(".") { v.removeLast() }
        var v4 = in_addr()
        if inet_pton(AF_INET, v, &v4) == 1 {
            let a = UInt32(bigEndian: v4.s_addr), top = a >> 24
            let local = top == 0 || top == 10 || top == 127 || top >= 224 || a >> 20 == 0xAC1 || a >> 16 == 0xC0A8 || a >> 16 == 0xA9FE || a >> 22 == 0x191
            return local ? nil : ("address", v)
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, v, &v6) == 1 {
            var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &v6, &text, socklen_t(INET6_ADDRSTRLEN)) != nil else { return nil }
            let clean = String(cString: text)
            return clean.range(of: "^[23][0-9a-f]{3}:", options: .regularExpression) != nil && !clean.hasPrefix("2001:db8:") ? ("address", clean) : nil      // public ones only
        }
        if shared.contains(v) { return nil }
        if v.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil { return ("hash", v) }
        if v.count <= 253, v.range(of: #"^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$"#, options: .regularExpression) != nil { return ("domain", v) }
        return nil
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                if let m = message { Text(m).foregroundStyle(.secondary).textSelection(.enabled) }
                Text("Add to the list").font(.headline)
                Text("One per line: a public address, a domain, or a SHA-256 file checksum. \(appName) also searches the alerts it already has.").foregroundStyle(.secondary)
                TextEditor(text: $text).font(.body.monospaced()).frame(height: 90).overlay(RoundedRectangle(cornerRadius: 6).stroke(.quaternary))
                HStack {
                    TextField("Note, for example where it came from", text: $note).textFieldStyle(.roundedBorder)
                    Picker("", selection: $allowed) { Text("Known bad").tag(false); Text("Always allowed").tag(true) }.labelsHidden().fixedSize()
                    Button("Add") { add() }.buttonStyle(.borderedProminent).tint(brandGreen).disabled(text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || !loaded)
                }
                Text("Public feeds").font(.headline)
                Text("Off until you turn them on. \(appName) then downloads the list from its publisher. Nothing about your computers is sent.").foregroundStyle(.secondary)
                ForEach(known) { f in
                    let s = feeds[f.id] as? [String: Any] ?? [:]
                    HStack {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(f.name).fontWeight(.medium)
                            Text(f.about + " Licence: \(f.terms).").font(.caption).foregroundStyle(.secondary)
                            if s["on"] as? Bool == true { Text((s["error"] as? String).flatMap { $0.isEmpty ? nil : "Problem: \($0)" } ?? (s["count"] as? Int).map { "\($0) entries" } ?? "Downloading soon").font(.caption).foregroundStyle(.secondary) }
                        }
                        Spacer()
                        Toggle("", isOn: Binding(get: { s["on"] as? Bool ?? false }, set: { toggle(f, $0) })).labelsHidden().toggleStyle(.switch).disabled(!loaded)
                    }
                }
                Text("Your entries").font(.headline)
                if mine.isEmpty { Text(loaded ? "None yet." : stack.anyRunning ? "Loading…" : "Start \(appName) first.").foregroundStyle(.secondary) }
                ForEach(mine, id: \.id) { e in
                    HStack {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(e.doc["value"] as? String ?? "").font(.body.monospaced()).lineLimit(1).truncationMode(.middle)
                            Text([e.doc["allowed"] as? Bool == true ? "Always allowed" : "Known bad", e.doc["source"] as? String ?? "", e.doc["note"] as? String ?? ""].filter { !$0.isEmpty }.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
                        }.textSelection(.enabled)
                        Spacer()
                        Button("Remove") { remove(e.id, e.doc["value"] as? String ?? "") }
                    }
                }
            }.padding(24).frame(maxWidth: 900, alignment: .leading)
        }
        .navigationTitle("Threat List")
        .task(id: stack.anyRunning) { while !Task.isCancelled { if stack.anyRunning { await load() }; try? await Task.sleep(nanoseconds: 10_000_000_000) } }
    }
    private func load() async {
        do {
            mine = try await Response.search("pingfence-intel", ["size": 1000, "sort": [["added": "desc"]], "query": ["bool": ["must_not": [["terms": ["source": known.map(\.name)]]]]]])
            feeds = try await EngineState.details("feeds"); loaded = true
        } catch { loaded = false; message = "The list could not be loaded. \(error.localizedDescription)" }
    }
    private func act(_ work: @escaping () async throws -> String?) { Task { do { message = try await work() } catch { message = "Not saved. \(error.localizedDescription)" }; await load() } }
    private func add() {
        let lines = text.split(whereSeparator: \.isNewline).map(String.init).filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }, note = note, allowed = allowed
        var seen: Set<String> = []
        let good = lines.compactMap(Self.classify).filter { seen.insert($0.1).inserted }, bad = lines.filter { Self.classify($0) == nil }
        act {
            for (kind, value) in good {
                try await Audit.write(allowed ? "threat-list-allow" : "threat-list-add", value, note)
                let id = SHA256.hash(data: Data("\(kind):\(value)".utf8)).map { String(format: "%02x", $0) }.joined().prefix(40)
                try await Response.indexer("PUT", "/pingfence-intel/_doc/\(id)?refresh=true", ["type": kind, "value": value, "source": NSUserName(), "note": note, "added": Audit.now(), "allowed": allowed, "checked": false])
            }
            text = bad.joined(separator: "\n")
            return "\(good.count) added." + (bad.isEmpty ? "" : " \(bad.count) could not be used and are still in the box: local addresses, short checksums, services that everybody uses (such as github.com) and other text are not accepted.")
        }
    }
    private func remove(_ id: String, _ value: String) { act { try await Audit.write("threat-list-remove", value); try await Response.indexer("DELETE", "/pingfence-intel/_doc/\(id)?refresh=true"); return nil } }
    private func toggle(_ f: Feed, _ on: Bool) {
        act { try await Audit.write("feed-\(on ? "on" : "off")", f.name); var s = try await EngineState.details("feeds"); s[f.id] = ["on": on]; try await EngineState.save("feeds", s); return nil }
    }
}

struct AuditView: View {
    @EnvironmentObject var stack: StackManager
    @State private var entries: [(id: String, doc: [String: Any])] = []
    @State private var check: [String: Any] = [:]
    @State private var problem = ""
    @State private var checked = Date()
    @State private var error: String?
    @State private var loaded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let e = error { Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange) }
            if let ok = check["ok"] as? Bool {
                Label(ok ? "Complete and unchanged. Entries checked: \(check["entries"] as? Int ?? 0), \(checked.formatted(.relative(presentation: .named)))." : "The log was tampered with. \(problem)", systemImage: ok ? "checkmark.seal.fill" : "xmark.seal.fill").foregroundStyle(ok ? .green : .red)
            } else if loaded { Text("Not checked yet. The engine checks the log every 10 minutes.").foregroundStyle(.secondary) }
            List {
                if entries.isEmpty { Text(loaded ? "Nothing recorded yet." : "Loading…").foregroundStyle(.secondary) }
                ForEach(entries, id: \.id) { e in
                    VStack(alignment: .leading, spacing: 1) {
                        Text("\(e.doc["action"] as? String ?? ""): \(e.doc["target"] as? String ?? "")")
                        Text([Incidents.date(e.doc["time"] as? String ?? "").formatted(date: .abbreviated, time: .standard), e.doc["actor"] as? String ?? "", e.doc["details"] as? String ?? ""].filter { !$0.isEmpty }.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
                    }.textSelection(.enabled)
                }
            }.listStyle(.inset).clipShape(RoundedRectangle(cornerRadius: 8))
            Text("Search or export older entries in Hunt → Audit.").font(.caption).foregroundStyle(.secondary)
        }.padding(20).navigationTitle("Audit Log")
        .task(id: stack.anyRunning) {
            while !Task.isCancelled {
                if stack.anyRunning {
                    do {
                        entries = try await Response.search("pingfence-audit", ["size": 500, "sort": [["seq": "desc"]], "query": ["match_all": [String: Any]()]])
                        let s = try await Response.search("pingfence-state", ["size": 1, "query": ["ids": ["values": ["audit"]]]]).first?.doc
                        check = s?["details"] as? [String: Any] ?? [:]; problem = s?["message"] as? String ?? ""; checked = Incidents.date(s?["updated"] as? String ?? ""); loaded = true; error = nil
                    } catch { loaded = false; self.error = "The log could not be loaded. \(error.localizedDescription)" }
                }
                try? await Task.sleep(nanoseconds: 10_000_000_000)
            }
        }
    }
}

/// Which ATT&CK techniques have a detection rule, and which were seen.
struct CoverageView: View {
    struct Stage: Identifiable { let id: String; var techniques: [(id: String, name: String, rules: Int, seen: Int)] }
    @EnvironmentObject var stack: StackManager
    @State private var stages: [Stage] = []
    @State private var error: String?

    static func load() async throws -> [Stage] {
        @Sendable func all(_ path: String) async throws -> [[String: Any]] {
            var out: [[String: Any]] = []
            while true {
                let page = try await Response.api("\(path)&limit=500&offset=\(out.count)")["affected_items"] as? [[String: Any]] ?? []
                out += page
                if page.count < 500 { return out }
            }
        }
        async let rules = all("/rules?select=id,mitre&status=enabled"), techniques = all("/mitre/techniques?select=external_id,name,tactics,subtechnique_of,deprecated,revoked_by"), tactics = all("/mitre/tactics?select=id,name")
        let agg = try await Response.indexer("POST", "/wazuh-alerts-*/_search?ignore_unavailable=true", ["size": 0, "query": ["range": ["timestamp": ["gte": "now-90d"]]], "aggs": ["t": ["terms": ["field": "rule.mitre.id", "size": 1000]]]])
        let buckets = ((agg["aggregations"] as? [String: Any])?["t"] as? [String: Any])?["buckets"] as? [[String: Any]] ?? []
        func parent(_ t: String) -> String { String(t.prefix { $0 != "." }) }
        var count: [String: Int] = [:], seen: [String: Int] = [:]
        for r in try await rules { for t in Set((r["mitre"] as? [String] ?? []).map(parent)) { count[t, default: 0] += 1 } }
        for b in buckets { seen[parent(b["key"] as? String ?? ""), default: 0] += b["doc_count"] as? Int ?? 0 }
        let names = Dictionary(try await tactics.map { ($0["id"] as? String ?? "", $0["name"] as? String ?? "") }, uniquingKeysWith: { a, _ in a })
        var out = Dictionary(uniqueKeysWithValues: Incidents.stages.map { ($0, Stage(id: $0, techniques: [])) })
        for t in try await techniques {
            guard let id = t["external_id"] as? String, !id.contains("."), t["revoked_by"] == nil, "\(t["deprecated"] ?? 0)" != "1" else { continue }      // no longer part of ATT&CK
            for x in t["tactics"] as? [String] ?? [] { out[names[x] ?? ""]?.techniques.append((id, t["name"] as? String ?? "", count[id] ?? 0, seen[id] ?? 0)) }
        }
        return Incidents.stages.compactMap { out[$0] }.map { s in var s = s; s.techniques.sort { ($0.rules > 0 ? 0 : 1, $0.id) < ($1.rules > 0 ? 0 : 1, $1.id) }; return s }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("ATT&CK techniques with at least one active detection rule. A rule only works when a computer sends the data it needs, so this is the most you can detect, not what is certain to be found.").foregroundStyle(.secondary)
            if let e = error { Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange) }
            List {
                if stages.isEmpty, error == nil { Text(stack.managerRunning ? "Loading…" : "Start \(appName) first.").foregroundStyle(.secondary) }
                ForEach(stages) { s in
                    DisclosureGroup {
                        ForEach(s.techniques, id: \.id) { t in
                            HStack { Text(t.id).monospaced().frame(width: 60, alignment: .leading); Text(t.name); Spacer(); Text(t.rules == 0 ? "No rule" : "\(t.rules) rule\(t.rules == 1 ? "" : "s")" + (t.seen > 0 ? ", seen \(t.seen) time\(t.seen == 1 ? "" : "s")" : "")).foregroundStyle(t.rules == 0 ? .orange : .secondary) }.font(.callout).textSelection(.enabled)
                        }
                    } label: {
                        let covered = s.techniques.filter { $0.rules > 0 }.count
                        HStack {
                            Text(s.id).frame(width: 190, alignment: .leading)
                            ProgressView(value: Double(covered), total: Double(max(s.techniques.count, 1))).tint(brandGreen)
                            Text("\(covered) of \(s.techniques.count)").monospacedDigit().foregroundStyle(.secondary).frame(width: 80, alignment: .trailing)
                        }
                    }
                }
            }.listStyle(.inset).clipShape(RoundedRectangle(cornerRadius: 8))
        }.padding(20).navigationTitle("Coverage")
        .task(id: stack.managerRunning) { if stack.managerRunning { do { stages = try await Self.load(); error = nil } catch { self.error = "The rules could not be loaded. \(error.localizedDescription)" } } }
    }
}
