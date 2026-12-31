import SwiftUI

@MainActor
final class IncidentsModel: ObservableObject {
    @Published var all: [Incident] = []
    @Published var selected: Incident?
    @Published var error: String?
    @Published var loaded = false
    @Published var showClosed = false
    @Published var agents: [AgentInfo] = []
    @Published var risk: [(id: String, doc: [String: Any])] = []
    @Published var sent: [String: String] = [:]      // action + target -> what happened

    func load() async {
        do {
            let r = try await Incidents.list(closed: showClosed)
            all = r.incidents; loaded = true
            error = r.unreadable == 0 ? nil : "\(r.unreadable) incidents could not be read. An app update may be needed."
            risk = try await Response.search("pingfence-risk", ["size": 12, "sort": [["score": "desc"]], "query": ["range": ["score": ["gte": 1]]]])
            if let s = selected { let fresh = try await Incidents.load(s.id); if selected?.id == fresh.id { selected = fresh } }
        } catch { loaded = false; self.error = "The incidents could not be loaded. \(error.localizedDescription)" }
    }
    func open(_ id: String?) async {
        guard let id else { selected = nil; return }
        do { selected = try await Incidents.load(id) } catch { selected = nil; self.error = error.localizedDescription }
    }
    /// The audit entry comes first: without it, nothing is changed.
    func change(_ field: String, _ value: String) async {
        guard let i = selected else { return }
        do {
            try await Audit.write("incident-\(field)", i.id, value)
            try await Incidents.update(i.id, [field: value])
            await load()
        } catch { self.error = "Not saved. \(error.localizedDescription)" }
    }
    @Published var saving = false
    func note(_ text: String, on id: String) async -> Bool {
        guard !saving else { return false }
        saving = true; defer { saving = false }
        do { try await Audit.write("incident-note", id); try await Incidents.addNote(id, text); await load(); return true }
        catch { self.error = "Not saved. \(error.localizedDescription)"; return false }
    }
    func respond(_ action: String, _ target: String, on host: String) async {
        let key = action + host + target
        guard let agent = agents.first(where: { $0.name == host }) else { error = "\(host) is not connected to this server."; return }
        sent[key] = "Sending…"
        do {
            try await Audit.write("response-\(action)", host, "\(target) for \(selected?.id ?? "")")
            let id = UUID().uuidString.lowercased()
            try await Response.run(id, action, target: target, agent: agent)
            for _ in 0..<40 {
                try await Task.sleep(nanoseconds: 2_000_000_000)
                if let r = try await Response.log(agent: agent.id).first(where: { $0.request == id && $0.isFinal }) { sent[key] = r.status == "fixed" ? "Done" : "Failed: \(r.message)"; return }
            }
            sent[key] = "No answer yet. See Respond → Fix Log"
        } catch { sent[key] = "Not started. \(error.localizedDescription)" }      // stays next to the button, the line above is cleared by the next refresh
    }
}

struct IncidentsView: View {
    @EnvironmentObject var stack: StackManager
    @StateObject private var m = IncidentsModel()
    @State private var picked: String?
    @State private var search = ""
    @State private var notes: [String: String] = [:]      // one draft for each incident
    @State private var ask: Question?
    @State private var summary: [String: String] = [:]
    @State private var writing = false
    @State private var summaryError: String?
    struct Question { let title: String, text: String, button: String; let run: () async -> Void }

    var body: some View {
        HSplitView {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    TextField("Search", text: $search).textFieldStyle(.roundedBorder)
                    Toggle("Closed", isOn: $m.showClosed).toggleStyle(.checkbox)
                }
                if let e = m.error { Label(e, systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(.orange).textSelection(.enabled) }
                List(selection: $picked) {
                    if shown.isEmpty { Text(emptyText).foregroundStyle(.secondary) }
                    ForEach(shown) { i in row(i).tag(i.id) }
                    if !m.risk.isEmpty {
                        Section("Highest risk") {
                            ForEach(m.risk, id: \.id) { r in
                                HStack {
                                    Label(r.doc["name"] as? String ?? "", systemImage: r.doc["type"] as? String == "user" ? "person" : "desktopcomputer").lineLimit(1); Spacer()
                                    Text("\(r.doc["score"] as? Int ?? 0)").monospacedDigit().foregroundStyle(.secondary)
                                }.help("Adds up recent incidents. It halves every 3 days without new ones.").selectionDisabled()
                            }
                        }
                    }
                }.listStyle(.inset).clipShape(RoundedRectangle(cornerRadius: 8))
            }.padding(12).frame(minWidth: 270, idealWidth: 330, maxWidth: 440)
            Group {
                if let i = m.selected { detail(i) }
                else { Text(m.loaded && !shown.isEmpty ? "Choose an incident." : "").foregroundStyle(.secondary) }
            }.frame(minWidth: 480, maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationTitle("Incidents")
        .task(id: stack.anyRunning) {
            while !Task.isCancelled {
                if stack.anyRunning { await m.load(); if let a = await stack.agentList() { m.agents = a } }
                if picked == nil, let first = shown.first { picked = first.id }
                try? await Task.sleep(nanoseconds: 10_000_000_000)
            }
        }
        .onChange(of: picked) { Task { await m.open(picked) } }
        .onChange(of: m.showClosed) { Task { await m.load() } }
        .alert(ask?.title ?? "", isPresented: Binding(get: { ask != nil }, set: { if !$0 { ask = nil } }), presenting: ask) { q in
            Button(q.button, role: .destructive) { Task { await q.run() } }
            Button("Cancel", role: .cancel) {}
        } message: { Text($0.text) }
    }

    private var shown: [Incident] {
        m.all.filter { search.isEmpty || ([$0.id, $0.title, $0.owner] + $0.hosts + $0.users + $0.techniques).joined(separator: " ").localizedCaseInsensitiveContains(search) }
    }
    private var emptyText: String {
        if !stack.anyRunning { return "Start \(appName) to see incidents." }
        if !m.loaded { return m.error == nil ? "Loading…" : "Not loaded. Trying again shortly." }
        return search.isEmpty ? "No open incidents. The engine keeps watching." : "Nothing matches."
    }

    private func row(_ i: Incident) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text("\(i.score)").font(.callout.weight(.bold).monospacedDigit()).foregroundStyle(color(i.severity)).frame(width: 34)
            VStack(alignment: .leading, spacing: 2) {
                Text(i.title).fontWeight(.medium).lineLimit(2)
                Text("\(i.hosts.joined(separator: ", ")) · \(i.alerts) alert\(i.alerts == 1 ? "" : "s")").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                Text(Incidents.date(i.last).formatted(date: .abbreviated, time: .shortened) + " · " + name(Incidents.statuses, i.status)).font(.caption).foregroundStyle(.secondary)
            }
        }.padding(.vertical, 3)
    }

    private func detail(_ i: Incident) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(alignment: .firstTextBaseline) {
                        Text(i.title).font(.title2.bold()).textSelection(.enabled)
                        Spacer()
                        Text("\(i.severity) \(i.score)").font(.headline).foregroundStyle(color(i.severity))
                    }
                    Text("\(i.id) · \(Incidents.date(i.first).formatted(date: .abbreviated, time: .shortened)) to \(Incidents.date(i.last).formatted(date: .abbreviated, time: .shortened)) · \(i.alerts) alert\(i.alerts == 1 ? "" : "s")")
                        .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    HStack {
                        Picker("Status", selection: field("status", i.status)) { ForEach(Incidents.statuses, id: \.0) { Text($0.1).tag($0.0) } }.fixedSize()
                        Picker("Verdict", selection: field("verdict", i.verdict)) { ForEach(Incidents.verdicts, id: \.0) { Text($0.1).tag($0.0) } }.fixedSize()
                        Spacer(); Button("Export…") { export(i) }
                    }
                    HStack {
                        if i.owner.isEmpty { Button("Assign to Me") { Task { await m.change("owner", NSUserName()) } } } else { Text("Owner: \(i.owner)").foregroundStyle(.secondary) }
                    }
                }
                if Assistant.available {
                    section("Summary") {
                        if let s = summary[i.id] { Text(s).textSelection(.enabled); Text("Written by the AI on this Mac. Nothing left your computer. Check it against the timeline below.").font(.caption).foregroundStyle(.secondary) }
                        else { Button(writing ? "Writing…" : "Summarize") { Task { writing = true; do { summary[i.id] = try await Assistant.summary(i); summaryError = nil } catch { summaryError = "No summary could be written. \(error.localizedDescription)" }; writing = false } }.disabled(writing); if let e = summaryError { Text(e).font(.caption).foregroundStyle(.secondary) } }
                    }
                }
                section("Why this is an incident") {
                    ForEach(i.reasons, id: \.self) { r in
                        HStack(alignment: .firstTextBaseline) { Text("+\(Int(r.points.rounded()))").monospacedDigit().foregroundStyle(.secondary).frame(width: 36, alignment: .trailing); Text(r.text) }
                    }
                }
                if !i.tactics.isEmpty {
                    section("Attack stages") {
                        Text(Incidents.stages.filter(i.tactics.contains).joined(separator: "  →  ")).fontWeight(.medium)
                        Text("ATT&CK: " + i.techniques.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
                if let edges = i.edges, !edges.isEmpty { section("What was involved") { AttackGraph(edges: edges) } }
                section("Respond") {
                    ForEach(i.hosts, id: \.self) { h in
                        action("Isolate", "isolate", "", h, label: h, confirm: "\(h) loses all network access except to the \(appName) server, until you release it on the Respond page or it restarts."
                               + (h == ProcessInfo.processInfo.hostName ? " This is the Mac you are using." : ""))
                    }
                    ForEach(i.hosts, id: \.self) { h in action("Collect Evidence", "collect", "", h, label: "Evidence from \(h)", confirm: "Reads programs, connections, logins and recent files. Nothing is changed. The result is under Respond → Evidence.") }
                    ForEach((i.edges ?? []).filter { $0.type == "user" && !["root", "system"].contains($0.value) }.prefix(10), id: \.self) { e in
                        action("Lock", "disable-user", e.value, e.host, label: "Account \(e.value) on \(e.host)", confirm: "\(e.value) is signed out of \(e.host) and cannot log in until you unlock the account under Respond → Fix Log. This works for local accounts only.")
                    }
                    ForEach(addresses(i), id: \.self) { e in action("Block", "block-address", e.value, e.host, label: "\(e.value) on \(e.host)", confirm: "Block all traffic between \(e.host) and \(e.value)?") }
                }
                section("Timeline") {
                    ForEach(i.timeline ?? []) { e in
                        HStack(alignment: .top, spacing: 10) {
                            Text(Incidents.date(e.time).formatted(date: .abbreviated, time: .standard)).font(.caption.monospacedDigit()).foregroundStyle(.secondary).frame(width: 140, alignment: .leading)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(e.title + (e.count > 1 ? " (\(e.count) times)" : "")).fontWeight(e.level >= 10 ? .semibold : .regular)
                                Text(([e.host, "level \(e.level)", "rule \(e.rule)"] + e.techniques).joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
                                if !e.detail.isEmpty { Text(e.detail).font(.caption).foregroundStyle(.secondary).lineLimit(2) }
                            }.textSelection(.enabled)
                        }
                    }
                }
                section("Notes") {
                    ForEach(i.notes ?? [], id: \.self) { n in
                        VStack(alignment: .leading, spacing: 1) { Text(n.text).textSelection(.enabled); Text("\(n.author), \(Incidents.date(n.time).formatted(date: .abbreviated, time: .shortened))").font(.caption).foregroundStyle(.secondary) }
                    }
                    HStack {
                        TextField("Add a note", text: Binding(get: { notes[i.id] ?? "" }, set: { notes[i.id] = $0 })).textFieldStyle(.roundedBorder)
                        Button("Add") { let t = notes[i.id] ?? ""; Task { if await m.note(t, on: i.id) { notes[i.id] = nil } } }.disabled(m.saving || (notes[i.id] ?? "").trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                }
            }.padding(20).frame(maxWidth: 900, alignment: .leading)
        }.id(i.id)
    }

    private func export(_ i: Incident) {
        let p = NSSavePanel(); p.nameFieldStringValue = "\(i.id).html"; p.allowedContentTypes = [.html]
        guard p.runModal() == .OK, let url = p.url else { return }
        Task { do { try Reports.incident(i, summary: summary[i.id]).write(to: url, atomically: true, encoding: .utf8); try await Audit.write("export", i.id, "incident report") } catch { m.error = "Not exported. \(error.localizedDescription)" } }
    }
    /// Public addresses only: blocking a local one could cut off a printer or router.
    private func addresses(_ i: Incident) -> [Incident.Edge] {
        (i.edges ?? []).filter { e in
            guard e.type == "address" else { return false }
            return e.value.range(of: #"^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)"#, options: .regularExpression) == nil && !e.value.contains(":")
        }.prefix(20).map { $0 }
    }
    private func field(_ f: String, _ value: String) -> Binding<String> { Binding(get: { value }, set: { v in if v != value { Task { await m.change(f, v) } } }) }
    private func name(_ list: [(String, String)], _ k: String) -> String { list.first { $0.0 == k }?.1 ?? k }
    private func section<C: View>(_ title: String, @ViewBuilder _ content: () -> C) -> some View { VStack(alignment: .leading, spacing: 7) { Text(title).font(.headline); content() } }
    private func action(_ button: String, _ action: String, _ target: String, _ host: String, label: String, confirm: String) -> some View {
        HStack {
            Text(label).textSelection(.enabled); Spacer()
            if let s = m.sent[action + host + target] { Text(s).font(.caption).foregroundStyle(.secondary) }
            Button(button + "…") { ask = Question(title: "\(button) \(target.isEmpty ? host : target)?", text: confirm, button: button) { await m.respond(action, target, on: host) } }
                .disabled(!m.agents.contains { $0.name == host && $0.status.hasPrefix("Active") } || m.sent[action + host + target] == "Sending…")
        }
    }
    private func color(_ s: String) -> Color { ["Critical": .red, "High": .orange, "Medium": .yellow][s] ?? .secondary }
}

/// Computers on the left, everything they share on the right. Lines show which computer touched what.
struct AttackGraph: View {
    let edges: [Incident.Edge]
    private struct Item: Hashable { let type: String, value: String }
    private static let icons = ["user": "person", "address": "network", "file": "doc", "hash": "number", "process": "gearshape", "domain": "globe"]

    var body: some View {
        let hosts = Array(Set(edges.map(\.host))).sorted()
        // Things seen on several computers come first: they connect the story.
        let reach = Dictionary(grouping: edges) { Item(type: $0.type, value: $0.value) }
        let items = Array(reach.keys.sorted { (-Set(reach[$0]!.map(\.host)).count, -reach[$0]!.reduce(0) { $0 + $1.events }, $0.value) < (-Set(reach[$1]!.map(\.host)).count, -reach[$1]!.reduce(0) { $0 + $1.events }, $1.value) }.prefix(12))
        let row: CGFloat = 26, height = row * CGFloat(max(hosts.count, items.count))
        func y(_ i: Int, _ n: Int) -> CGFloat { height / CGFloat(n) * (CGFloat(i) + 0.5) }
        return VStack(alignment: .leading, spacing: 4) {
            GeometryReader { g in
                let left: CGFloat = 200, right = max(g.size.width * 0.45, left + 60)
                Canvas { c, _ in
                    for e in edges {
                        guard let a = hosts.firstIndex(of: e.host), let b = items.firstIndex(of: Item(type: e.type, value: e.value)) else { continue }
                        var p = Path(); let s = CGPoint(x: left, y: y(a, hosts.count)), t = CGPoint(x: right - 6, y: y(b, items.count)), mid = (s.x + t.x) / 2
                        p.move(to: s); p.addCurve(to: t, control1: CGPoint(x: mid, y: s.y), control2: CGPoint(x: mid, y: t.y))
                        c.stroke(p, with: .color(.secondary.opacity(0.6)), lineWidth: 1 + min(log2(CGFloat(e.events) + 1) / 2, 3))
                    }
                }
                ForEach(Array(hosts.enumerated()), id: \.1) { i, h in
                    Label(h, systemImage: "desktopcomputer").lineLimit(1).frame(width: left - 8, alignment: .leading).position(x: (left - 8) / 2, y: y(i, hosts.count))
                }
                ForEach(Array(items.enumerated()), id: \.1) { i, e in
                    let w = max(g.size.width - right, 60)
                    Label(e.value, systemImage: Self.icons[e.type] ?? "circle").lineLimit(1).truncationMode(.middle).help(e.value).frame(width: w, alignment: .leading).position(x: right + w / 2, y: y(i, items.count))
                }
            }.frame(height: height)
            if reach.count > items.count { Text("\(reach.count - items.count) more in the timeline").font(.caption).foregroundStyle(.secondary) }
        }
    }
}
