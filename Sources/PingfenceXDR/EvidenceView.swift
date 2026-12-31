import SwiftUI

struct EvidenceSheet: View {
    let evidence: Evidence, computer: String
    @Environment(\.dismiss) private var dismiss
    @State private var part = ""
    @State private var search = ""
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Evidence from \(computer), \(evidence.time.formatted(date: .abbreviated, time: .standard))").font(.headline)
            HStack {
                Picker("Part", selection: $part) { ForEach(evidence.parts, id: \.name) { Text($0.name).tag($0.name) } }.fixedSize()
                TextField("Show only lines with", text: $search).textFieldStyle(.roundedBorder)
                Button("Save…") { save() }
                Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
            }
            if let e = error { Text(e).foregroundStyle(.orange) }
            ScrollView([.vertical, .horizontal]) {
                Text(lines.isEmpty ? "Nothing here." : lines).font(.caption.monospaced()).textSelection(.enabled).fixedSize().padding(8)
            }.defaultScrollAnchor(.topLeading).frame(maxWidth: .infinity, maxHeight: .infinity).background(.background.secondary, in: RoundedRectangle(cornerRadius: 8))
        }.padding(16).frame(width: 960, height: 620).onAppear { part = evidence.parts.first { $0.name == "processes" }?.name ?? evidence.parts.first?.name ?? "" }
    }
    private var lines: String {
        let t = evidence.parts.first { $0.name == part }?.text ?? ""
        return search.isEmpty ? t : t.split(separator: "\n").filter { $0.localizedCaseInsensitiveContains(search) }.joined(separator: "\n")
    }
    private func save() {
        let p = NSSavePanel(); p.nameFieldStringValue = "evidence-\(computer).txt"; p.allowedContentTypes = [.plainText]
        guard p.runModal() == .OK, let u = p.url else { return }
        Task {
            do {
                try evidence.parts.map { "===== \($0.name) =====\n\($0.text)" }.joined(separator: "\n\n").write(to: u, atomically: true, encoding: .utf8)
                try await Audit.write("export", computer, "evidence \(evidence.id)")
            } catch { self.error = error.localizedDescription }
        }
    }
}

/// One action on many computers.
struct BulkView: View {
    let agents: [AgentInfo]
    @Environment(\.dismiss) private var dismiss
    @State private var action = "block-address"
    @State private var target = ""
    @State private var picked: Set<String> = []
    @State private var results: [String: String] = [:]
    @State private var running = false
    @State private var confirm = false
    private static let actions = [("block-address", "Block an address", "IPv4 address"), ("unblock-address", "Unblock an address", "IPv4 address"), ("disable-user", "Lock an account", "User name"),
                                  ("enable-user", "Unlock an account", "User name"), ("collect", "Collect evidence", ""), ("rescan", "Scan again", ""), ("isolate", "Isolate", ""), ("release", "Release from isolation", "")]
    private var chosen: (String, String, String) { Self.actions.first { $0.0 == action }! }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Run on several computers").font(.headline)
            HStack {
                Picker("Action", selection: $action) { ForEach(Self.actions, id: \.0) { Text($0.1).tag($0.0) } }.fixedSize().disabled(running).onChange(of: action) { results = [:] }
                if !chosen.2.isEmpty { TextField(chosen.2, text: $target).textFieldStyle(.roundedBorder) }
            }
            List {
                ForEach(agents) { a in
                    HStack {
                        Toggle(a.name, isOn: Binding(get: { picked.contains(a.id) }, set: { if $0 { picked.insert(a.id) } else { picked.remove(a.id) } })).disabled(!a.status.hasPrefix("Active") || running)
                        Spacer(); Text(results[a.id] ?? (a.status.hasPrefix("Active") ? "" : "Offline")).foregroundStyle(.secondary)
                    }
                }
            }.clipShape(RoundedRectangle(cornerRadius: 8))
            HStack {
                Button("Select All") { picked = Set(agents.filter { $0.status.hasPrefix("Active") }.map(\.id)) }.disabled(running)
                Spacer()
                Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Run…") { confirm = true }.buttonStyle(.borderedProminent).tint(brandGreen).disabled(!valid || running || picked.isEmpty || (!chosen.2.isEmpty && target.trimmingCharacters(in: .whitespaces).isEmpty))
            }
        }.padding(16).frame(width: 620, height: 460)
        .alert("\(chosen.1) on \(picked.count) computer\(picked.count == 1 ? "" : "s")?", isPresented: $confirm) {
            Button("Run", role: .destructive) { Task { await run() } }
            Button("Cancel", role: .cancel) {}
        } message: { Text(agents.filter { picked.contains($0.id) }.map(\.name).joined(separator: ", ") + (action == "isolate" ? "\n\nThese computers lose all network access except to the \(appName) server. That can include this Mac." : "")) }
    }
    private var valid: Bool {
        guard action.hasSuffix("block-address") else { return true }
        let p = target.trimmingCharacters(in: .whitespaces).split(separator: ".", omittingEmptySubsequences: false)
        return p.count == 4 && p.allSatisfy { !$0.isEmpty && $0.allSatisfy { ("0"..."9").contains($0) } && (Int($0) ?? 256) < 256 }
    }
    private func run() async {
        running = true; defer { running = false }
        let t = chosen.2.isEmpty ? "" : target.trimmingCharacters(in: .whitespaces), action = action
        do { try await Audit.write("response-\(action)", agents.filter { picked.contains($0.id) }.map(\.name).joined(separator: ", "), t) } catch { for i in picked { results[i] = "Not started. \(error.localizedDescription)" }; return }
        await withTaskGroup(of: (String, String).self) { g in
            for a in agents where picked.contains(a.id) {
                results[a.id] = "Running…"
                g.addTask {
                    let id = UUID().uuidString.lowercased()
                    do {
                        try await Response.run(id, action, target: t, agent: a)
                        for _ in 0..<60 {
                            try await Task.sleep(nanoseconds: 2_000_000_000)
                            if let r = try? await Response.log(agent: a.id).first(where: { $0.request == id && $0.isFinal }) { return (a.id, r.status == "fixed" ? "Done" : "Failed: \(r.message)") }
                        }
                        return (a.id, "No answer yet. See the Fix Log.")
                    } catch { return (a.id, "Not started. \(error.localizedDescription)") }
                }
            }
            for await r in g { results[r.0] = r.1 }
        }
    }
}

/// Devices near a monitored computer that have no agent themselves.
struct DevicesView: View {
    struct Device: Identifiable { let mac: String, ip: String, seenBy: String; var name = "", known = false; var id: String { mac } }
    @EnvironmentObject var stack: StackManager
    @StateObject private var m = ResponseModel()
    @State private var devices: [Device] = []
    @State private var known: [String: String] = [:]
    @State private var error: String?
    @State private var naming: Device?
    @State private var name = ""

    /// Lines such as "? (192.168.1.1) at a4:5e:60:1:2:3 on en0" or "192.168.1.1 dev eth0 lladdr a4:5e:60:01:02:03 REACHABLE".
    static func parse(_ text: String) -> [(ip: String, mac: String)] {
        text.split(separator: "\n").compactMap { l in
            let s = String(l)
            guard let i = s.range(of: #"\b\d{1,3}(\.\d{1,3}){3}\b"#, options: .regularExpression), let r = s.range(of: #"\b[0-9a-fA-F]{1,2}(:[0-9a-fA-F]{1,2}){5}\b"#, options: .regularExpression) else { return nil }
            let ip = String(s[i]), mac = s[r].split(separator: ":").map { $0.count == 1 ? "0\($0)" : String($0) }.joined(separator: ":").lowercased()
            // Not devices: broadcast, multicast and empty entries.
            guard let first = Int(mac.prefix(2), radix: 16), first & 1 == 0, mac != "00:00:00:00:00:00", !ip.hasSuffix(".255"), !(224...255).contains(Int(ip.split(separator: ".")[0]) ?? 0) else { return nil }
            return (ip, mac)
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Asks a monitored computer which devices it recently talked to on its own network, and lists those without an agent. It does not scan the network, so a quiet device can be missing.").foregroundStyle(.secondary)
            HStack {
                Picker("Computer", selection: $m.agentID) { ForEach(m.agents) { Text($0.name).tag($0.id) } }.frame(maxWidth: 380)
                Button(m.isPending("neighbours", "") ? "Looking…" : "Look for Devices") { Task { await m.fix("neighbours", "") } }.disabled(!m.online || !m.ready || m.isPending("neighbours", ""))
                if m.loaded, !m.current { Text("Update the fix script on this computer first. See Respond.").foregroundStyle(.orange) }
            }
            if let e = error ?? m.error { Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange) }
            List {
                if devices.isEmpty { Text(m.loaded ? "No devices found yet." : stack.managerRunning ? "Loading…" : "Start \(appName) first.").foregroundStyle(.secondary) }
                ForEach(devices) { d in
                    HStack {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(d.name.isEmpty ? d.ip : d.name).fontWeight(.medium)
                            Text("\(d.name.isEmpty ? "" : d.ip + " · ")\(d.mac) · seen by \(d.seenBy)" + ((Int(d.mac.prefix(2), radix: 16) ?? 0) & 2 != 0 ? " · hides its real hardware address" : "")).font(.caption).foregroundStyle(.secondary)
                        }.textSelection(.enabled)
                        Spacer()
                        Text(d.known ? "Known" : "Unknown").foregroundStyle(d.known ? Color.secondary : .orange)
                        Button(d.known ? "Rename…" : "I Know This…") { name = d.name; naming = d }
                    }
                }
            }.listStyle(.inset).clipShape(RoundedRectangle(cornerRadius: 8))
        }.padding(20).navigationTitle("Devices")
        .task(id: stack.managerRunning) {
            guard stack.managerRunning else { return }
            await m.load(stack); await load()
            while !Task.isCancelled { try? await Task.sleep(nanoseconds: 4_000_000_000); let busy = !m.pending.isEmpty; await m.poll(); if busy { await load() } }
        }
        .onChange(of: m.agentID) { Task { await m.refreshFindings() } }
        .alert("What is this device?", isPresented: Binding(get: { naming != nil }, set: { if !$0 { naming = nil } }), presenting: naming) { d in
            TextField("For example Living room TV", text: $name)
            Button("Save") { let n = name.trimmingCharacters(in: .whitespaces); Task { await save(d.mac, n.isEmpty ? d.ip : n) } }
            Button("Cancel", role: .cancel) {}
        }
    }
    private func load() async {
        do {
            known = try await EngineState.details("devices") as? [String: String] ?? [:]
            let own = Set(try await Response.search("wazuh-states-inventory-interfaces-*", ["size": 5000, "query": ["exists": ["field": "host.mac"]], "_source": ["host.mac"]]).compactMap { (($0.doc["host"] as? [String: Any])?["mac"] as? String)?.lowercased() })
            var out: [String: Device] = [:]
            for a in m.agents { for e in try await Response.evidence(agent: a.id) { for x in Self.parse(e.parts.first { $0.name == "neighbours" }?.text ?? "") where !own.contains(x.mac) && out[x.mac] == nil {
                out[x.mac] = Device(mac: x.mac, ip: x.ip, seenBy: a.name, name: known[x.mac] ?? "", known: known[x.mac] != nil)
            } } }
            devices = out.values.sorted { $0.known != $1.known ? $1.known : $0.ip.compare($1.ip, options: .numeric) == .orderedAscending }; error = nil
        } catch { self.error = "The devices could not be loaded. \(error.localizedDescription)" }
    }
    private func save(_ mac: String, _ name: String) async {
        do { try await Audit.write("device-known", mac, name); var k = try await EngineState.details("devices"); k[mac] = name; try await EngineState.save("devices", k); await load() } catch { self.error = "Not saved. \(error.localizedDescription)" }
    }
}
