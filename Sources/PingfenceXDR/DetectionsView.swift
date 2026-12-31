import SwiftUI
import UniformTypeIdentifiers

/// Searches that run by themselves and raise an alert. Written here, or imported as Sigma rules.
struct DetectionsView: View {
    struct Rule: Identifiable { var id = UUID().uuidString.lowercased(), doc: [String: Any] = ["severity": "medium", "on": true, "threshold": 1, "minutes": 60]
        func s(_ k: String) -> String { doc[k] as? String ?? "" }
        var on: Bool { doc["on"] as? Bool ?? false } }
    @EnvironmentObject var stack: StackManager
    @State private var rules: [Rule] = []
    @State private var error: String?
    @State private var message: String?
    @State private var loaded = false
    @State private var editing: Rule?
    @State private var removing: Rule?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("\(appName) comes with thousands of rules. Add your own searches here. They run every 30 seconds over new alerts.").foregroundStyle(.secondary)
            HStack {
                Button("New…") { editing = Rule() }.buttonStyle(.borderedProminent).tint(brandGreen)
                Button("Import Sigma or JSON…") { importFiles() }
                Button("Export All…") { export() }.disabled(rules.isEmpty)
            }.disabled(!loaded)
            if let e = error { Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).textSelection(.enabled) }
            if let m = message { Text(m).foregroundStyle(.secondary).textSelection(.enabled) }
            List {
                if rules.isEmpty { Text(loaded ? "No detections of your own yet." : stack.anyRunning ? "Loading…" : "Start \(appName) first.").foregroundStyle(.secondary) }
                ForEach(rules) { r in
                    HStack(alignment: .top) {
                        Toggle("", isOn: Binding(get: { r.on }, set: { v in save(r, ["on": v], "detection-\(v ? "on" : "off")") })).toggleStyle(.switch).labelsHidden().controlSize(.small)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(r.s("name").isEmpty ? (r.s("error").isEmpty ? "Sigma rule, checking…" : "Sigma rule") : r.s("name")).fontWeight(.medium)
                            if !r.s("error").isEmpty { Text("Not running: \(r.s("error"))").font(.caption).foregroundStyle(.red) }
                            Text(([r.s("severity").capitalized, "\(r.doc["threshold"] ?? 1) or more in \(r.doc["minutes"] ?? 60) minutes"] + (r.doc["techniques"] as? [String] ?? [])).joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
                            Text(r.s("query")).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(2)
                        }.textSelection(.enabled)
                        Spacer()
                        Button("Edit…") { editing = r }
                        Button("Remove…") { removing = r }
                    }.padding(.vertical, 3)
                }
            }.listStyle(.inset).clipShape(RoundedRectangle(cornerRadius: 8))
        }.padding(20).navigationTitle("Detections")
        .task(id: stack.anyRunning) { while !Task.isCancelled { if stack.anyRunning { await load() }; try? await Task.sleep(nanoseconds: 5_000_000_000) } }
        .sheet(item: $editing) { r in DetectionEditor(rule: r) { doc in save(r, doc, "detection-save") } }
        .alert("Remove “\(removing?.s("name") ?? "")”?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), presenting: removing) { r in
            Button("Remove", role: .destructive) { act { try await Audit.write("detection-remove", r.s("name"), r.s("query")); try await Response.indexer("DELETE", "/pingfence-detections/_doc/\(r.id)?refresh=true"); return nil } }
            Button("Cancel", role: .cancel) {}
        } message: { _ in Text("Alerts it already raised are kept.") }
    }
    private func act(_ work: @escaping () async throws -> String?) { Task { do { message = try await work(); error = nil } catch { self.error = "Not saved. \(error.localizedDescription)" }; await load() } }
    private func load() async {
        do { rules = try await Response.search("pingfence-detections", ["size": 1000, "query": ["match_all": [String: Any]()]]).map { Rule(id: $0.id, doc: $0.doc) }.sorted { $0.s("name").localizedCaseInsensitiveCompare($1.s("name")) == .orderedAscending }; loaded = true }
        catch { loaded = false; self.error = "The detections could not be loaded. \(error.localizedDescription)" }
    }
    private func save(_ r: Rule, _ change: [String: Any], _ what: String) {
        let doc = r.doc.merging(change) { $1 }.merging(["updated": Audit.now()]) { $1 }
        act { try await Audit.write(what, doc["name"] as? String ?? "Sigma rule", doc["query"] as? String ?? ""); try await Response.indexer("PUT", "/pingfence-detections/_doc/\(r.id)?refresh=true", doc); return nil }
    }
    private func importFiles() {
        let p = NSOpenPanel(); p.allowsMultipleSelection = true; p.allowedContentTypes = [.yaml, .json, UTType(filenameExtension: "yml") ?? .yaml]
        guard p.runModal() == .OK else { return }
        let urls = p.urls
        act {
            var new: [(String, [String: Any])] = []
            for u in urls {
                let d = try Data(contentsOf: u)
                if u.pathExtension.lowercased() == "json" {
                    guard let list = try? JSONSerialization.jsonObject(with: d) as? [[String: Any]] else { throw Response.Failure(text: "\(u.lastPathComponent) is not an export from this page.") }
                    for x in list { new.append((x["id"] as? String ?? UUID().uuidString.lowercased(), x.filter { ["name", "query", "sigma", "severity", "techniques", "about", "on", "threshold", "minutes"].contains($0.key) })) }
                } else { new.append((UUID().uuidString.lowercased(), ["sigma": String(decoding: d, as: UTF8.self), "name": "", "query": "", "on": true, "threshold": 1, "minutes": 60, "severity": "medium"])) }
            }
            try await Audit.write("detection-import", urls.map(\.lastPathComponent).joined(separator: ", "), "\(new.count) rules")
            for (id, doc) in new {
                guard let safe = id.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-_"))) else { continue }
                try await Response.indexer("PUT", "/pingfence-detections/_doc/\(safe)?refresh=true", doc.merging(["updated": Audit.now(), "error": ""]) { $1 })
            }
            return "\(new.count) imported. Sigma rules are translated within a minute. One that cannot be translated exactly shows why and does not run."
        }
    }
    private func export() {
        let p = NSSavePanel(); p.nameFieldStringValue = "pingfence-detections.json"; p.allowedContentTypes = [.json]
        guard p.runModal() == .OK, let u = p.url else { return }
        do { try JSONSerialization.data(withJSONObject: rules.map { r in r.doc.filter { !["error", "updated"].contains($0.key) }.merging(["id": r.id]) { $1 } }, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]).write(to: u) } catch { self.error = error.localizedDescription }
    }
}

struct DetectionEditor: View {
    let rule: DetectionsView.Rule, save: ([String: Any]) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var query = ""
    @State private var severity = "medium"
    @State private var techniques = ""
    @State private var about = ""
    @State private var threshold = 1
    @State private var minutes = 60
    @State private var test: String?

    var body: some View {
        Form {
            TextField("Name", text: $name)
            TextField("Search", text: $query, axis: .vertical).font(.body.monospaced()).lineLimit(2...6)
            Text(verbatim: "Same words as on the Hunt page, for example user:root AND process:*curl*").font(.caption).foregroundStyle(.secondary)
            Picker("Severity", selection: $severity) { ForEach(["low", "medium", "high", "critical"], id: \.self) { Text($0.capitalized).tag($0) } }
            Stepper("Alert after \(threshold) match\(threshold == 1 ? "" : "es") on one computer", value: $threshold, in: 1...100)
            Picker("Within", selection: $minutes) { Text("5 minutes").tag(5); Text("1 hour").tag(60); Text("1 day").tag(1440); Text("7 days").tag(10080) }
            TextField("ATT&CK techniques", text: $techniques, prompt: Text("T1059, T1105"))
            TextField("Description", text: $about)
            HStack {
                Button("Test on the Last 30 Days") { Task { await run() } }.disabled(query.isEmpty)
                if let t = test { Text(t).foregroundStyle(.secondary) }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save") {
                    save(["name": name, "query": translated, "sigma": "", "severity": severity, "techniques": ids, "about": about, "threshold": threshold, "minutes": minutes, "error": ""]); dismiss()
                }.buttonStyle(.borderedProminent).tint(brandGreen).disabled(name.trimmingCharacters(in: .whitespaces).isEmpty || translated.isEmpty)
            }
        }.formStyle(.grouped).frame(width: 640, height: 520).onAppear {
            name = rule.s("name"); query = rule.s("query"); severity = rule.s("severity").isEmpty ? "medium" : rule.s("severity"); about = rule.s("about")
            techniques = (rule.doc["techniques"] as? [String] ?? []).joined(separator: ", "); threshold = rule.doc["threshold"] as? Int ?? 1; minutes = rule.doc["minutes"] as? Int ?? 60
        }
    }
    private var translated: String { Hunt.translate(query, for: Hunt.sources[0]) ?? "" }
    private var ids: [String] { techniques.uppercased().split { ", ;".contains($0) }.map(String.init).filter { $0.range(of: #"^T\d{4}(\.\d{3})?$"#, options: .regularExpression) != nil } }
    private func run() async {
        guard !translated.isEmpty else { test = "This search uses a field that alerts do not have."; return }
        do {
            var b = Hunt.body(translated, Hunt.sources[0], days: 30, size: 0); b["sort"] = nil
            let r = try Response.complete(try await Response.indexer("POST", "/wazuh-alerts-*/_search?ignore_unavailable=true", b))
            test = "\(((r["hits"] as? [String: Any])?["total"] as? [String: Any])?["value"] ?? 0) alerts match"
        } catch { test = "The search is not valid. Check quotes and brackets." }
    }
}
