import SwiftUI
import UniformTypeIdentifiers

enum Reports {
    struct Standard: Identifiable, Hashable { let id: String, name: String, rule: String? }      // id: key in the settings checks; rule: field in alerts
    // The alert rules still use the numbers of PCI DSS 3.2.1, which mean something else in 4.0, so they are left out there.
    static let standards = [Standard(id: "pci_dss_v4.0", name: "PCI DSS 4.0", rule: nil), Standard(id: "hipaa", name: "HIPAA", rule: "hipaa"), Standard(id: "iso_27001-2013", name: "ISO 27001:2013", rule: nil),
                            Standard(id: "soc_2", name: "SOC 2", rule: "tsc"), Standard(id: "nist_sp_800-53", name: "NIST SP 800-53", rule: "nist_800_53"), Standard(id: "cmmc_v2.0", name: "CMMC 2.0", rule: nil)]
    struct Requirement: Identifiable { let id: String; var passed = 0, failed: [(computer: String, title: String)] = [], alerts = 0 }

    static func escape(_ s: String) -> String { s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;").replacingOccurrences(of: "\"", with: "&quot;") }
    static func page(_ title: String, _ body: String) -> String {
        """
        <!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>\(escape(title))</title><style>
        body{font:14px/1.5 -apple-system,Helvetica,Arial,sans-serif;max-width:900px;margin:40px auto;padding:0 20px;color:#1a1a1a;background:#fff}h1{font-size:24px}h2{font-size:17px;margin-top:28px}
        table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}h1{overflow-wrap:anywhere}th{font-weight:600}.n{color:#666}.bad{color:#b00020}
        @media print{tr{break-inside:avoid}}</style></head><body><h1>\(escape(title))</h1><p class="n">Made by \(appName) on \(Date().formatted(date: .long, time: .shortened))</p>\(body)</body></html>
        """
    }
    static func table(_ head: [String], _ rows: [[String]]) -> String {
        "<table><tr>" + head.map { "<th>\(escape($0))</th>" }.joined() + "</tr>" + rows.map { "<tr>" + $0.map { "<td>\(escape($0))</td>" }.joined() + "</tr>" }.joined() + "</table>"
    }

    static func requirements(_ s: Standard, agents: [AgentInfo], days: Int) async throws -> [Requirement] {
        var out: [String: Requirement] = [:]
        for a in agents {
            for p in try await Response.api("/sca/\(a.id)?limit=100")["affected_items"] as? [[String: Any]] ?? [] {
                guard let policy = p["policy_id"] as? String else { continue }
                var offset = 0
                while true {
                    let checks = try await Response.api("/sca/\(a.id)/checks/\(policy)?limit=500&offset=\(offset)")["affected_items"] as? [[String: Any]] ?? []
                    for c in checks {
                        guard let result = c["result"] as? String, ["passed", "failed"].contains(result) else { continue }
                        for m in c["compliance"] as? [[String: Any]] ?? [] where m["key"] as? String == s.id {
                            for r in "\(m["value"] ?? "")".split(separator: ",").map({ $0.trimmingCharacters(in: .whitespaces) }) where !r.isEmpty {
                                if result == "passed" { out[r, default: Requirement(id: r)].passed += 1 } else { out[r, default: Requirement(id: r)].failed.append((a.name, c["title"] as? String ?? "")) }
                            }
                        }
                    }
                    offset += checks.count
                    if checks.count < 500 { break }
                }
            }
        }
        if let f = s.rule {
            let r = try await Response.indexer("POST", "/wazuh-alerts-*/_search?ignore_unavailable=true", ["size": 0, "query": ["range": ["timestamp": ["gte": "now-\(days)d"]]], "aggs": ["r": ["terms": ["field": "rule.\(f)", "size": 500]]]])
            let paragraph = try NSRegularExpression(pattern: #"\.([0-9]+|[a-z]+)(?=\.|$)"#)
            for b in ((r["aggregations"] as? [String: Any])?["r"] as? [String: Any])?["buckets"] as? [[String: Any]] ?? [] { var k = "\(b["key"] ?? "")".replacingOccurrences(of: #"^([A-Z]{2})\.(\d+)"#, with: "$1-$2", options: .regularExpression)
                // Alerts say 164.312.c.1 where the checks say 164.312(c)(1).
                if s.id == "hipaa", let dot = k.range(of: #"^\d+\.\d+"#, options: .regularExpression) { let rest = String(k[dot.upperBound...]); k = k[dot] + paragraph.stringByReplacingMatches(in: rest, range: NSRange(rest.startIndex..., in: rest), withTemplate: "($1)") }
                out[k, default: Requirement(id: k)].alerts += b["doc_count"] as? Int ?? 0 }
        }
        return out.values.sorted { $0.id.compare($1.id, options: .numeric) == .orderedAscending }
    }
    static func compliance(_ s: Standard, _ r: [Requirement], agents: [AgentInfo], days: Int) async throws -> String {
        let incidents = try await Incidents.list(closed: true).incidents.filter { Incidents.date($0.last) > Date().addingTimeInterval(-Double(days) * 86400) }
        let fixes = try await Response.log(limit: 10000).filter { $0.isFinal && $0.action != "ping" && $0.time > Date().addingTimeInterval(-Double(days) * 86400) }
        return page("\(s.name) evidence report", "<p>Computers: \(escape(agents.map(\.name).joined(separator: ", "))). Period: last \(days) days.</p><p class=\"n\">This report lists technical evidence. It is not a certificate, and it does not cover requirements about people, contracts or buildings.</p>"
            + "<h2>Requirements</h2>" + table(["Requirement", "Checks passed", "Checks failed", "Related alerts"], r.map { [$0.id, "\($0.passed)", "\($0.failed.count)", s.rule == nil ? "–" : "\($0.alerts)"] })
            + "<h2>Failed checks</h2>" + table(["Requirement", "Computer", "Check"], r.flatMap { q in q.failed.map { [q.id, $0.computer, $0.title] } })
            + "<h2>Incidents</h2>" + table(["Incident", "Severity", "Status", "Verdict", "Last activity (UTC)"], incidents.map { [$0.title, $0.severity, $0.status, $0.verdict, String($0.last.prefix(16)).replacingOccurrences(of: "T", with: " ")] })
            + "<h2>Fixes</h2>" + table(["Time (UTC)", "Computer", "Action", "Result"], fixes.map { [String($0.time.ISO8601Format().prefix(16)).replacingOccurrences(of: "T", with: " "), $0.agent, "\($0.action) \($0.target.prefix(200))", $0.status] }))
    }
    static func incident(_ i: Incident, summary: String?) -> String {
        page("Incident \(i.id): \(i.title)", "<p>\(escape(i.severity)), score \(i.score) of 100. Status: \(escape(i.status)). Verdict: \(escape(Incidents.verdicts.first { $0.0 == i.verdict }?.1 ?? (i.verdict.isEmpty ? "none yet" : i.verdict))). Owner: \(escape(i.owner.isEmpty ? "nobody" : i.owner)).</p>"
            + (summary.map { "<h2>Summary</h2><p>\(escape($0))</p><p class=\"n\">Written by the AI on this Mac. Check it against the timeline.</p>" } ?? "")
            + "<h2>Why this is an incident</h2>" + table(["Points", "Reason"], i.reasons.map { ["\(Int($0.points.rounded()))", $0.text] })
            + "<h2>What was involved</h2>" + table(["Computer", "Type", "Value", "Events"], (i.edges ?? []).map { [$0.host, $0.type, $0.value, "\($0.events)"] })
            + "<h2>Timeline (UTC)</h2>" + table(["Time", "Computer", "What happened", "Level", "ATT&CK"], (i.timeline ?? []).map { [String($0.time.prefix(19)), $0.host, $0.title + ($0.count > 1 ? " (\($0.count) times)" : ""), "\($0.level)", $0.techniques.joined(separator: ", ")] })
            + "<h2>Notes</h2>" + table(["Time", "Author", "Note"], (i.notes ?? []).map { [String($0.time.prefix(19)), $0.author, $0.text] }))
    }
}

struct ReportsView: View {
    @EnvironmentObject var stack: StackManager
    @State private var standard = Reports.standards[0]
    @State private var days = 30
    @State private var rows: [Reports.Requirement] = []
    @State private var agents: [AgentInfo] = []
    @State private var busy = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Technical evidence for audits: settings checks, alerts, incidents and fixes for each requirement.").foregroundStyle(.secondary)
            HStack {
                Picker("Standard", selection: $standard) { ForEach(Reports.standards) { Text($0.name).tag($0) } }.fixedSize()
                Picker("Period", selection: $days) { Text("30 days").tag(30); Text("90 days").tag(90); Text("1 year").tag(365) }.fixedSize()
                if busy { ProgressView().controlSize(.small) }
                Spacer()
                Button("Save Report…") { save() }.disabled(busy || rows.isEmpty)
            }
            if let e = error { Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange) }
            List {
                if rows.isEmpty { Text(busy ? "Loading…" : stack.managerRunning ? "No data for this standard." : "Start \(appName) first.").foregroundStyle(.secondary) }
                ForEach(rows) { r in
                    DisclosureGroup {
                        if r.failed.isEmpty { Text("No failed checks.").foregroundStyle(.secondary) }
                        ForEach(Array(r.failed.enumerated()), id: \.offset) { _, f in Text("\(f.computer): \(f.title)").font(.callout).textSelection(.enabled) }
                    } label: {
                        HStack { Text(r.id).monospaced(); Spacer(); Text("\(r.passed) passed").foregroundStyle(.secondary); Text("\(r.failed.count) failed").foregroundStyle(r.failed.isEmpty ? Color.secondary : .orange); if standard.rule != nil { Text("\(r.alerts) alerts").foregroundStyle(.secondary) } }
                    }
                }
            }.listStyle(.inset).clipShape(RoundedRectangle(cornerRadius: 8))
        }.padding(20).navigationTitle("Reports")
        .task(id: "\(standard.id)\(days)\(stack.managerRunning)") {
            guard stack.managerRunning else { return }
            busy = true; rows = []; defer { busy = false }
            do { agents = await stack.agents(); rows = try await Reports.requirements(standard, agents: agents, days: days); error = nil } catch { if !Task.isCancelled { self.error = "The report could not be made. \(error.localizedDescription)" } }
        }
    }
    private func save() {
        let p = NSSavePanel(); p.nameFieldStringValue = "\(standard.name) report.html"; p.allowedContentTypes = [.html]
        guard p.runModal() == .OK, let u = p.url else { return }
        Task { do { try await Reports.compliance(standard, rows, agents: agents, days: days).write(to: u, atomically: true, encoding: .utf8); try await Audit.write("export", standard.name, "compliance report") } catch { self.error = "Not saved. \(error.localizedDescription)" } }
    }
}
