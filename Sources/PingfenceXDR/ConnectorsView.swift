import SwiftUI

/// Sources outside the monitored computers. Settings are kept in marked blocks in the stack folder's ossec.conf, which the server loads on every start.
struct Connector: Identifiable {
    struct Field { let key: String, label: String; var secret = false, pattern = #"^[^<>&"'\s]{1,400}$"# }
    let id: String, name: String, about: String, fields: [Field], group: String?      // group: rule group of its alerts
    let xml: ([String: String]) -> String
    private static let guid = #"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$"#
    static let all = [
        Connector(id: "office365", name: "Microsoft 365", about: "Sign-ins, email, SharePoint and Teams activity. Needs an app registration in Microsoft Entra with the Office 365 Management API permissions.",
                  fields: [Field(key: "tenant_id", label: "Tenant ID", pattern: guid), Field(key: "client_id", label: "Client ID", pattern: guid), Field(key: "client_secret", label: "Client secret", secret: true)], group: "office365") { v in
            "<office365><enabled>yes</enabled><interval>5m</interval><curl_max_size>1M</curl_max_size><only_future_events>yes</only_future_events><api_auth><tenant_id>\(v["tenant_id"]!)</tenant_id><client_id>\(v["client_id"]!)</client_id><client_secret>\(v["client_secret"]!)</client_secret><api_type>commercial</api_type></api_auth><subscriptions><subscription>Audit.AzureActiveDirectory</subscription><subscription>Audit.Exchange</subscription><subscription>Audit.SharePoint</subscription><subscription>Audit.General</subscription><subscription>DLP.All</subscription></subscriptions></office365>" },
        Connector(id: "ms-graph", name: "Microsoft Entra and Defender", about: "Security alerts and sign-in risks from Microsoft Graph. Needs an app registration with SecurityAlert.Read.All.",
                  fields: [Field(key: "tenant_id", label: "Tenant ID", pattern: guid), Field(key: "client_id", label: "Client ID", pattern: guid), Field(key: "secret_value", label: "Client secret", secret: true)], group: "ms-graph") { v in
            "<ms-graph><enabled>yes</enabled><only_future_events>yes</only_future_events><curl_max_size>10M</curl_max_size><run_on_start>yes</run_on_start><interval>5m</interval><version>v1.0</version><api_auth><client_id>\(v["client_id"]!)</client_id><tenant_id>\(v["tenant_id"]!)</tenant_id><secret_value>\(v["secret_value"]!)</secret_value><api_type>global</api_type></api_auth><resource><name>security</name><relationship>alerts_v2</relationship><relationship>incidents</relationship></resource></ms-graph>" },
        Connector(id: "github", name: "GitHub", about: "Audit log of an organization. Needs GitHub Enterprise Cloud and a token with the audit log permission.",
                  fields: [Field(key: "org_name", label: "Organization", pattern: #"^[A-Za-z0-9-]{1,39}$"#), Field(key: "api_token", label: "Token", secret: true)], group: "github") { v in
            "<github><enabled>yes</enabled><interval>1m</interval><time_delay>1m</time_delay><curl_max_size>1M</curl_max_size><only_future_events>yes</only_future_events><api_auth><org_name>\(v["org_name"]!)</org_name><api_token>\(v["api_token"]!)</api_token></api_auth><api_parameters><event_type>all</event_type></api_parameters></github>" },
        Connector(id: "syslog", name: "Firewalls, routers and other syslog senders", about: "Receives logs on UDP port 514. Docker hides who the sender is, so the range below cannot keep other devices in your network out. Syslog is not encrypted either: use it only in a network you trust.",
                  fields: [Field(key: "allowed", label: "Allowed range, for example 192.168.1.0/24", pattern: #"^(\d{1,3}\.){3}\d{1,3}(/([89]|[12]\d|3[0-2]))?$"#)], group: nil) { v in
            "<remote><connection>syslog</connection><port>514</port><protocol>udp</protocol><allowed-ips>\(v["allowed"]!)</allowed-ips><allowed-ips>192.168.65.1</allowed-ips></remote>" },
        Connector(id: "slack", name: "Slack messages for serious alerts", about: "Sends alerts of level 12 and higher to a Slack channel. The alert text leaves this computer.",
                  fields: [Field(key: "hook_url", label: "Incoming webhook address", secret: true, pattern: #"^https://hooks\.slack\.com/[A-Za-z0-9/_-]+$"#)], group: nil) { v in
            "<integration><name>slack</name><hook_url>\(v["hook_url"]!)</hook_url><level>12</level><alert_format>json</alert_format></integration>" },
    ]
    var start: String { "<!-- pingfence connector \(id) -->" }
    var end: String { "<!-- end of pingfence connector \(id) -->" }
    func isOn(_ conf: String) -> Bool { conf.contains(start) }
    /// The settings with this connector added, replaced or (values nil) removed.
    func apply(_ values: [String: String]?, to conf: String) -> String {
        var c = conf
        if let a = c.range(of: start), let b = c.range(of: end, range: a.upperBound..<c.endIndex) { c.removeSubrange(a.lowerBound..<b.upperBound); c = c.trimmingCharacters(in: .newlines) + "\n" }
        guard let values else { return c }
        return c + (c.hasSuffix("\n") ? "" : "\n") + "\(start)\n<ossec_config>\n\(xml(values))\n</ossec_config>\n\(end)\n"
    }
    func problem(_ values: [String: String]) -> String? {
        for f in fields where (values[f.key] ?? "").range(of: f.pattern, options: .regularExpression) == nil { return "Check “\(f.label)”." }
        return nil
    }
}

extension StackManager {
    private var confFile: URL { stackDir.appendingPathComponent("config/manager/ossec.conf") }
    func serverSettings() -> String { (try? String(contentsOf: confFile, encoding: .utf8)) ?? "" }

    /// The last message of a connector's module, if it is a warning.
    func connectorTrouble(_ module: String) async -> String? {
        guard let docker = dockerPath, managerRunning else { return nil }
        let r = await Shell.run(docker, ["exec", managerContainer, "sh", "-c", "grep -F 'wazuh-modulesd:\(module):' /var/ossec/logs/ossec.log | tail -1"])
        let line = r.output.trimmingCharacters(in: .whitespacesAndNewlines)
        return line.contains("WARNING") || line.contains("ERROR") ? String(line.prefix(300)) : nil
    }

    /// Try the new settings on the running server first. Only settings that it accepts are saved.
    func saveServerSettings(_ conf: String) async -> String? {
        guard let docker = dockerPath, managerRunning else { return "Start \(appName) first." }
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("pf-\(UUID().uuidString)")
        guard FileManager.default.createFile(atPath: tmp.path, contents: Data(conf.utf8), attributes: [.posixPermissions: 0o600]) else { return "A temporary file could not be written." }
        defer { try? FileManager.default.removeItem(at: tmp) }
        let name = "/tmp/" + tmp.lastPathComponent
        let copy = await Shell.run(docker, ["cp", tmp.path, "\(managerContainer):\(name)"])
        guard copy.ok else { return copy.output }
        let r = await Shell.run(docker, ["exec", managerContainer, "sh", "-c", """
        trap 'rm -f \(name) \(name).old' EXIT
        cd /var/ossec; cp -p etc/ossec.conf \(name).old; cat \(name) > etc/ossec.conf
        for d in analysisd remoted modulesd integratord; do
          out=$(bin/wazuh-$d -t 2>&1); rc=$?
          if [ $rc != 0 ] || echo "$out" | grep -qE 'ERROR|CRITICAL'; then cat \(name).old > etc/ossec.conf; echo "$out" | grep -E 'ERROR|CRITICAL' | tail -3; exit 1; fi
        done
        bin/wazuh-control restart >/dev/null 2>&1; sleep 3
        for d in analysisd remoted db; do bin/wazuh-control status | grep -q "wazuh-$d is running" || { cat \(name).old > etc/ossec.conf; bin/wazuh-control restart >/dev/null 2>&1; echo "The server did not start with these settings. The old ones are back."; exit 1; }; done
        """], timeout: 180)
        guard r.ok else { return "The server did not accept the settings. " + String(r.output.suffix(400)) }
        do {
            try conf.write(to: confFile, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: confFile.path)
            return nil
        } catch { return "The settings work now, but could not be saved for the next start. \(error.localizedDescription)" }
    }
}

struct ConnectorsView: View {
    @EnvironmentObject var stack: StackManager
    @State private var conf = ""
    @State private var last: [String: String] = [:]
    @State private var trouble: [String: String] = [:]      // newest warning of a connector
    @State private var open: String?
    @State private var values: [String: String] = [:]
    @State private var busy = false
    @State private var message: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Bring in data from outside your computers. Saving checks the settings and restarts the server for a few seconds. Secrets are kept in a private file on this Mac.").foregroundStyle(.secondary)
                if let m = message { Text(m).textSelection(.enabled) }
                ForEach(Connector.all) { c in
                    GroupBox {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(c.name).fontWeight(.medium); Text(c.about).font(.caption).foregroundStyle(.secondary)
                                    if c.isOn(conf) { Text(last[c.id].map { "On. Last data: \($0)" } ?? (c.group == nil ? "On" : "On. No data yet")).font(.caption).foregroundStyle(trouble[c.id] == nil ? .green : .secondary) }
                                    if c.isOn(conf), let t = trouble[c.id] { Text("It reports a problem: \(t)").font(.caption).foregroundStyle(.orange).lineLimit(3).textSelection(.enabled) }
                                }
                                Spacer()
                                if c.isOn(conf) { Button("Turn Off") { save(c, nil) } }
                                Button(c.isOn(conf) ? "Change…" : "Set Up…") { values = [:]; message = nil; open = open == c.id ? nil : c.id }
                            }.disabled(busy || !stack.managerRunning)
                            if open == c.id {
                                ForEach(c.fields, id: \.key) { f in
                                    let b = Binding(get: { values[f.key] ?? "" }, set: { values[f.key] = $0.trimmingCharacters(in: .whitespacesAndNewlines) })
                                    if f.secret { SecureField(f.label, text: b).textFieldStyle(.roundedBorder) } else { TextField(f.label, text: b).textFieldStyle(.roundedBorder) }
                                }
                                HStack { Button(busy ? "Saving…" : "Save") { save(c, values) }.buttonStyle(.borderedProminent).tint(brandGreen).disabled(busy); if let p = c.problem(values), !values.isEmpty { Text(p).font(.caption).foregroundStyle(.secondary) } }
                            }
                        }.padding(6)
                    }
                }
                Text("AWS, Azure and Google Cloud logs are supported by the server too. They need key files, so set them up in ossec.conf (Settings → Stack folder).").font(.caption).foregroundStyle(.secondary)
            }.padding(24).frame(maxWidth: 900, alignment: .leading)
        }.navigationTitle("Connectors")
        .task(id: stack.managerRunning) { await load() }
    }
    private func load() async {
        conf = stack.serverSettings()
        for c in Connector.all where c.group != nil { trouble[c.id] = c.isOn(conf) ? await stack.connectorTrouble(c.id) : nil }
        for c in Connector.all { if let g = c.group, let d = try? await Response.search("wazuh-alerts-*", ["size": 1, "sort": [["timestamp": "desc"]], "query": ["term": ["rule.groups": g]], "_source": ["timestamp"]]).first?.doc { last[c.id] = Incidents.date(d["timestamp"] as? String ?? "").formatted(date: .abbreviated, time: .shortened) } }
    }
    private func save(_ c: Connector, _ v: [String: String]?) {
        if let v, let p = c.problem(v) { message = p; return }
        busy = true; message = nil
        Task {
            do {
                try await Audit.write("connector-\(v == nil ? "off" : "on")", c.name)
                let problem = await stack.saveServerSettings(c.apply(v, to: stack.serverSettings()))
                if problem != nil { try? await Audit.write("connector-failed", c.name, "The settings were not accepted") }
                message = problem ?? "\(c.name) is \(v == nil ? "off" : "on")."
                if c.isOn(stack.serverSettings()) == (v != nil) { open = nil; values = [:] }
            } catch { message = "Not saved. \(error.localizedDescription)" }
            await load(); busy = false
        }
    }
}

/// How long alerts are kept. Nothing is deleted unless the user chooses a limit.
struct RetentionSection: View {
    @EnvironmentObject var stack: StackManager
    @State private var days: Int?
    @State private var asked: Int?
    @State private var message: String?
    private static let policy = "pingfence-retention"

    static func current() async throws -> Int {
        let all = try await Response.indexer("GET", "/_plugins/_ism/policies?size=1000")["policies"] as? [[String: Any]] ?? []
        guard let r = all.first(where: { $0["_id"] as? String == policy }) else { return 0 }
        let s = ((r["policy"] as? [String: Any])?["states"] as? [[String: Any]])?.flatMap { $0["transitions"] as? [[String: Any]] ?? [] }.first { $0["state_name"] as? String == "delete" }
        return Int((((s?["conditions"] as? [String: Any])?["min_index_age"] as? String) ?? "0d").dropLast()) ?? 0
    }
    /// 0 keeps everything. The rule is removed from all indexes first, so an old limit can never stay behind.
    static func set(_ days: Int) async throws {
        try await Response.indexer("POST", "/_plugins/_ism/remove/wazuh-alerts-*")
        _ = try? await Response.indexer("DELETE", "/_plugins/_ism/policies/\(policy)")
        guard try await current() == 0 else { throw Response.Failure(text: "The old limit could not be removed.") }
        guard days > 0 else { return }
        let states: [[String: Any]] = [
            ["name": "hot", "actions": [[String: Any]](), "transitions": [["state_name": "warm", "conditions": ["min_index_age": "\(min(30, days - 1))d"]]]],
            ["name": "warm", "actions": [["read_only": [String: Any]()], ["force_merge": ["max_num_segments": 1]]], "transitions": [["state_name": "delete", "conditions": ["min_index_age": "\(days)d"]]]],
            ["name": "delete", "actions": [["delete": [String: Any]()]], "transitions": [[String: Any]]()]]
        try await Response.indexer("PUT", "/_plugins/_ism/policies/\(policy)", ["policy": ["description": "Pingfence: delete alerts after \(days) days", "default_state": "hot", "states": states, "ism_template": [["index_patterns": ["wazuh-alerts-*"], "priority": 100]]]])
        try await Response.indexer("POST", "/_plugins/_ism/add/wazuh-alerts-*", ["policy_id": policy])
    }
    var body: some View {
        Section("Storage") {
            Picker("Keep alerts", selection: Binding(get: { days ?? 0 }, set: { v in if v == 0 { apply(0) } else { asked = v } })) { Text("Forever").tag(0); Text("90 days").tag(90); Text("1 year").tag(365); Text("2 years").tag(730) }.disabled(days == nil)
            Text(message ?? "With a limit, days older than 30 are packed and made read-only, and older ones are deleted. The server also keeps its own signed daily archive, which this does not delete.").font(.caption).foregroundStyle(.secondary)
        }
        .task(id: stack.services.first { $0.id == "indexer" }?.endpointOK == true) { if stack.anyRunning { days = try? await Self.current() } }
        .alert("Delete alerts older than \(asked == 90 ? "90 days" : asked == 365 ? "1 year" : "2 years")?", isPresented: Binding(get: { asked != nil }, set: { if !$0 { asked = nil } }), presenting: asked) { d in
            Button("Delete Older Alerts", role: .destructive) { apply(d) }
            Button("Cancel", role: .cancel) {}
        } message: { _ in Text("Older alerts are removed within about an hour, and from then on every day. This cannot be undone.") }
    }
    private func apply(_ d: Int) {
        Task {
            do { try await Audit.write("retention", "alerts", d == 0 ? "forever" : "\(d) days"); try await Self.set(d); message = nil } catch { message = "Not changed. \(error.localizedDescription)" }
            days = try? await Self.current()
        }
    }
}
