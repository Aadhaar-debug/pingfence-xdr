import Foundation

/// One entry of the fix log: a request from this app or a result from an agent.
struct FixEntry: Identifiable {
    let id: String            // document id
    let time: Date
    let agentID: String, agent: String
    let request: String, action: String, target: String, status: String, message: String
    let before: String, after: String
    var fromServer = false    // written by this app, not by the computer
    var isFinal: Bool { !["requested", "running"].contains(status) }
}

struct Vulnerability: Identifiable {
    let package: String, version: String, type: String
    var cves: [String] = []
    var severities: [String: Int] = [:]
    var id: String { package + version }
    var worst: String { ["Critical", "High", "Medium", "Low"].first { severities[$0] != nil } ?? "Unrated" }
    var rank: Int { ["Critical": 0, "High": 1, "Medium": 2, "Low": 3][worst] ?? 4 }
    /// Linux packages can be updated remotely.
    var fixable: Bool { ["deb", "rpm"].contains(type) }
    var advice: String {
        if type == "macos" || package == "Safari" { return "Install the macOS update in System Settings → Software Update. Apple requires the user's approval." }
        if type == "pypi" || type == "npm" { return "Update it in the project that uses it. Doing that remotely could break the project." }
        return "Update this program with its own updater."
    }
}

struct FailedCheck: Identifiable {
    let id: Int, title: String, remediation: String
    let setting: String?      // name of the fix in pingfence-fix.sh
}

struct Threat: Identifiable {
    let id: String, time: Date, level: Int, title: String
    let path: String?, sha256: String?, address: String?, detail: String
    var count = 1
}

struct StartupItem: Identifiable { let path: String, program: String; var id: String { path } }
struct Account: Identifiable { let name: String, fullName: String, admin: Bool; var id: String { name } }
/// Text that a computer sent for one "collect" request.
struct Evidence: Identifiable { let id: String, time: Date; var parts: [(name: String, text: String)] }

struct RunningProcess: Identifiable {
    let pid: String, name: String, command: String
    var id: String { pid }
}

/// Settings that pingfence-fix.sh can correct, by the policy's check number.
enum FixCatalog {
    static let mac: [Int: String] = [
        35001: "update-download", 35002: "update-install", 35004: "update-security", 35006: "firewall", 35007: "firewall-stealth",
        35029: "login-message", 35030: "login-name", 35040: "bonjour", 35054: "sudo-timeout", 35058: "login-banner"]
    static let ubuntu24: [Int: String] = [
        35543: "core-dumps", 35547: "issue", 35548: "issue-net", 35594: "crontab", 35595: "cron-hourly", 35596: "cron-daily",
        35597: "cron-weekly", 35598: "cron-monthly", 35599: "cron-d", 35609: "send-redirects", 35612: "accept-redirects",
        35613: "secure-redirects", 35615: "source-route", 35616: "log-martians", 35640: "sshd-config", 35641: "ssh-private-keys",
        35642: "ssh-public-keys", 35694: "pass-max-days", 35695: "pass-min-days", 35696: "pass-warn-age", 35770: "opasswd"]
    static func setting(policy: String, check: Int) -> String? {
        switch policy {
        case "cis_apple_macOS_latest": mac[check]
        case "cis_ubuntu24-04": ubuntu24[check]
        default: nil
        }
    }
}

/// Talks to the local server API and indexer for findings, remote fixes and their log.
enum Response {
    static let script = "pingfence-fix.sh", scriptVersion = "version 3"
    struct Failure: LocalizedError { let text: String; var code = 0; var errorDescription: String? { text } }

    private static func send(_ url: String, method: String = "GET", auth: String, body: Any? = nil) async throws -> Data {
        guard let u = URL(string: url) else { throw Failure(text: "Bad address") }
        var r = URLRequest(url: u, timeoutInterval: 20)
        r.httpMethod = method
        r.setValue(auth, forHTTPHeaderField: "Authorization")
        if let body {
            r.setValue("application/json", forHTTPHeaderField: "Content-Type")
            r.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, resp) = try await Probe.session.data(for: r)
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(code) else { throw Failure(text: code == 429 ? "The server is busy. Try again in a minute." : "The server answered with error \(code).", code: code) }
        return data
    }
    private static func basic(_ user: String, _ password: String) -> String { "Basic " + Data("\(user):\(password)".utf8).base64EncodedString() }
    private static func json(_ d: Data) -> [String: Any] { (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] ?? [:] }

    /// One sign-in is used for many calls: the server allows only 300 requests a minute.
    private actor SignIn {
        private var token = "", until = Date.distantPast, asking: Task<String, Error>?
        func get(_ fetch: @escaping @Sendable () async throws -> String) async throws -> String {
            if Date() < until { return token }
            if let asking { return try await asking.value }
            let t = Task { try await fetch() }
            asking = t; defer { asking = nil }
            token = try await t.value; until = Date().addingTimeInterval(600)
            return token
        }
        func forget(_ old: String) { if token == old { until = .distantPast } }
    }
    private static let signIn = SignIn()

    /// Server API call that returns its "data" object and reports partial failures as errors.
    @discardableResult
    static func api(_ path: String, method: String = "GET", body: Any? = nil) async throws -> [String: Any] {
        let base = "https://localhost:55000"
        var answer: [String: Any] = [:]
        for attempt in 0... {
            let token = try await signIn.get { String(decoding: try await send(base + "/security/user/authenticate?raw=true", method: "POST", auth: basic("wazuh-wui", Credentials.api)), as: UTF8.self) }
            do { answer = json(try await send(base + path, method: method, auth: "Bearer " + token, body: body)); break } catch let e as Failure where e.code == 401 && attempt == 0 {
                await signIn.forget(token)       // the server was restarted or the password changed
            } catch let e as Failure where e.code == 429 && attempt < 7 {
                try await Task.sleep(nanoseconds: 10_000_000_000)      // the limit is per minute
            }
        }
        let data = answer["data"] as? [String: Any] ?? [:]
        if let failed = data["failed_items"] as? [[String: Any]], let first = failed.first {
            throw Failure(text: ((first["error"] as? [String: Any])?["message"] as? String) ?? "The server could not do this.")
        }
        return data
    }

    static func search(_ index: String, _ body: [String: Any]) async throws -> [(id: String, doc: [String: Any])] {
        let d = json(try await send("https://localhost:9200/\(index)/_search?ignore_unavailable=true", method: "POST", auth: basic("admin", Credentials.indexer), body: body))
        let hits = (d["hits"] as? [String: Any])?["hits"] as? [[String: Any]] ?? []
        return hits.map { h in ("\(h["_id"] ?? "")", h["_source"] as? [String: Any] ?? [:]) }
    }
    /// Any other call to the local indexer.
    @discardableResult
    static func indexer(_ method: String, _ path: String, _ body: Any? = nil) async throws -> [String: Any] {
        json(try await send("https://localhost:9200" + path, method: method, auth: basic("admin", Credentials.indexer), body: body))
    }
    /// A wrong search can fail on some indexes only. The answer then looks complete, but is not.
    static func complete(_ r: [String: Any]) throws -> [String: Any] {
        guard let failed = (r["_shards"] as? [String: Any])?["failures"] as? [[String: Any]], !failed.isEmpty else { return r }
        throw Failure(text: "Part of the data could not be searched.")
    }
    private static func agentFilter(_ id: String) -> [String: Any] { ["term": ["agent.id": id]] }
    private static func date(_ s: Any?) -> Date {
        let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.dateFormat = "yyyy-MM-dd'T'HH:mm:ss.SSSZ"
        return f.date(from: s as? String ?? "") ?? .distantPast
    }

    // MARK: Findings

    static func vulnerabilities(agent: String) async throws -> [Vulnerability] {
        let rows = try await search("wazuh-states-vulnerabilities-*", ["size": 10000, "query": agentFilter(agent),
            "_source": ["package.name", "package.version", "package.type", "vulnerability.id", "vulnerability.severity"]])
        var all: [String: Vulnerability] = [:]
        for (_, d) in rows {
            let p = d["package"] as? [String: Any] ?? [:], v = d["vulnerability"] as? [String: Any] ?? [:]
            var item = Vulnerability(package: (p["name"] as? String ?? "").trimmingCharacters(in: .whitespaces), version: p["version"] as? String ?? "", type: p["type"] as? String ?? "")
            item = all[item.id] ?? item
            let cve = v["id"] as? String ?? ""
            guard !item.cves.contains(cve) else { continue }
            item.cves.append(cve); item.severities[v["severity"] as? String ?? "Unrated", default: 0] += 1
            all[item.id] = item
        }
        return all.values.sorted { ($0.rank, -$0.cves.count, $0.package) < ($1.rank, -$1.cves.count, $1.package) }
    }

    static func failedChecks(agent: String) async throws -> [FailedCheck] {
        var out: [FailedCheck] = []
        for p in try await api("/sca/\(agent)")["affected_items"] as? [[String: Any]] ?? [] {
            guard let policy = p["policy_id"] as? String else { continue }
            for c in try await api("/sca/\(agent)/checks/\(policy)?result=failed&limit=500")["affected_items"] as? [[String: Any]] ?? [] {
                guard let n = c["id"] as? Int else { continue }
                out.append(FailedCheck(id: n, title: c["title"] as? String ?? "", remediation: c["remediation"] as? String ?? "", setting: FixCatalog.setting(policy: policy, check: n)))
            }
        }
        return out.sorted { ($0.setting == nil ? 1 : 0, $0.id) < ($1.setting == nil ? 1 : 0, $1.id) }
    }

    static let threatLimit = 5000
    /// Same places as allowed_file in pingfence-fix.sh, which refuses all others.
    static func canQuarantine(_ path: String) -> Bool {
        path.range(of: #"^(/Users/[^/]+/|/home/[^/]+/|/root/|/tmp/|/private/tmp/|/var/tmp/|/private/var/tmp/|/dev/shm/|/Applications/|/Library/LaunchAgents/|/Library/LaunchDaemons/|/opt/|/srv/|/var/www/)."#, options: .regularExpression) != nil
    }
    static func threats(agent: String) async throws -> [Threat] {
        let all = try await search("wazuh-alerts-*", ["size": threatLimit, "_source": ["timestamp", "rule.level", "rule.description", "syscheck.path", "syscheck.event", "syscheck.sha256_after", "data.srcip", "data.title", "data.sensor", "full_log"], "sort": [["timestamp": "desc"]], "query": ["bool": [
            "filter": [agentFilter(agent), ["range": ["rule.level": ["gte": 5]]], ["range": ["timestamp": ["gte": "now-7d"]]]],
            // Installed and updated packages are no threat; the inventory has them.
            "must_not": [["terms": ["rule.groups": ["sca", "remediation", "vulnerability-detector"]]], ["terms": ["rule.id": ["2902", "2903", "2904"]]]]]]]).map { id, d in
            let rule = d["rule"] as? [String: Any] ?? [:], fim = d["syscheck"] as? [String: Any], data = d["data"] as? [String: Any]
            let program = data?["sensor"] as? [String: Any]
            func s(_ k: String) -> String { (program?[k] as? String ?? "").replacingOccurrences(of: "\n", with: " ") }
            let recorded = program == nil ? nil : [s("command").ifEmpty(s("process")), s("detail"), s("file"), s("remote_ip")].filter { !$0.isEmpty }.joined(separator: " · ")
            let path = fim?["path"] as? String
            let there = fim?["event"] as? String != "deleted"
            return Threat(id: id, time: date(d["timestamp"]), level: rule["level"] as? Int ?? 0, title: rule["description"] as? String ?? "",
                          path: path, sha256: there && canQuarantine(path ?? "") ? fim?["sha256_after"] as? String : nil, address: (data?["srcip"] as? String).flatMap { $0.contains(":") ? nil : $0 },      // the fix script blocks IPv4 only
                          detail: fim == nil ? String((recorded ?? data?["title"] as? String ?? d["full_log"] as? String ?? "").replacingOccurrences(of: "\n", with: " ").prefix(220)) : "")
        }
        // Repeats of the same finding become one row: the newest, with a count.
        var rows: [Threat] = [], seen: [String: Int] = [:]
        for t in all {
            let key = [t.title, t.path ?? "", t.address ?? "", t.title.hasPrefix("Listened ports") ? "" : t.detail].joined(separator: "|")
            if let i = seen[key] { rows[i].count += 1 } else { seen[key] = rows.count; rows.append(t) }
        }
        return rows
    }

    static func processes(agent: String) async throws -> [RunningProcess] {
        try await search("wazuh-states-inventory-processes-*", ["size": 5000, "query": agentFilter(agent)]).compactMap { _, d in
            guard let p = d["process"] as? [String: Any], let pid = p["pid"], let name = p["name"] as? String else { return nil }
            return RunningProcess(pid: "\(pid)", name: name, command: p["command_line"] as? String ?? "")
        }.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// Only places that pingfence-fix.sh accepts, and nothing from Apple or from this product.
    static func startupItems(agent: String) async throws -> [StartupItem] {
        let rows = try await search("wazuh-states-inventory-services-*", ["size": 5000, "query": agentFilter(agent), "_source": ["file.path", "process.args", "process.executable", "service.id"]])
        var out: [String: StartupItem] = [:]
        for (_, d) in rows {
            guard let path = (d["file"] as? [String: Any])?["path"] as? String,
                  path.range(of: #"^(/Library/Launch(Daemons|Agents)/|/Users/[^/]+/Library/LaunchAgents/|/etc/systemd/system/[^/]+\.(service|timer)$)"#, options: .regularExpression) != nil else { continue }
            let p = d["process"] as? [String: Any] ?? [:]
            out[path] = StartupItem(path: path, program: (p["args"] as? [String])?.joined(separator: " ") ?? p["executable"] as? String ?? "")
        }
        return out.values.filter { i in !["com.wazuh", "wazuh", "ai.pingfence", "com.pingfence", "pingfence"].contains { (i.path as NSString).lastPathComponent.hasPrefix($0) } }.sorted { $0.path < $1.path }
    }
    /// People's accounts, not those of the system.
    static func accounts(agent: String, linux: Bool) async throws -> [Account] {
        try await search("wazuh-states-inventory-users-*", ["size": 2000, "query": agentFilter(agent)]).compactMap { _, d in
            guard let u = d["user"] as? [String: Any], let name = u["name"] as? String, let id = Int("\(u["id"] ?? "")"), id >= (linux ? 1000 : 500), id < 60000, !name.hasPrefix("_") else { return nil }
            return Account(name: name, fullName: (u["full_name"] as? String ?? "").trimmingCharacters(in: CharacterSet(charactersIn: ", ")), admin: !Set(u["groups"] as? [String] ?? []).isDisjoint(with: ["admin", "sudo", "wheel"]))
        }.sorted { $0.name < $1.name }
    }
    static func evidence(agent: String) async throws -> [Evidence] {
        let rows = try await search("wazuh-alerts-*", ["size": 5000, "sort": [["timestamp": "desc"]], "query": ["bool": ["filter": [agentFilter(agent), ["term": ["rule.id": "119010"]]]]], "_source": ["timestamp", "data.pingfence"]])
        var out: [String: (time: Date, parts: [String: [Int: String]])] = [:]
        for (_, d) in rows {
            guard let p = (d["data"] as? [String: Any])?["pingfence"] as? [String: Any], let id = p["id"] as? String, let name = p["part"] as? String else { continue }
            out[id, default: (date(d["timestamp"]), [:])].parts[name, default: [:]][Int("\(p["number"] ?? "")") ?? 0] = p["text"] as? String ?? ""
        }
        return out.map { id, e in Evidence(id: id, time: e.time, parts: e.parts.sorted { $0.key < $1.key }.map { ($0.key, $0.value.sorted { $0.key < $1.key }.map(\.value).joined()) }) }.sorted { $0.time > $1.time }
    }
    /// Whether this computer sent recorded programs in the last day.
    static func recording(agent: String) async throws -> Bool {
        !(try await search("wazuh-alerts-*", ["size": 1, "_source": false, "query": ["bool": ["filter": [agentFilter(agent), ["range": ["timestamp": ["gte": "now-1d"]]], ["terms": ["rule.groups": ["pingfence_sensor", "audit_command", "sysmon"]]]],
            "must_not": [["term": ["rule.id": "119239"]]]]]]).isEmpty)
    }
    static func exploited() async throws -> Set<String> {
        Set(try await search("pingfence-intel", ["size": 10000, "query": ["term": ["type": "cve"]], "_source": ["value"]]).compactMap { ($0.doc["value"] as? String)?.uppercased() })
    }

    static func log(agent: String? = nil, limit: Int = 1000) async throws -> [FixEntry] {
        var filter: [[String: Any]] = [["term": ["rule.groups": "remediation"]]]
        // A request is written by the server, so it names the agent in its own field.
        filter.append(["term": ["data.pingfence.kind": "fix"]])       // collected evidence has the same request number
        if let agent { filter.append(["bool": ["should": [agentFilter(agent), ["term": ["data.pingfence.agent": agent]]]]]) }
        let rows: [FixEntry] = try await search("wazuh-alerts-*", ["size": limit, "sort": [["timestamp": "desc"]], "query": ["bool": ["filter": filter]]]).compactMap { id, d in
            guard let p = (d["data"] as? [String: Any])?["pingfence"] as? [String: Any] else { return nil }
            func s(_ k: String) -> String { (p[k] as? String ?? "").trimmingCharacters(in: .whitespaces) }
            let a = d["agent"] as? [String: Any] ?? [:]
            // Only the server names another computer. What a computer sends is about itself, whatever it says.
            let own = a["id"] as? String ?? "", server = own == "000"
            guard !s("status").isEmpty, server || s("status") != "requested" else { return nil }
            return FixEntry(id: id, time: date(d["timestamp"]), agentID: server ? s("agent").ifEmpty(own) : own, agent: server ? s("agent_name").ifEmpty(a["name"] as? String ?? "") : a["name"] as? String ?? "",
                            request: s("id"), action: s("action"), target: s("target"), status: s("status"), message: s("message"), before: s("before"), after: s("after"), fromServer: server)
        }
        // The computer leaves out characters such as quotes, so the request has the exact name.
        let asked = Dictionary(rows.filter { $0.status == "requested" }.map { ($0.request, $0.target) }, uniquingKeysWith: { a, _ in a })
        return rows.map { r in
            guard !r.fromServer, let t = asked[r.request], t != r.target else { return r }
            return FixEntry(id: r.id, time: r.time, agentID: r.agentID, agent: r.agent, request: r.request, action: r.action, target: t, status: r.status, message: r.message, before: r.before, after: r.after)
        }
    }

    // MARK: Fixing

    private static func note(_ id: String, _ action: String, _ target: String, _ agent: AgentInfo, status: String, message: String) async throws {
        let entry: [String: Any] = ["pingfence": ["kind": "fix", "id": id, "action": action, "target": target, "status": status,
                                                  "agent": agent.id, "agent_name": agent.name, "message": message]]
        let line = String(decoding: try JSONSerialization.data(withJSONObject: entry, options: .withoutEscapingSlashes), as: UTF8.self)
        try await api("/events", method: "POST", body: ["events": [line]])
    }

    /// Log the request, then ask the agent to run one of the fixes in pingfence-fix.sh.
    static func run(_ id: String, _ action: String, target: String, agent: AgentInfo) async throws {
        let started = Date()
        var noted = false
        while true {
            do {
                if !noted { try await note(id, action, target, agent, status: "requested", message: "Requested by \(NSUserName())"); noted = true }   // no fix without a log entry
                return try await deliver(id, action, target: target, agent: agent) } catch {
                // An agent that is restarting refuses actions for about half a minute.
                if Date().timeIntervalSince(started) > 90 {
                    let why = (error as? Failure)?.code == 500 && noted ? "The server could not reach the computer. It may be offline or restarting." : error.localizedDescription
                    await giveUp(id, action, target: target, agent: agent, message: why); throw Failure(text: why)
                }
                try await Task.sleep(nanoseconds: 5_000_000_000)
            }
        }
    }

    /// Send the request to the agent. Sending the same id again is safe: the agent runs it once.
    static func deliver(_ id: String, _ action: String, target: String, agent: AgentInfo) async throws {
        let safe = Data(target.utf8).base64EncodedString().replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "+", with: "-")
        try await api("/active-response?agents_list=\(agent.id)", method: "PUT", body: ["command": "!pingfence-fix", "arguments": [id, action, safe]])
    }

    static func giveUp(_ id: String, _ action: String, target: String, agent: AgentInfo, message: String) async {
        try? await note(id, action, target, agent, status: "failed", message: message)
    }
}
