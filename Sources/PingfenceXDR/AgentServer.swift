import Foundation

let managerContainer = "pingfence-xdr-manager-1"

struct AgentInfo: Identifiable {
    let id: String
    var name = ""
    var ip = ""
    var status = ""
    var os = ""
    var version = ""
    var lastKeepAlive: Date?
    var group = ""
    var synced: Bool?
    var hostname = "", platform = ""

    var osFamily: AgentOS? {
        switch platform { case "": return nil; case "darwin": return .macOS; case "windows": return .windows; default: return .linux }
    }
}

/// Manager-side operations: centralized agent configuration and agent status.
extension StackManager {
    var managerRunning: Bool { services.first { $0.id == "manager" }?.isRunning == true }

    private func exec(_ args: [String]) async -> Shell.Result {
        guard let docker = dockerPath else { return Shell.Result(status: -1, output: "Docker not found") }
        return await Shell.run(docker, ["exec", managerContainer] + args)
    }

    func agentGroups() async -> [String] {
        let r = await exec(["/var/ossec/bin/agent_groups", "-l"])
        // Lines look like: "  default (1)"
        return r.output.split(separator: "\n").compactMap { line in
            let t = line.trimmingCharacters(in: .whitespaces)
            guard let paren = t.range(of: " (") , !t.hasPrefix("Groups") else { return nil }
            return String(t[..<paren.lowerBound])
        }
    }

    func readAgentConf(group: String) async -> String {
        await exec(["cat", "/var/ossec/etc/shared/\(group)/agent.conf"]).output
    }

    /// Validate with verify-agent-conf, back up the current file, then install. Agents in the group
    /// download the new configuration on their next keep-alive and restart themselves.
    func pushAgentConf(_ content: String, group: String) async -> (ok: Bool, message: String) {
        guard let docker = dockerPath, managerRunning else { return (false, "Start \(appName) first.") }
        guard group.range(of: "^[A-Za-z0-9._-]+$", options: .regularExpression) != nil else {
            return (false, "Group names may only contain letters, numbers, '.', '_' and '-'.")
        }
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("agent-\(UUID().uuidString).conf")
        do { try content.write(to: tmp, atomically: true, encoding: .utf8) } catch { return (false, error.localizedDescription) }
        defer { try? FileManager.default.removeItem(at: tmp) }

        let staged = "/tmp/pingfence-agent.conf"
        guard await Shell.run(docker, ["cp", tmp.path, "\(managerContainer):\(staged)"]).ok else {
            return (false, "Could not copy the configuration into the manager container.")
        }
        let verify = await exec(["/var/ossec/bin/verify-agent-conf", "-f", staged])
        guard verify.ok, !verify.output.contains("ERROR") else {
            return (false, "\(appName) rejected the configuration:\n" + verify.output)
        }
        if !(await agentGroups()).contains(group) {
            let mk = await exec(["/var/ossec/bin/agent_groups", "-a", "-g", group, "-q"])
            guard mk.ok else { return (false, "Could not create group '\(group)':\n" + mk.output) }
        }
        let dir = "/var/ossec/etc/shared/\(group)"
        let script = """
        set -e
        ts=$(date +%Y%m%d-%H%M%S)
        # Not in the shared folder: everything there is sent to the computers.
        mkdir -p /var/ossec/etc/pingfence-backup
        if [ -f \(dir)/agent.conf ]; then cp -p \(dir)/agent.conf /var/ossec/etc/pingfence-backup/\(group)-agent.conf.bak-$ts; fi
        cp \(staged) \(dir)/agent.conf
        chown wazuh:wazuh \(dir)/agent.conf
        chmod 660 \(dir)/agent.conf
        rm -f \(staged)
        echo "backup: \(group)-agent.conf.bak-$ts"
        """
        let r = await exec(["sh", "-c", script])
        guard r.ok else { return (false, "Install failed:\n" + r.output) }
        // The recorder and fix results have their own settings in the same file; add them again.
        if await remoteFixesEnabled(), let problem = await enableRemoteFixes() { return (false, "The scan settings are active, but the settings of the recorder and the fix log could not be added again:\n" + problem) }
        append("Pushed scan configuration to agent group '\(group)' (\(r.output.trimmingCharacters(in: .whitespacesAndNewlines)))")
        return (true, "Applied to group “\(group)”. Agents in it pick this up within about a minute and restart themselves. Previous file kept as \(r.output.replacingOccurrences(of: "backup: ", with: "").trimmingCharacters(in: .whitespacesAndNewlines)).")
    }

    /// Wazuh 4.14 ships CIS benchmarks up to macOS 15 only. Copy the official macOS 15 policy into the
    /// group's shared folder with its version requirement relaxed to "any macOS", so newer Macs get SCA results.
    func installMacSCAPolicy(group: String) async -> (ok: Bool, message: String) {
        guard let docker = dockerPath else { return (false, "Docker not found") }
        let src = await exec(["sh", "-c", "cat /var/ossec/ruleset/sca/cis_apple_macOS_15.x.yml 2>/dev/null || cat /var/ossec/ruleset/sca/cis_apple_macOS_15.x.yml.disabled"])
        guard src.ok, src.output.contains("requirements:"), src.output.contains("checks:") else {
            return (false, "CIS macOS policy not found in the manager ruleset.")
        }
        var out: [String] = []
        var inRequirements = false
        for line in src.output.components(separatedBy: "\n") {
            if line.hasPrefix("requirements:") {
                inRequirements = true
                out += ["requirements:",
                        "  title: \"Check macOS platform (macOS 15 or later).\"",
                        "  description: \"CIS macOS 15 checks applied to newer macOS releases by \(appName).\"",
                        "  condition: any",
                        "  rules:",
                        "    - 'c:sw_vers -> r:^ProductName:\\t*\\s*macOS'",
                        ""]
                continue
            }
            if inRequirements { if line.hasPrefix("checks:") { inRequirements = false } else { continue } }
            if line.hasPrefix("  id: ") { out.append("  id: \"cis_apple_macOS_latest\""); continue }
            if line.hasPrefix("  file: ") { out.append("  file: \"\(AgentConfig.macSCAPolicyFile)\""); continue }
            if line.hasPrefix("  name: \""), line.hasSuffix("\"") {
                out.append(String(line.dropLast()) + " (applied to macOS 15 and later)\""); continue
            }
            out.append(line)
        }
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("sca-\(UUID().uuidString).yml")
        do { try out.joined(separator: "\n").write(to: tmp, atomically: true, encoding: .utf8) } catch { return (false, error.localizedDescription) }
        defer { try? FileManager.default.removeItem(at: tmp) }
        let staged = "/tmp/\(AgentConfig.macSCAPolicyFile)"
        guard await Shell.run(docker, ["cp", tmp.path, "\(managerContainer):\(staged)"]).ok else { return (false, "Copy failed") }
        let dst = "/var/ossec/etc/shared/\(group)/\(AgentConfig.macSCAPolicyFile)"
        let r = await exec(["sh", "-c", "mv \(staged) \(dst) && chown wazuh:wazuh \(dst) && chmod 660 \(dst)"])
        return r.ok ? (true, "macOS CIS policy installed.") : (false, r.output)
    }

    func removeAgent(id: String) async -> Bool {
        guard id.range(of: "^[0-9]+$", options: .regularExpression) != nil else { return false }
        let r = await exec(["/var/ossec/bin/manage_agents", "-r", id])
        append("Removed agent \(id) from the server")
        return r.ok
    }

    func agents() async -> [AgentInfo] { await agentList() ?? [] }

    /// All computers in one call, or nil if the server did not answer. "None" and "unknown" are not the same.
    func agentList() async -> [AgentInfo]? {
        guard managerRunning else { return nil }
        var out: [AgentInfo] = []
        while true {
            guard let page = try? await Response.api("/agents?limit=500&offset=\(out.count)&q=id!=000&select=id,name,ip,status,os.name,os.version,os.uname,os.platform,version,lastKeepAlive,group,group_config_status")["affected_items"] as? [[String: Any]] else { return nil }
            out += page.map { d in
                func s(_ k: String) -> String { d[k] as? String ?? "" }
                let os = d["os"] as? [String: Any] ?? [:], uname = (os["uname"] as? String ?? "").split(separator: "|").map { $0.trimmingCharacters(in: .whitespaces) }
                var a = AgentInfo(id: s("id"))
                a.name = s("name"); a.ip = s("ip"); a.version = s("version").replacingOccurrences(of: "Wazuh ", with: "")
                a.status = ["active": "Active", "disconnected": "Disconnected", "never_connected": "Never connected", "pending": "Pending"][s("status")] ?? s("status")
                a.os = ["name", "version"].compactMap { os[$0] as? String }.joined(separator: " ")
                a.platform = (os["platform"] as? String ?? "").lowercased()
                a.hostname = uname.count > 1 ? uname[1] : ""
                a.group = (d["group"] as? [String] ?? []).joined(separator: ", ")
                a.synced = d["group_config_status"] == nil ? nil : s("group_config_status") == "synced"
                a.lastKeepAlive = (try? Date(s("lastKeepAlive"), strategy: .iso8601)).flatMap { $0 < Date(timeIntervalSinceNow: 86400) ? $0 : nil }
                return a
            }
            if page.count < 500 { return out }
        }
    }

    /// Evidence that each scan type has actually run for an agent (from the indexer and manager).
    func scanEvidence(_ a: AgentInfo) async -> [(label: String, ok: Bool, detail: String)] {
        func q(_ extra: String) -> String {
            "{\"query\":{\"bool\":{\"filter\":[{\"term\":{\"agent.id\":\"\(a.id)\"}}\(extra)]}}}"
        }
        let last = (try? await Response.api("/syscheck/\(a.id)/last_scan"))?["affected_items"] as? [[String: Any]]
        let scanned = (last?.first?["end"] as? String).flatMap { try? Date($0, strategy: .iso8601) }
        let grp = { (g: String) in ",{\"term\":{\"rule.groups\":\"\(g)\"}}" }
        let pkgs = await Probe.indexerCount(index: "wazuh-states-inventory-packages-*", body: q("")) ?? 0
        let vulns = await Probe.indexerCount(index: "wazuh-states-vulnerabilities-*", body: q("")) ?? 0
        let sca = await Probe.indexerCount(index: "wazuh-alerts-*", body: q(grp("sca"))) ?? 0
        let rc = await Probe.indexerCount(index: "wazuh-alerts-*", body: q(grp("rootcheck"))) ?? 0
        let fim = await Probe.indexerCount(index: "wazuh-alerts-*", body: q(grp("syscheck"))) ?? 0
        return [
            ("File integrity (FIM)", scanned != nil,
             scanned.map { "last scan \($0.formatted(date: .abbreviated, time: .shortened)), \(fim) change alert\(fim == 1 ? "" : "s")" } ?? "no scan completed yet"),
            ("Configuration assessment (SCA)", sca > 0, sca > 0 ? "\(sca) result(s)" : "no results yet (first scan runs on start)"),
            ("Rootkit / malware (rootcheck)", rc > 0, rc > 0 ? "\(rc) event(s)" : "no events yet"),
            ("System inventory", pkgs > 0, pkgs > 0 ? "\(pkgs) packages inventoried" : "no inventory yet"),
            ("Vulnerability detection", vulns > 0 || pkgs > 0, vulns > 0 ? "\(vulns) vulnerabilities found" : (pkgs > 0 ? "inventory received, none found yet" : "waiting for inventory")),
        ]
    }
}

extension Probe {
    /// Count documents in the local indexer.
    static func indexerCount(index: String, body: String) async -> Int? {
        guard let u = URL(string: "https://localhost:9200/\(index)/_count") else { return nil }
        var req = URLRequest(url: u)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("Basic " + Data("admin:\(Credentials.indexer)".utf8).base64EncodedString(), forHTTPHeaderField: "Authorization")
        req.httpBody = Data(body.utf8)
        guard let (data, _) = try? await session.data(for: req),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        return obj["count"] as? Int
    }
}
