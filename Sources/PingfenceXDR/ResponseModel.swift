import CryptoKit
import Foundation

/// Server-side setup of remote fixes.
extension StackManager {
    private var responseDir: URL? { Bundle.main.url(forResource: "stack", withExtension: nil)?.appendingPathComponent("response") }

    /// Put the log rules on the server and the agent script in every group's shared folder, which agents download.
    func enableRemoteFixes() async -> String? {
        guard let docker = dockerPath, managerRunning, let dir = responseDir else { return "Start \(appName) first." }
        // Own folder and a lock, so two copies of the app cannot disturb each other.
        let tmp = "/tmp/pingfence-\(UUID().uuidString)", xdr = dir.deletingLastPathComponent().appendingPathComponent("xdr")
        let made = await Shell.run(docker, ["exec", managerContainer, "mkdir", tmp])
        guard made.ok else { return made.output }
        for from in [dir.path + "/.", xdr.appendingPathComponent("rules").path + "/.", xdr.appendingPathComponent("pingfence-sensor").path] {
            let copy = await Shell.run(docker, ["cp", from, "\(managerContainer):\(tmp)/"])
            guard copy.ok else { _ = await Shell.run(docker, ["exec", managerContainer, "rm", "-rf", tmp]); return copy.output }
        }
        let r = await Shell.run(docker, ["exec", managerContainer, "sh", "-c", """
        lock=/tmp/pingfence-response.lock; n=0
        until mkdir $lock 2>/dev/null; do n=$((n+1)); [ $n -gt 120 ] && break; sleep 1; done   # take over a lock left by a crash
        trap 'rm -rf \(tmp) $lock' EXIT
        # The server image has neither cmp nor flock.
        same() { [ -f "$2" ] && [ "$(sha256sum < "$1")" = "$(sha256sum < "$2")" ]; }
        set -e
        cd /var/ossec/etc
        # Everything in a shared folder is sent to the computers, so backups are kept elsewhere.
        mkdir -p pingfence-backup
        for b in shared/*/agent.conf.bak-*; do if [ -f "$b" ]; then mv "$b" "pingfence-backup/$(basename "$(dirname "$b")")-$(basename "$b")"; fi; done
        # The server only hands out text files, so the recorder is sent as base64.
        base64 \(tmp)/pingfence-sensor > \(tmp)/pingfence-sensor.b64
        for g in shared/*/; do for f in \(Response.script) pingfence-setup.sh pingfence-sensor.b64; do
          same \(tmp)/$f "$g$f" || install -o wazuh -g wazuh -m 660 \(tmp)/$f "$g$f"
        done; done
        extend() { # group folder, text that shows it is there already; the addition is read from stdin
          c="${1}agent.conf"; cat > \(tmp)/add
          if [ ! -f "$c" ] || grep -qF "$2" "$c"; then return 0; fi
          cat "$c" \(tmp)/add > \(tmp)/agent.conf
          if /var/ossec/bin/verify-agent-conf -f \(tmp)/agent.conf 2>&1 | grep -q ERROR; then echo "The settings of group $1 could not be extended"; exit 1; fi
          cp -p "$c" "pingfence-backup/$(basename "$1")-agent.conf.bak-$(date +%Y%m%d-%H%M%S)"
          cat \(tmp)/agent.conf > "$c"
        }
        for g in shared/*/; do
          # Mac agents do not always read the file that fix results are written to.
          extend "$g" Ossec/logs/active-responses.log <<'X'

        <!-- Pingfence XDR: results of remote fixes -->
        <agent_config os="Darwin">
          <localfile>
            <log_format>syslog</log_format>
            <location>/Library/Ossec/logs/active-responses.log</location>
          </localfile>
        </agent_config>
        X
          extend "$g" pingfence-sensor.log <<'X'

        <!-- Pingfence XDR: the recorder, and a watch on the agent's own programs -->
        <agent_config os="Darwin">
          <localfile>
            <log_format>json</log_format>
            <location>/Library/Ossec/logs/pingfence-sensor.log</location>
          </localfile>
          <syscheck>
            <directories check_all="yes">/Library/Ossec/bin,/Library/Ossec/active-response/bin,/Library/Application Support/PingfenceXDR</directories>
          </syscheck>
        </agent_config>
        <agent_config os="Linux">
          <syscheck>
            <directories check_all="yes" realtime="yes">/var/ossec/bin,/var/ossec/active-response/bin</directories>
          </syscheck>
        </agent_config>
        X
        done
        sum() { sha256sum "$1" | cut -c1-64; }
        sed -i "s/FIX_CHECKSUM/$(sum \(tmp)/\(Response.script))/; s/SENSOR_CHECKSUM/$(sum \(tmp)/pingfence-sensor)/" \(tmp)/pingfence_sensor_rules.xml
        mkdir \(tmp)/old; new=""
        for f in \(tmp)/pingfence_*_rules.xml; do n=$(basename $f)
          if same $f rules/$n; then continue; fi
          if [ -f rules/$n ]; then cp -p rules/$n \(tmp)/old/; fi
          install -o wazuh -g wazuh -m 660 $f rules/$n; new="$new $n"
        done
        if [ -n "$new" ]; then
          if ! /var/ossec/bin/wazuh-analysisd -t; then for n in $new; do if [ -f \(tmp)/old/$n ]; then cp -p \(tmp)/old/$n rules/; else rm rules/$n; fi; done; exit 1; fi
          /var/ossec/bin/wazuh-control restart
          echo changed
        fi
        """], timeout: 240)
        if !r.ok { append("✖ Remote fixes could not be turned on") } else if r.output.hasSuffix("changed\n") || r.output.hasSuffix("changed") { append("Remote fixes are turned on") }
        return r.ok ? nil : String(r.output.suffix(500))
    }

    func remoteFixesEnabled() async -> Bool {
        guard let docker = dockerPath, managerRunning else { return false }
        return await Shell.run(docker, ["exec", managerContainer, "test", "-f", "/var/ossec/etc/rules/pingfence_response_rules.xml"]).ok
    }

    /// Command an administrator runs once on an agent. It only runs files that are exactly the ones in this app.
    func agentSetupCommand(_ os: AgentOS?, recorder: Bool = false) -> String? {
        guard let os, os != .windows, let dir = responseDir else { return nil }
        func sum(_ u: URL) -> String? { (try? Data(contentsOf: u)).map { SHA256.hash(data: $0).map { String(format: "%02x", $0) }.joined() } }
        let sensor = dir.deletingLastPathComponent().appendingPathComponent("xdr/pingfence-sensor")
        guard let setup = sum(dir.appendingPathComponent("pingfence-setup.sh")), let part = recorder ? (os == .macOS ? sum(sensor) : "-") : sum(dir.appendingPathComponent(Response.script)) else { return nil }
        let mac = os == .macOS
        return "sudo sh -c 't=$(mktemp) && cp \(mac ? "/Library/Ossec" : "/var/ossec")/etc/shared/pingfence-setup.sh $t && echo \"\(setup)  $t\" | \(mac ? "shasum -a 256" : "sha256sum") -c - >/dev/null 2>&1 && sh $t \(recorder ? "recorder" : "fixes") \(part) || { echo \"Not finished. If nothing else is shown above, the agent is still downloading the files: wait a minute and run this again.\"; false; }; r=$?; rm -f $t; exit $r'"
    }
}

@MainActor
final class ResponseModel: ObservableObject {
    static let shared = ResponseModel()      // so fixes are followed to their end after the page is left
    @Published var agents: [AgentInfo] = []
    @Published var agentID = "" { didSet { if oldValue != agentID { clear() } } }
    @Published var vulnerabilities: [Vulnerability] = []
    @Published var checks: [FailedCheck] = []
    @Published var threats: [Threat] = []
    @Published var processes: [RunningProcess] = []
    @Published var log: [FixEntry] = []
    @Published var startup: [StartupItem] = []
    @Published var accounts: [Account] = []
    @Published var evidence: [Evidence] = []
    @Published var recording = false
    @Published var exploited: Set<String> = []      // vulnerabilities that attackers are known to use
    @Published var error: String?
    @Published var loading = false
    /// False until the lists below really came from the server. An empty list then means "nothing found".
    @Published private(set) var loaded = false
    @Published private(set) var pending: [String: Pending] = [:]   // by request id
    private var rescanNeeded: Set<String> = []   // agent ids
    private var lastDone = Date.distantPast

    struct Pending { let action: String, target: String, agent: AgentInfo; var sent: Date?; var repeated: Date? }

    var agent: AgentInfo? { agents.first { $0.id == agentID } }
    var online: Bool { agent?.status.hasPrefix("Active") == true }
    /// The agent has answered before, so the script is installed there.
    var ready: Bool { log.contains { $0.agentID == agentID && !$0.fromServer } }
    var isolated: Bool { log.first { $0.agentID == agentID && $0.status == "fixed" && ["isolate", "release"].contains($0.action) }?.action == "isolate" }

    private func clear() { vulnerabilities = []; checks = []; threats = []; processes = []; startup = []; accounts = []; evidence = []; error = nil; loaded = false }
    /// The script on the computer knows all actions of this app version.
    var current: Bool { log.first { $0.agentID == agentID && $0.action == "ping" && $0.status == "fixed" }?.before == Response.scriptVersion }


    func load(_ stack: StackManager) async {
        loading = true; defer { loading = false }
        agents = await stack.agents()
        if agent == nil { agentID = agents.first { $0.status.hasPrefix("Active") }?.id ?? agents.first?.id ?? "" }
        if agents.isEmpty { loaded = false; error = "The server returned no computers. It may still be starting. If you have none yet, add one under Deploy Agents."; return }
        await refreshFindings()
    }

    func refreshFindings() async {
        let id = agentID
        guard !id.isEmpty else { return }
        do {
            async let v = Response.vulnerabilities(agent: id), c = Response.failedChecks(agent: id)
            async let t = Response.threats(agent: id), p = Response.processes(agent: id), l = Response.log()
            async let s = Response.startupItems(agent: id), a = Response.accounts(agent: id, linux: agent?.osFamily != .macOS), e = Response.evidence(agent: id), k = Response.exploited(), rec = Response.recording(agent: id)
            let r = try await (v, c, t, p, l), r2 = try await (s, a, e, k, rec)
            guard id == agentID else { return }
            (vulnerabilities, checks, threats, processes, log) = r
            (startup, accounts, evidence, exploited, recording) = r2
            error = nil
            loaded = true
        } catch { if id == agentID { loaded = false; self.error = "The findings could not be loaded. " + error.localizedDescription } }
    }

    func isPending(_ action: String, _ target: String) -> Bool {
        pending.values.contains { $0.agent.id == agentID && $0.action == action
            && ($0.target == target || (action == "update-packages" && $0.target.split(separator: ",").contains(Substring(target)))) }
    }

    /// Latest result for one finding on the selected agent.
    func result(_ action: String, _ target: String) -> FixEntry? {
        log.first { $0.agentID == agentID && $0.isFinal && $0.action == action
            && ($0.target == target || (action == "update-packages" && $0.target.split(separator: ",").contains(Substring(target)))) }
    }
    /// In a group update only the packages named in the result really changed.
    func outcome(_ action: String, _ target: String) -> String? {
        guard let r = result(action, target) else { return nil }
        // The scan runs again after a fix. What is still or again listed an hour later is offered again.
        if ["setting", "update-packages"].contains(action), Date().timeIntervalSince(r.time) > 3600 { return nil }
        if action == "update-packages", r.status == "fixed", !r.after.split(separator: " ").contains(where: { $0.hasPrefix(target + "=") }) { return "no_update" }
        return r.status
    }

    func fix(_ action: String, _ target: String, on other: AgentInfo? = nil) async {
        guard let agent = other ?? agent, other != nil || !isPending(action, target) else { return }
        let id = UUID().uuidString.lowercased()
        pending[id] = Pending(action: action, target: target, agent: agent)
        do {
            error = nil
            try await Response.run(id, action, target: target, agent: agent)
            pending[id]?.sent = Date()
        } catch {
            pending[id] = nil
            self.error = "Not started: \(error.localizedDescription)" }
    }

    func fixAllPackages() async {
        // One update run for all of them, in groups short enough for one message.
        let names = Array(Set(vulnerabilities.filter { $0.fixable && outcome("update-packages", $0.package) == nil }.map(\.package))).sorted()
        for start in stride(from: 0, to: names.count, by: 40) { await fix("update-packages", names[start..<min(start + 40, names.count)].joined(separator: ",")) }
    }
    func fixAllSettings() async {
        for c in checks { if let s = c.setting, outcome("setting", s) == nil { await fix("setting", s) } }
    }

    /// Called every few seconds while the app runs.
    func poll() async {
        if pending.isEmpty {
            // One new scan a minute after the last fix. It restarts the agent, which would delay further fixes.
            if !rescanNeeded.isEmpty, Date().timeIntervalSince(lastDone) > 60 {
                let due = agents.filter { rescanNeeded.contains($0.id) }
                rescanNeeded = []
                for a in due { await fix("rescan", "", on: a) }
            }
            return
        }
        guard let fresh = try? await Response.log() else { return }
        log = fresh
        for (id, p) in pending {
            if let done = fresh.first(where: { $0.request == id && $0.isFinal }) {
                pending[id] = nil
                if done.status == "fixed", ["setting", "update-packages"].contains(done.action) { rescanNeeded.insert(p.agent.id) }
                lastDone = Date()
            } else if let sent = p.sent, Date().timeIntervalSince(sent) > (fresh.contains { $0.request == id && $0.status == "running" } ? 2400 : 120) {
                pending[id] = nil
                await Response.giveUp(id, p.action, target: p.target, agent: p.agent, message: "No answer from the computer")
                error = "\(p.agent.name) did not answer. Check that it is online and that remote fixes are installed on it."
            }
        }
        for (id, p) in pending where !fresh.contains(where: { $0.request == id && $0.status == "running" }) {
            // Accepted by the server, but nothing has started: the agent was probably restarting.
            guard let last = p.repeated ?? p.sent, Date().timeIntervalSince(last) > 15 else { continue }
            pending[id]?.repeated = Date()
            try? await Response.deliver(id, p.action, target: p.target, agent: p.agent)
        }
        if pending.isEmpty { await refreshFindings() }
    }
}
