import SwiftUI

/// Fix findings on an agent, act on threats, and see everything that was done.
struct ResponseView: View {
    @EnvironmentObject var stack: StackManager
    @ObservedObject private var m = ResponseModel.shared
    @State private var tab = Tab.vulnerabilities
    @State private var enabled: Bool?
    @State private var enabling = false
    @State private var setupError: String?
    @State private var search = ""
    @State private var ask: Question?
    @State private var bulk = false
    @State private var shownEvidence: Evidence?

    enum Tab: String, CaseIterable { case vulnerabilities = "Vulnerabilities", settings = "Settings", threats = "Threats", processes = "Processes", startup = "Startup", accounts = "Accounts", evidence = "Evidence", log = "Fix Log" }
    struct Question: Identifiable { let id = UUID(); let title: String, text: String, button: String; let run: () async -> Void }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if !stack.managerRunning { Text("Start \(appName) to fix findings on your computers.").foregroundStyle(.secondary) }
            else if enabled == false { turnOn }
            else if enabled == true {
                top
                if let e = m.error { Label(e, systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).textSelection(.enabled) }
                if let e = setupError { Label("Setup is incomplete: \(e)", systemImage: "exclamationmark.triangle.fill").foregroundStyle(.orange).textSelection(.enabled) }
                if m.loaded, !m.ready || !m.current { install }
                Picker("", selection: $tab) { ForEach(Tab.allCases, id: \.self) { Text(label($0)).tag($0) } }.pickerStyle(.segmented).labelsHidden()
                content
            } else { ProgressView() }
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .navigationTitle("Respond")
        .task(id: stack.managerRunning) {
            guard stack.managerRunning else { return }
            enabled = await stack.remoteFixesEnabled()
            if enabled == true {
                setupError = await stack.enableRemoteFixes()   // new groups and app updates; changes nothing if up to date
                await m.load(stack)
            }
            var round = 0
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 4_000_000_000)
                round += 1
                // Keep trying while the server starts or the computer is offline.
                if enabled == true, round % 3 == 0, !m.loading, !m.loaded || !m.online { await m.load(stack) }
            }
        }
        .onChange(of: m.agentID) { Task { await m.refreshFindings() } }
        .sheet(isPresented: $bulk) { BulkView(agents: m.agents) }
        .sheet(item: $shownEvidence) { EvidenceSheet(evidence: $0, computer: m.agent?.name ?? "") }
        .alert(ask?.title ?? "", isPresented: Binding(get: { ask != nil }, set: { if !$0 { ask = nil } }), presenting: ask) { q in
            Button(q.button, role: .destructive) { Task { await q.run() } }
            Button("Cancel", role: .cancel) {}
        } message: { Text($0.text) }
    }

    private func label(_ t: Tab) -> String {
        switch t {
        case .vulnerabilities: m.loaded ? "Vulnerabilities (\(m.vulnerabilities.reduce(0) { $0 + $1.cves.count }))" : t.rawValue
        case .settings: m.loaded ? "Settings (\(m.checks.count))" : t.rawValue
        default: t.rawValue
        }
    }

    // MARK: Setup

    var turnOn: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 10) {
                Text("Remote fixes let you repair a computer from here with one click. The agent can only run the fixed list of actions that comes with this app, and every request and result is logged.")
                Text("Turning this on restarts the server for a few seconds.").foregroundStyle(.secondary)
                if let e = setupError { Text(e).foregroundStyle(.red).textSelection(.enabled) }
                Button { Task {
                    enabling = true; setupError = await stack.enableRemoteFixes(); enabling = false
                    enabled = await stack.remoteFixesEnabled(); if enabled == true { await m.load(stack) }
                } } label: { enabling ? Text("Turning on…") : Text("Turn On Remote Fixes") }
                    .buttonStyle(.borderedProminent).tint(brandGreen).disabled(enabling)
            }.padding(8)
        } label: { Label("Remote fixes are off", systemImage: "wrench.and.screwdriver") }
        .frame(maxWidth: 700)
    }

    var install: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                if let cmd = stack.agentSetupCommand(m.agent?.osFamily) {
                    Text("Run this once on \(m.agent?.name ?? "the computer") as an administrator, then press Test.")
                    Text(cmd).font(.caption.monospaced()).textSelection(.enabled).lineLimit(3)
                    HStack {
                        Button("Copy Command") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(cmd, forType: .string) }
                        Button(m.isPending("ping", "") ? "Testing…" : "Test") { Task { await m.fix("ping", "") } }.disabled(m.isPending("ping", "") || !m.online)
                    }
                } else { Text("Remote fixes are not available for Windows yet.") }
            }.padding(6).frame(maxWidth: .infinity, alignment: .leading)
        } label: { Label(m.ready ? "This computer needs the new version of the fix script" : "Allow fixes on this computer", systemImage: "lock.open") }
    }

    var recorder: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                Text("The list below is a picture taken every hour. The recorder also reports programs as they start, with who started them, plus logins and connections. It needs this for most behaviour rules.")
                if let cmd = stack.agentSetupCommand(m.agent?.osFamily, recorder: true) {
                    Text("Run this once on \(m.agent?.name ?? "the computer") as an administrator.")
                    Text(cmd).font(.caption.monospaced()).textSelection(.enabled).lineLimit(3)
                    Button("Copy Command") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(cmd, forType: .string) }
                } else {
                    Text("On Windows, install Microsoft's Sysmon. The agent already reads what it records.")
                    Link("Sysmon from Microsoft", destination: URL(string: "https://learn.microsoft.com/sysinternals/downloads/sysmon")!)
                }
            }.padding(6).frame(maxWidth: .infinity, alignment: .leading)
        } label: { Label("Programs are not recorded on this computer", systemImage: "record.circle") }
    }

    var top: some View {
        HStack(spacing: 12) {
            Picker("Computer", selection: $m.agentID) { ForEach(m.agents) { Text("\($0.name)\($0.status.hasPrefix("Active") ? "" : " (offline)")").tag($0.id) } }.frame(maxWidth: 380)
            Button { Task { await m.load(stack) } } label: { Image(systemName: "arrow.clockwise") }.disabled(m.loading).help("Refresh")
            if m.loading || !m.pending.isEmpty { ProgressView().controlSize(.small) }
            Spacer()
            Button("Several Computers…") { bulk = true }
            Button("Scan Again") { Task { await m.fix("rescan", "") } }.disabled(!can || m.isPending("rescan", ""))
            if m.isolated { Button("Release from Isolation") { Task { await m.fix("release", "") } }.disabled(!can || m.isPending("release", "")) }
            else {
                Button("Isolate…", role: .destructive) {
                    let local = m.agent?.hostname == ProcessInfo.processInfo.hostName || m.agent?.name == ProcessInfo.processInfo.hostName
                    ask = Question(title: "Isolate \(m.agent?.name ?? "")?", text: (local ? "This is the Mac you are using. It will lose internet access, including for other apps. " : "") + "It can only reach the \(appName) server until you release it or it restarts.", button: "Isolate") { await m.fix("isolate", "") }
                }.disabled(!can || m.isPending("isolate", ""))
            }
        }
    }
    private var can: Bool { m.online && m.ready }

    // MARK: Lists

    @ViewBuilder var content: some View {
        switch tab {
        case .vulnerabilities:
            let n = Set(m.vulnerabilities.filter { $0.fixable && m.outcome("update-packages", $0.package) == nil }.map(\.package)).count
            fixAll(n, "Update \(n) programs", "Programs are updated to the newest version from the computer's own update source. Services that use them may restart.") { await m.fixAllPackages() }
            list(m.vulnerabilities, empty: "The scanner found no vulnerabilities.") { v in
                let used = v.cves.filter(m.exploited.contains)
                row(badge: used.isEmpty ? v.worst : "In attacks", title: "\(v.package) \(v.version)", detail: (used.isEmpty ? "" : "Attackers are known to use \(used.prefix(3).joined(separator: ", ")). ") + "\(v.cves.count) known: " + v.cves.prefix(4).joined(separator: ", ") + (v.cves.count > 4 ? "…" : ""), advice: v.fixable ? nil : v.advice) {
                    if v.fixable { button("Fix", "update-packages", v.package) } else { manual }
                }
            }
        case .settings:
            let n = m.checks.filter { c in c.setting.map { m.outcome("setting", $0) == nil } ?? false }.count
            fixAll(n, "Fix \(n) settings", "Files that are changed are backed up on the computer first.") { await m.fixAllSettings() }
            list(m.checks, empty: "No failed checks.") { c in
                row(badge: nil, title: c.title, detail: c.setting == nil ? String(c.remediation.prefix(220)) : "Check \(c.id)", advice: nil) {
                    if let s = c.setting { button("Fix", "setting", s) } else { manual }
                }
            }
        case .threats:
            if m.threats.reduce(0, { $0 + $1.count }) >= Response.threatLimit { Text("This computer sent very many alerts. Only the newest \(Response.threatLimit) are listed; use Hunt for older ones.").foregroundStyle(.secondary) }
            list(m.threats, empty: "No threats in the last 7 days.") { t in
                row(badge: "Level \(t.level)", title: t.title, detail: ([t.path, t.address].compactMap { $0 } + [t.time.formatted(date: .abbreviated, time: .shortened)] + (t.count > 1 ? ["\(t.count) times"] : [])).joined(separator: " · "), advice: t.detail.isEmpty ? nil : t.detail) {
                    if let p = t.path, let h = t.sha256 { button("Quarantine", "quarantine", "\(h):\(p)", confirm: "Move \(p) to quarantine? Programs that need it stop working until you restore it from the Fix Log.") }
                    if let a = t.address { button("Block Address", "block-address", a, confirm: "Block all traffic to and from \(a)?") }
                }
            }
        case .processes:
            if m.loaded, !m.recording { recorder }
            TextField("Search", text: $search).textFieldStyle(.roundedBorder).frame(maxWidth: 300)
            list(m.processes.filter { search.isEmpty || ($0.name + $0.command).localizedCaseInsensitiveContains(search) }, empty: "No processes. The list is updated every hour.") { p in
                row(badge: nil, title: "\(p.name) (\(p.pid))", detail: p.command, advice: nil) { button("Stop", "stop-process", "\(p.pid):\(p.name)", confirm: "Stop \(p.name)? Unsaved work in it is lost.") }
            }
        case .startup:
            list(m.startup, empty: "No startup items in the standard places. The list is updated every hour.") { s in
                row(badge: nil, title: (s.path as NSString).lastPathComponent, detail: s.path, advice: s.program.isEmpty ? nil : s.program) { button("Turn Off", "disable-startup", s.path, confirm: "It stops now and no longer starts by itself. You can turn it on again from the Fix Log.") }
            }
        case .accounts:
            list(m.accounts, empty: "No accounts found. The list is updated every hour.") { a in
                row(badge: a.admin ? "Admin" : nil, title: a.name, detail: a.fullName, advice: nil) { button("Lock", "disable-user", a.name, confirm: "\(a.name) is signed out at once, loses unsaved work, and cannot log in until you unlock the account from the Fix Log.") }
            }
        case .evidence:
            Text("Collects running programs, connections, logins, startup items, recent files and nearby devices. Nothing on the computer is changed.").foregroundStyle(.secondary)
            HStack { button("Collect Evidence", "collect", "") }
            list(m.evidence, empty: "Nothing collected yet.") { e in
                row(badge: nil, title: e.time.formatted(date: .abbreviated, time: .standard), detail: e.parts.map(\.name).joined(separator: ", "), advice: nil) { Button("Open") { shownEvidence = e } }
            }
        case .log:
            let entries = m.log.filter { $0.status != "running" }
            if entries.count > 200 { Text("The newest 200 entries. Older ones are in Hunt.").foregroundStyle(.secondary) }
            list(Array(entries.prefix(200)), empty: "Nothing has been fixed yet.") { e in
                row(badge: status(e.status), title: "\(actionName(e.action)) \(shown(e))", detail: "\(e.agent) · \(e.time.formatted(date: .abbreviated, time: .standard)) · \(e.message)", advice: e.after.isEmpty || e.action == "ping" ? nil : "\(e.before.isEmpty ? "" : e.before + " → ")\(e.after)") {
                    if e.agentID == m.agentID, e.status == "fixed", e.action == "quarantine", m.outcome("restore", e.request) != "fixed" { button("Restore", "restore", e.request) }
                    if e.agentID == m.agentID, e.status == "fixed", e.action == "disable-user", latest(e, ["disable-user", "enable-user"]) { button("Unlock", "enable-user", e.target) }
                    if e.agentID == m.agentID, e.status == "fixed", e.action == "disable-startup", latest(e, ["disable-startup", "enable-startup"]) { button("Turn On", "enable-startup", e.target) }
                    if e.agentID == m.agentID, e.status == "fixed", e.action == "block-address", m.log.first(where: { $0.agentID == m.agentID && $0.target == e.target && $0.status == "fixed" })?.id == e.id { button("Unblock", "unblock-address", e.target) }
                }
            }
        }
    }

    /// Without the checksum of a file, and with the file instead of the request that is undone.
    private func shown(_ e: FixEntry) -> String {
        if e.action == "quarantine", e.target.count > 65 { return String(e.target.dropFirst(65)) }
        if e.action == "restore", let q = m.log.first(where: { $0.request == e.target && $0.target.count > 65 }) { return String(q.target.dropFirst(65)) }
        return e.target
    }
    /// No later change of the same thing.
    private func latest(_ e: FixEntry, _ actions: [String]) -> Bool { m.log.first { $0.agentID == e.agentID && actions.contains($0.action) && $0.target == e.target && $0.status == "fixed" }?.id == e.id }

    private func list<T: Identifiable, R: View>(_ items: [T], empty: String, @ViewBuilder row: @escaping (T) -> R) -> some View {
        List { if items.isEmpty { Text(m.loaded ? empty : m.loading ? "Loading…" : "Not loaded. Trying again shortly.").foregroundStyle(.secondary) }; ForEach(items) { row($0) } }.listStyle(.inset).clipShape(RoundedRectangle(cornerRadius: 8))
    }
    @ViewBuilder private func fixAll(_ n: Int, _ title: String, _ text: String, _ run: @escaping () async -> Void) -> some View {
        if n > 0 {
            Button(title) { ask = Question(title: "\(title) on \(m.agent?.name ?? "")?", text: text, button: "Fix All", run: run) }
                .buttonStyle(.borderedProminent).tint(brandGreen).disabled(!can || !m.pending.isEmpty)
        }
    }
    private func row<A: View>(badge: String?, title: String, detail: String, advice: String?, @ViewBuilder actions: () -> A) -> some View {
        HStack(alignment: .top, spacing: 12) {
            if let badge { Text(badge).font(.caption.weight(.semibold)).foregroundStyle(color(badge)).frame(width: 78, alignment: .leading) }
            VStack(alignment: .leading, spacing: 2) {
                Text(title).fontWeight(.medium).lineLimit(2)
                if !detail.isEmpty { Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(2) }
                if let advice { Text(advice).font(.caption).foregroundStyle(.secondary).lineLimit(3) }
            }.textSelection(.enabled)
            Spacer()
            actions()
        }.padding(.vertical, 4)
    }
    private var manual: some View { Text("By hand").font(.caption).foregroundStyle(.secondary) }

    @ViewBuilder private func button(_ title: String, _ action: String, _ target: String, confirm: String? = nil) -> some View {
        let done = m.outcome(action, target)
        if m.isPending(action, target) { ProgressView().controlSize(.small) }
        else {
            // These can be repeated; an old result says nothing about now.
            let again = action.hasSuffix("block-address") || action.hasSuffix("able-user") || action.hasSuffix("able-startup") || action == "collect"
            if let done, !again { Text(status(done)).font(.caption.weight(.medium)).foregroundStyle(color(status(done))).help(m.result(action, target)?.message ?? "") }
            if done != "fixed" || again || ["setting", "update-packages"].contains(action) {
                Button(done == nil ? title : (action == "setting" || action == "update-packages" ? "Try Again" : title)) {
                    if let confirm { ask = Question(title: "\(title)?", text: confirm, button: title) { await m.fix(action, target) } }
                    else { Task { await m.fix(action, target) } }
                }.disabled(!can)
            }
        }
    }

    private func status(_ s: String) -> String {
        ["fixed": "Done", "failed": "Failed", "no_update": "No update yet", "not_applicable": "Not needed", "requested": "Requested"][s] ?? s
    }
    private func actionName(_ a: String) -> String {
        ["update-packages": "Update", "setting": "Setting", "quarantine": "Quarantine", "restore": "Restore", "stop-process": "Stop process", "block-address": "Block", "unblock-address": "Unblock",
         "isolate": "Isolate", "release": "Release from isolation", "rescan": "Scan again", "ping": "Test",
         "disable-user": "Lock account", "enable-user": "Unlock account", "disable-startup": "Turn off", "enable-startup": "Turn on", "collect": "Collect evidence", "neighbours": "Look for devices"][a] ?? a
    }
    private func color(_ s: String) -> Color {
        switch s { case "Critical", "Failed", "In attacks": .red; case "High": .orange; case "Medium", "No update yet": .yellow; case "Done": .green; default: .secondary }
    }
}
