// Pingfence recorder for macOS. Runs as root, started by launchd. Reads events from Apple's eslogger, keeps what matters
// for security, and writes one short JSON line for each to a log that the agent sends to the server.
import CryptoKit
import Foundation

let events = ["exec", "btm_launch_item_add", "xp_malware_detected", "gatekeeper_user_override", "profile_add", "kextload", "openssh_login", "screensharing_attach",
              "login_login", "sudo", "su", "od_create_user", "od_group_add", "od_modify_password"]
let arguments = CommandLine.arguments
func option(_ name: String) -> String? { arguments.firstIndex(of: name).flatMap { arguments.indices.contains($0 + 1) ? arguments[$0 + 1] : nil } }
let logPath = option("--log") ?? "/Library/Ossec/logs/pingfence-sensor.log"
let maxLog: UInt64 = 20_000_000, repeatAfter: TimeInterval = 3600, perMinute = 600, perProgram = 60

final class Writer {
    private var handle: FileHandle?, minute = 0, written = 0, counts: [String: Int] = [:], dropped: [String: Int] = [:]
    /// Whether there is room for one more event of this program. If not, it is counted as left out.
    func hasRoom(_ program: String) -> Bool {
        newMinute()
        if written < perMinute, counts[program, default: 0] < perProgram { return true }
        dropped[program, default: 0] += 1; return false
    }
    private func newMinute() {
        let m = Int(Date().timeIntervalSince1970 / 60)
        if m != minute {
            let lost = dropped; minute = m; written = 0; counts = [:]; dropped = [:]
            if let most = lost.max(by: { $0.value < $1.value }) {
                write(["event": "limit", "detail": "\(lost.values.reduce(0, +)) events were left out in one minute, most of them from \(most.key)"], important: true)
            }
        }
    }
    func write(_ fields: [String: String], important: Bool = false) {
        newMinute()
        // One busy program has its own limit, so it cannot hide what the others do. Important events are always written and take no room.
        if !important { written += 1; counts[fields["process"] ?? "", default: 0] += 1 }
        guard let d = try? JSONSerialization.data(withJSONObject: ["sensor": fields], options: [.withoutEscapingSlashes, .sortedKeys]) else { return }
        rotate()
        if handle == nil {
            if !FileManager.default.fileExists(atPath: logPath) { FileManager.default.createFile(atPath: logPath, contents: nil, attributes: [.posixPermissions: 0o640]) }
            handle = FileHandle(forWritingAtPath: logPath); _ = try? handle?.seekToEnd()
        }
        try? handle?.write(contentsOf: d + Data("\n".utf8))
    }
    private func rotate() {
        guard let size = try? handle?.offset(), size > maxLog else { return }
        try? handle?.close(); handle = nil
        try? FileManager.default.removeItem(atPath: logPath + ".1"); try? FileManager.default.moveItem(atPath: logPath, toPath: logPath + ".1")
    }
}
let out = Writer()

// ---- helpers

func dig(_ v: Any?, _ path: String...) -> Any? { path.reduce(v) { ($0 as? [String: Any])?[$1] } }
func text(_ v: Any?) -> String { v is NSNull || v == nil ? "" : (v as? String) ?? "\(v!)" }
let secrets: [(NSRegularExpression, String)] = [
    (#"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"#, "***"),
    (#"\b(?:gh[pousr]_\w{20,}|github_pat_\w{20,}|glpat-[\w-]{15,}|sk-[\w-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[abeprs]-[\w-]{10,}|AIza[\w-]{30,}|eyJ[\w-]{10,}\.[\w-]+(?:\.[\w-]+)?)"#, "***"),
    (#"(://[^/\s:@]*:)[^@\s/]+@"#, "$1***@"),
    (#"((?:^|\s)(?:-[a-zA-Z]*[uU]|--user|--proxy-user)[ =]?["']?[^\s:+]+:)\S+"#, "$1***"),
    (#"(\b(?:mysql|mysqldump|mysqladmin|mariadb)\b[^|;\n]*?\s-p)[^\s]+"#, "$1***"),
    (#"(pwd=)\S+"#, "$1***"),
    (#"(\b(?:docker|podman|helm|nerdctl)\b[^|;\n]*?\blogin\b[^|;\n]*?\s-p[ =]?)\S+"#, "$1***"),
    (#"(\bsecurity\s+(?:unlock-keychain|create-keychain|set-keychain-password|add-(?:generic|internet)-password|import|export|set-key-partition-list)\b[^|;\n]*?\s-[pPwko] ?)\S+"#, "$1***"),
    (#"(\b(?:zip|unzip|agent-auth|7zz?|7za|redis-cli|ldap\w+|mongo\w*)\b[^|;\n]*?\s-[pPaw] ?)\S+"#, "$1***"),
    (#"((?:cookie:|[?&](?:key|sig|signature|code)=|oauth2-bearer\s|-setairportnetwork\s+\S+\s+\S+\s)\s*)[^\s&]+"#, "$1***"),
    (#"(\bsshpass\s+-p\s*)\S+"#, "$1***"),
    (#"((?:pass(?:word|wd)?|secret|token|api[-_]?key|private[-_]?key|authorization)[^\s=:]{0,12}[\s=:]+)(?:(?:bearer|basic|token|apikey|digest)\s+)?(?:"[^"]*"?|'[^']*'?|\S+)"#, "$1***"),
].map { (try! NSRegularExpression(pattern: $0.0, options: .caseInsensitive), $0.1) }
/// A command line can hold a password. Values in the usual forms are taken out before anything is written.
func hidden(_ s: String) -> String {
    secrets.reduce(String(s.prefix(8000))) { t, r in r.0.stringByReplacingMatches(in: t, range: NSRange(t.startIndex..., in: t), withTemplate: r.1) }
}
func userName(_ uid: Any?) -> String {
    guard let n = uid as? Int, let p = getpwuid(uid_t(truncatingIfNeeded: n)) else { return "" }
    return String(cString: p.pointee.pw_name)
}
func info(_ pid: Int32) -> (path: String, parent: Int32)? {
    var b = proc_bsdinfo(), buf = [CChar](repeating: 0, count: 4096)
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &b, Int32(MemoryLayout<proc_bsdinfo>.size)) > 0 else { return nil }
    let n = proc_pidpath(pid, &buf, 4096)
    return (n > 0 ? String(cString: buf) : withUnsafeBytes(of: b.pbi_name) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }, Int32(b.pbi_ppid))
}
var started: [Int32: (path: String, parent: Int32)] = [:]      // so parents that already ended are still known
/// Parents from the first program down, for example "launchd > Terminal > zsh".
func lineage(_ parent: Int32) -> (direct: String, chain: String) {
    var pid = parent, names: [String] = []
    while pid > 0, names.count < 10, let p = info(pid) ?? started[pid] { names.append(p.path); if pid == 1 { break }; pid = p.parent }
    return (names.first ?? "", names.reversed().map { ($0 as NSString).lastPathComponent }.joined(separator: " > "))
}
var checksums: [String: (stamp: String, sum: String)] = [:]
func checksum(_ path: String) -> String {
    guard let a = try? FileManager.default.attributesOfItem(atPath: path), let size = a[.size] as? Int, size < 200_000_000 else { return "" }
    let stamp = "\(a[.modificationDate] ?? "")\(size)"
    if let c = checksums[path], c.stamp == stamp { return c.sum }
    guard let d = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe) else { return "" }
    let sum = SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined()
    if checksums.count > 5000 { checksums = [:] }
    checksums[path] = (stamp, sum); return sum
}
var recent: [String: Date] = [:]
/// The same program with the same arguments and parent is recorded once an hour.
func isNew(_ key: String) -> Bool {
    let now = Date()
    if let t = recent[key], now.timeIntervalSince(t) < repeatAfter { return false }
    if recent.count > 20_000 { recent = recent.filter { now.timeIntervalSince($0.value) < repeatAfter }; if recent.count > 20_000 { recent = [:] } }
    recent[key] = now; return true
}

// ---- events

func handle(_ line: Data) {
    guard let m = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any], let e = m["event"] as? [String: Any], let kind = e.keys.first, let d = e[kind] as? [String: Any] else { return }
    let actor = m["process"], actorPath = text(dig(actor, "executable", "path"))
    var f = ["event": kind, "time": text(m["time"]), "process": actorPath, "user": userName(dig(actor, "audit_token", "euid"))]
    if let ok = d["success"] as? Bool { f["success"] = ok ? "yes" : "no" }
    switch kind {
    case "exec":
        let t = d["target"], path = text(dig(t, "executable", "path"))
        guard !path.isEmpty else { return }
        let args = (d["args"] as? [Any] ?? []).map(text), pid = Int32(truncatingIfNeeded: dig(t, "audit_token", "pid") as? Int ?? 0), parent = Int32(truncatingIfNeeded: dig(t, "ppid") as? Int ?? 0)
        if started.count > 20_000 { started = [:] }
        started[pid] = (path, parent)
        // A short-lived subshell can be gone already. Then the program it was before, and the app responsible for it, say where it came from.
        var from = lineage(parent)
        if from.direct.isEmpty {
            let app = Int32(truncatingIfNeeded: dig(actor, "responsible_audit_token", "pid") as? Int ?? 0), chain = app > 0 && app != pid ? lineage(app).chain : ""
            from = (actorPath == path ? "" : actorPath, ([chain, "…"] + (actorPath.isEmpty || actorPath == path ? [] : [(actorPath as NSString).lastPathComponent])).filter { !$0.isEmpty }.joined(separator: " > "))
        }
        // The agent's own rootkit check starts ps once for every process number.
        if from.direct == "/Library/Ossec/bin/wazuh-syscheckd", args.joined(separator: " ").range(of: #"^(sh -c )?/bin/ps -p \d+( > /dev/null 2>&1)?$"#, options: .regularExpression) != nil { return }
        guard out.hasRoom(path) else { return }      // first, so an event that is left out is not taken for a known one later
        guard isNew("\(path)\u{0}\(args.joined(separator: " "))\u{0}\(from.direct)") else { return }
        let apple = dig(t, "is_platform_binary") as? Bool ?? false, team = text(dig(t, "team_id")), id = text(dig(t, "signing_id"))
        f["process"] = path; f["command"] = String(hidden(args.joined(separator: " ")).prefix(4000)); f["parent"] = from.direct; f["lineage"] = from.chain
        f["pid"] = "\(pid)"; f["ppid"] = "\(parent)"; f["user"] = userName(dig(t, "audit_token", "euid")); f["folder"] = text(dig(d, "cwd", "path"))
        // CS_ADHOC (0x2) counts as unsigned: anyone can make such a signature.
        let flags = dig(t, "codesigning_flags") as? Int ?? 0
        f["signed"] = apple ? "apple" : team.isEmpty || flags & 0x2 != 0 || id.isEmpty ? "no" : team
        if !apple { f["sha256"] = checksum(path) }
        if let s = d["script"] as? [String: Any] { f["script"] = text(s["path"]) }
    case "btm_launch_item_add":
        f["file"] = text(dig(d, "item", "item_url")).replacingOccurrences(of: "file://", with: "").removingPercentEncoding ?? ""
        f["detail"] = text(d["executable_path"]); f["parent"] = text(dig(d, "app", "executable", "path"))
    case "xp_malware_detected": f["file"] = text(d["detected_path"]); f["detail"] = text(d["malware_identifier"])
    case "gatekeeper_user_override":
        f["file"] = text(dig(d, "file", "file", "path")); if f["file"]!.isEmpty { f["file"] = text(dig(d, "file", "file_path")) }
        f["sha256"] = text(d["sha256"])
    case "profile_add": f["detail"] = [text(dig(d, "profile", "display_name")), text(dig(d, "profile", "identifier"))].filter { !$0.isEmpty }.joined(separator: " ")
    case "kextload": f["detail"] = text(d["identifier"])
    case "openssh_login": f["user"] = text(d["username"]); f["remote_ip"] = text(d["source_address"]); f["detail"] = text(d["result_type"])
    case "screensharing_attach": f["user"] = text(d["authentication_username"]); f["remote_ip"] = text(d["source_address"])
    case "login_login": f["user"] = text(d["username"]); f["detail"] = text(d["failure_message"])
    case "sudo": f["user"] = text(d["from_username"]); f["detail"] = "to " + text(d["to_username"]); f["command"] = String(hidden(text(d["command"])).prefix(2000))
    case "su": f["user"] = text(d["from_username"]); f["detail"] = "to " + text(d["to_username"])
    case "od_create_user": f["detail"] = text(d["user_name"])
    case "od_group_add": f["detail"] = text(dig(d, "member", "member_value")) + " to " + text(d["group_name"])
    case "od_modify_password": f["detail"] = text(d["account_name"])
    default: break
    }
    out.write(f.filter { !$0.value.isEmpty }, important: kind != "exec")
}

/// eslogger does not report network traffic, so open connections are listed every 30 seconds. Shorter ones can be missed.
func connections() {
    let p = Process(), pipe = Pipe()
    p.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof"); p.arguments = ["-nP", "-iTCP", "-sTCP:ESTABLISHED", "-FpnL"]
    p.standardOutput = pipe; p.standardError = FileHandle.nullDevice
    guard (try? p.run()) != nil else { return }
    let lines = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).split(separator: "\n"); p.waitUntilExit()
    var pid: Int32 = 0, user = ""
    for l in lines {
        let v = String(l.dropFirst())
        switch l.first {
        case "p": pid = Int32(v) ?? 0; user = ""
        case "L": user = v
        case "n":
            guard let r = v.range(of: "->"), let colon = v.lastIndex(of: ":") else { continue }
            let ip = v[r.upperBound..<colon].trimmingCharacters(in: CharacterSet(charactersIn: "[]")), port = String(v[v.index(after: colon)...])
            if ip.hasPrefix("127.") || ip == "::1" || ip.hasPrefix("fe80") { continue }
            let path = info(pid)?.path ?? ""
            DispatchQueue.main.async { if out.hasRoom(path), isNew("net\u{0}\(path)\u{0}\(ip)\u{0}\(port)") { out.write(["event": "connection", "process": path, "pid": "\(pid)", "user": user, "remote_ip": ip, "remote_port": port].filter { !$0.value.isEmpty }) } }
        default: break
        }
    }
}

setvbuf(stdout, nil, _IONBF, 0); signal(SIGPIPE, SIG_IGN)
if let file = option("--replay") {        // for tests: read recorded events instead of the system
    for l in (try? Data(contentsOf: URL(fileURLWithPath: file)))?.split(separator: 10) ?? [] { autoreleasepool { handle(Data(l)) } }
    if arguments.contains("--connections") { connections(); RunLoop.main.run(until: Date().addingTimeInterval(0.5)) }
    exit(0)
}
guard getuid() == 0 else { print("The recorder must run as root."); exit(1) }
let logger = Process(), pipe = Pipe(), problems = Pipe()
logger.executableURL = URL(fileURLWithPath: "/usr/bin/eslogger"); logger.arguments = events; logger.standardOutput = pipe; logger.standardError = problems
logger.terminationHandler = { _ in
    let why = String(decoding: problems.fileHandleForReading.availableData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    DispatchQueue.main.async {
        out.write(["event": why.contains("ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED") || why.localizedCaseInsensitiveContains("full disk access") ? "permission" : "stopped", "detail": String(why.prefix(500))], important: true)
        print(why); sleep(60); exit(1)       // launchd starts it again
    }
}
var buffer = Data()
pipe.fileHandleForReading.readabilityHandler = { h in
    let d = h.availableData; if d.isEmpty { h.readabilityHandler = nil; return }
    DispatchQueue.main.async {
        var from = buffer.count; buffer.append(d)      // the part before was searched already
        while let n = buffer[(buffer.startIndex + from)...].firstIndex(of: 10) { autoreleasepool { handle(buffer.subdata(in: buffer.startIndex..<n)) }; buffer.removeSubrange(buffer.startIndex...n); from = 0 }
        if buffer.count > 50_000_000 { buffer = Data() }
    }
}
for s in [SIGTERM, SIGINT] { signal(s, SIG_IGN); let src = DispatchSource.makeSignalSource(signal: s, queue: .main); src.setEventHandler { logger.terminate(); exit(0) }; src.resume(); _ = Unmanaged.passRetained(src as AnyObject) }
do { try logger.run() } catch { print("eslogger could not be started: \(error)"); exit(1) }
let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility)); timer.schedule(deadline: .now() + 5, repeating: 30); timer.setEventHandler(handler: connections); timer.resume()
dispatchMain()
