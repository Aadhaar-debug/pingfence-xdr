import Foundation
import SwiftUI

/// Wazuh version bundled with this app (matches the upstream wazuh-docker tag).
let engineVersion = "4.14.10"
let appName = "Pingfence XDR"
let composeProject = "pingfence-xdr"
/// Bump together with the image tags in docker-compose.yml, generate-certs.yml and migrate.sh when branding/ changes.
let stackRevision = "r1"
/// Bump when other files in Resources/stack change, so existing installations receive them. Images are not rebuilt.
private let stackFiles = "f12"
private let serviceImages = ["manager", "indexer", "dashboard"].map { "pingfence-xdr/\($0):\(engineVersion)-\(stackRevision)" }
private let certsImage = "pingfence-xdr/certs-generator:0.0.5-\(stackRevision)"

struct ServiceStatus: Identifiable, Equatable {
    let id: String          // compose service name, e.g. manager
    var title: String
    var subtitle: String
    var containerState: String = "not created"   // running / exited / ...
    var health: String = ""
    var endpointOK: Bool? = nil
    var endpoint: String

    var isRunning: Bool { containerState == "running" }
}

enum DockerState: Equatable {
    case unknown, notInstalled, stopped, starting, ready
}

@MainActor
final class StackManager: ObservableObject {
    @Published var docker: DockerState = .unknown
    @Published var services: [ServiceStatus] = [
        ServiceStatus(id: "manager", title: "XDR Server (Manager)",
                      subtitle: "Analysis engine, agent enrollment (1514/1515), API on 55000",
                      endpoint: "https://localhost:55000"),
        ServiceStatus(id: "indexer", title: "XDR Indexer",
                      subtitle: "OpenSearch-based alert & event storage on 9200",
                      endpoint: "https://localhost:9200"),
        ServiceStatus(id: "dashboard", title: "XDR Dashboard",
                      subtitle: "Web UI for SIEM, XDR, compliance and agents",
                      endpoint: "https://localhost"),
        ServiceStatus(id: "engine", title: "XDR Engine",
                      subtitle: "Groups alerts into incidents and scores risk, also while this app is closed",
                      endpoint: ""),
    ]
    @Published var activity: String = ""
    @Published var busy = false
    @Published var log: [String] = []

    var dockerPath: String? { Shell.which("docker") }

    var allRunning: Bool { services.allSatisfy(\.isRunning) }
    var anyRunning: Bool { services.contains(where: \.isRunning) }
    var dashboardReady: Bool { services.first { $0.id == "dashboard" }?.endpointOK == true }

    /// Writable copy of the bundled compose stack.
    let stackDir = supportDir.appendingPathComponent("PingfenceXDR/stack", isDirectory: true)
    /// Stack folder used while the app was called "Wazuh" (see migrateOldInstallIfNeeded).
    private let oldStackDir = supportDir.appendingPathComponent("WazuhMac/stack", isDirectory: true)
    private static let supportDir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]

    private var certsDir: URL { stackDir.appendingPathComponent("config/certs") }
    private var pollTask: Task<Void, Never>?
    private var lastProbe = Date.distantPast, missed: [String: Int] = [:]

    // MARK: - Lifecycle

    /// The engine reads its program files only when it starts.
    private var stackUpdated = false, partsDone = false, partsNext = Date.distantPast

    /// Called by every window; one check loop is enough for all.
    func bootstrap() {
        guard pollTask == nil else { return }
        installStackIfNeeded()
        Task { while true { await ResponseModel.shared.poll(); try? await Task.sleep(nanoseconds: 4_000_000_000) } }
        pollTask = Task { [weak self] in
            await self?.refresh()
            await self?.addNewServices()
            while !Task.isCancelled {
                await self?.refresh()
                self?.updateServerParts()
                try? await Task.sleep(nanoseconds: 5_000_000_000)
            }
        }
    }

    func append(_ line: String) {
        log.append(line)
        if log.count > 4000 { log.removeFirst(log.count - 4000) }
    }

    /// Copy the bundled stack into Application Support (keeps certs & edits across app updates).
    private func installStackIfNeeded() {
        let fm = FileManager.default
        guard let bundled = Bundle.main.url(forResource: "stack", withExtension: nil) else {
            append("⚠️ Bundled stack resources not found")
            return
        }
        let marker = stackDir.appendingPathComponent(".version")
        let installed = (try? String(contentsOf: marker, encoding: .utf8)) ?? ""
        let current = "\(engineVersion)-\(stackRevision)-\(stackFiles)"
        if installed == current, fm.fileExists(atPath: stackDir.path) { return }

        var failed: String?
        try? fm.createDirectory(at: stackDir, withIntermediateDirectories: true)
        // Update the stack files, but never overwrite configuration that is already there.
        if let e = fm.enumerator(at: bundled, includingPropertiesForKeys: [.isDirectoryKey]) {
            for case let src as URL in e {
                let rel = src.path.replacingOccurrences(of: bundled.path + "/", with: "")
                let dst = stackDir.appendingPathComponent(rel)
                if (try? src.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true {
                    try? fm.createDirectory(at: dst, withIntermediateDirectories: true)
                } else {
                    if rel.hasPrefix("config/"), fm.fileExists(atPath: dst.path) { continue }
                    do { if fm.fileExists(atPath: dst.path) { try fm.removeItem(at: dst) }; try fm.copyItem(at: src, to: dst) } catch { failed = error.localizedDescription }
                }
            }
        }
        // The images are fixed to one version, so the dashboard must not offer the maker's next one. Added to the end, so the file keeps its place for Docker.
        let app = stackDir.appendingPathComponent("config/dashboard/app.yml")
        if let text = try? String(contentsOf: app, encoding: .utf8), !text.contains("wazuh.updates.disabled"), let f = try? FileHandle(forWritingTo: app) {
            f.seekToEndOfFile(); f.write(Data(((text.hasSuffix("\n") ? "" : "\n") + "wazuh.updates.disabled: true\n").utf8)); try? f.close()
        }
        if let failed { append("✖ Some files could not be updated, so this is tried again at the next start: \(failed)"); return }
        try? current.write(to: marker, atomically: true, encoding: .utf8)
        stackUpdated = true
        append("Installed \(appName) \(engineVersion) stack to \(stackDir.path)")
    }

    // MARK: - Docker

    func refresh() async {
        guard let docker = dockerPath else { self.docker = .notInstalled; return }
        let info = await Shell.run(docker, ["info", "--format", "{{.ServerVersion}}"])
        if !info.ok {
            if self.docker != .starting { self.docker = .stopped }
            for i in services.indices { services[i].containerState = "unavailable"; services[i].endpointOK = nil }
            return
        }
        self.docker = .ready
        let ps = await Shell.run(docker, ["compose", "-p", composeProject, "ps", "-a", "--format", "json"], cwd: stackDir)
        var states: [String: (String, String)] = [:]
        for line in ps.output.split(separator: "\n") {
            guard let data = line.data(using: .utf8) else { continue }
            let obj = try? JSONSerialization.jsonObject(with: data)
            let items: [[String: Any]] = (obj as? [[String: Any]]) ?? ((obj as? [String: Any]).map { [$0] } ?? [])
            for it in items {
                if let svc = it["Service"] as? String {
                    states[svc] = ((it["State"] as? String) ?? "?", (it["Health"] as? String) ?? "")
                }
            }
        }
        for i in services.indices {
            let s = states[services[i].id]
            services[i].containerState = s?.0 ?? "not created"
            services[i].health = s?.1 ?? ""
        }
        await probeEndpoints()
    }

    private func probeEndpoints() async {
        // Every request is a line in the services' logs, so ask less often while all is well.
        let running = services.filter(\.isRunning)
        if !busy, !running.isEmpty, running.allSatisfy({ $0.endpointOK == true && $0.health != "unhealthy" }), Date().timeIntervalSince(lastProbe) < 30 {
            for i in services.indices where !services[i].isRunning { services[i].endpointOK = nil }
            return
        }
        lastProbe = Date()
        for i in services.indices {
            guard services[i].isRunning else { services[i].endpointOK = nil; continue }
            // The engine has no port; Docker checks that it is still working.
            let ok = services[i].endpoint.isEmpty ? services[i].health == "healthy" : await Probe.reachable(services[i].endpoint, signIn: services[i].id == "indexer")
            missed[services[i].id] = ok ? 0 : missed[services[i].id, default: 0] + 1
            // One slow answer is not an outage; it would close the dashboard that is being used.
            if ok || services[i].endpointOK != true || missed[services[i].id, default: 0] >= 3 { services[i].endpointOK = ok }
        }
    }

    func launchDockerDesktop() async {
        docker = .starting
        activity = "Starting Docker Desktop…"
        _ = await Shell.run("/usr/bin/open", ["-a", "Docker"])
        for _ in 0..<90 {
            if let d = dockerPath, await Shell.run(d, ["info"]).ok { break }
            try? await Task.sleep(nanoseconds: 2_000_000_000)
        }
        activity = ""
        docker = .unknown
        await refresh()
    }

    // MARK: - Stack actions

    /// Rules and agent files that belong to this app version. Installed once the server answers; changes nothing if they are current.
    private func updateServerParts() {
        guard !partsDone, !busy, Date() > partsNext, services.first(where: { $0.id == "manager" })?.endpointOK == true else { return }
        partsNext = Date().addingTimeInterval(300)       // it can take a while; the next try comes only after this one ended or failed
        Task { partsDone = await enableRemoteFixes() == nil; partsNext = Date().addingTimeInterval(60) }
    }

    /// An app update can bring a service that a running installation does not have yet.
    private func addNewServices() async {
        guard !busy, services.first(where: { $0.id == "manager" })?.isRunning == true,
              stackUpdated || services.first(where: { $0.id == "engine" })?.containerState == "not created",
              FileManager.default.fileExists(atPath: stackDir.appendingPathComponent(".host-renamed").path) else { return }
        if await compose(["up", "-d", "--no-deps", "--force-recreate", "engine"]) { stackUpdated = false }
    }

    private func compose(_ args: [String], file: String = "docker-compose.yml") async -> Bool {
        guard let docker = dockerPath else { return false }
        append("$ docker compose \(args.joined(separator: " "))")
        let r = await Shell.run(docker, ["compose", "-p", composeProject, "-f", file] + args, cwd: stackDir, timeout: nil) { line in
            Task { @MainActor in self.append(line) }
        }
        if !r.ok { append("✖ exited with status \(r.status)") }
        return r.ok
    }

    private func imagesExist(_ names: [String]) async -> Bool {
        guard let docker = dockerPath else { return false }
        return await Shell.run(docker, ["image", "inspect", "--format", "ok"] + names).ok
    }

    /// Build the branded images from the official Wazuh ones. Needs the network only the first time.
    private func buildImagesIfNeeded() async -> Bool {
        if await imagesExist(serviceImages) { return true }
        activity = "Downloading and preparing images (first run can take several minutes)…"
        if await compose(["build"]) { return true }
        append("✖ Could not prepare the images")
        return false
    }

    /// Move data over from the time the app was called "Wazuh". Runs once; the old volumes stay as a backup.
    private func migrateOldInstallIfNeeded() async -> Bool {
        guard let docker = dockerPath,
              !FileManager.default.fileExists(atPath: stackDir.appendingPathComponent(".migrated").path) else { return true }
        let volumes = await Shell.run(docker, ["volume", "ls", "-q"])
        guard volumes.ok else { append("✖ Docker did not answer. Press Start to try again."); return false }
        guard volumes.output.split(separator: "\n").contains("wazuh-mac_wazuh_etc") else { return true }
        activity = "Moving your existing data to \(appName) (this can take a few minutes)…"
        let script = stackDir.appendingPathComponent("migrate.sh").path
        let r = await Shell.run("/bin/bash", [script, docker, oldStackDir.path, stackDir.path], cwd: stackDir, timeout: nil) { line in
            Task { @MainActor in self.append(line) }
        }
        if !r.ok { append("✖ Moving the existing data failed. The original data has not been changed.") }
        return r.ok
    }

    /// Give the server its new internal host name in stored alerts and inventory too. Runs once.
    private func renameHostIfNeeded() async -> Bool {
        guard let docker = dockerPath,
              !FileManager.default.fileExists(atPath: stackDir.appendingPathComponent(".host-renamed").path) else { return true }
        activity = "Updating your data for \(appName)…"
        let script = stackDir.appendingPathComponent("rename-host.sh").path
        let r = await Shell.run("/bin/bash", [script, docker, stackDir.path, composeProject], cwd: stackDir, timeout: nil) { line in
            Task { @MainActor in self.append(line) }
        }
        if !r.ok { append("✖ Updating the existing data did not finish. Press Start to continue where it stopped.") }
        return r.ok
    }

    /// Give a new installation its own passwords before the services first start. Does nothing on existing ones.
    private func createPasswordsIfNeeded() async -> Bool {
        guard let docker = dockerPath,
              !FileManager.default.fileExists(atPath: stackDir.appendingPathComponent(".env").path) else { return true }
        let script = stackDir.appendingPathComponent("change-passwords.sh").path
        let r = await Shell.run("/bin/bash", [script, docker, stackDir.path, composeProject, "--new-install"], cwd: stackDir) { line in
            Task { @MainActor in self.append(line) }
        }
        if !r.ok { append("✖ Could not create passwords, so the services were not started. Press Start to try again.") }
        return r.ok
    }

    private var certsExist: Bool {
        FileManager.default.fileExists(atPath: certsDir.appendingPathComponent("root-ca.pem").path)
    }

    func start() async {
        guard !busy else { return }
        busy = true; defer { busy = false; activity = "" }
        installStackIfNeeded()
        if docker != .ready { await refresh() }
        if docker == .notInstalled { append("✖ Docker Desktop is not installed"); return }
        if docker != .ready { await launchDockerDesktop() }
        guard docker == .ready else { activity = ""; append("✖ Docker is not running"); return }

        guard await buildImagesIfNeeded(), await migrateOldInstallIfNeeded() else { return }
        if !certsExist {
            activity = "Generating TLS certificates…"
            var ok = await imagesExist([certsImage])
            if !ok { ok = await compose(["build"], file: "generate-certs.yml") }
            if ok { ok = await compose(["run", "--rm", "generator"], file: "generate-certs.yml") }
            guard ok, certsExist else { append("✖ Certificate generation failed"); return }
        }
        guard await createPasswordsIfNeeded(), await renameHostIfNeeded() else { return }
        activity = "Starting \(appName) manager, indexer and dashboard…"
        guard await compose(["up", "-d"]) else { append("✖ Not all services could be started. The lines above say why."); await refresh(); return }
        activity = "Waiting for the dashboard to come up…"
        for _ in 0..<90 {
            await refresh()
            if dashboardReady { break }
            try? await Task.sleep(nanoseconds: 4_000_000_000)
        }
        append(dashboardReady ? "✔ \(appName) is ready at https://localhost" : "… services still starting; check logs")
    }

    func stop() async {
        guard !busy else { return }
        busy = true; defer { busy = false; activity = "" }
        activity = "Stopping \(appName)…"
        _ = await compose(["stop"])
        await refresh()
    }

    func restart(_ service: String? = nil) async {
        guard !busy else { return }
        busy = true; defer { busy = false; activity = "" }
        activity = "Restarting \(service ?? appName)…"
        for i in services.indices where service == nil || services[i].id == service { services[i].endpointOK = nil }
        // New containers instead of a plain restart: the server copies its settings from the stack folder only when it is created.
        _ = await compose(["up", "-d", "--force-recreate"] + (service.map { ["--no-deps", $0] } ?? []))
        await refresh()
    }

    /// Remove containers AND data volumes (alerts, agents, config). Certificates kept.
    func reset() async {
        guard !busy else { return }
        busy = true; defer { busy = false; activity = "" }
        activity = "Removing containers and data…"
        _ = await compose(["down", "-v"])
        await refresh()
    }

    func logs(for service: String, tail: Int = 400) async -> String {
        guard let docker = dockerPath else { return "Docker not found" }
        let r = await Shell.run(docker, ["compose", "-p", composeProject, "logs", "--no-color", "--tail", "\(tail)", service], cwd: stackDir)
        return r.output
    }
}

/// TLS-tolerant reachability probe for the local self-signed endpoints.
enum Probe {
    final class TrustLocal: NSObject, URLSessionDelegate {
        func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
               ["localhost", "127.0.0.1"].contains(challenge.protectionSpace.host),
               let trust = challenge.protectionSpace.serverTrust {
                completionHandler(.useCredential, URLCredential(trust: trust))
            } else {
                completionHandler(.performDefaultHandling, nil)
            }
        }
    }

    static let session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 3
        return URLSession(configuration: cfg, delegate: TrustLocal(), delegateQueue: nil)
    }()

    /// Any HTTP response (incl. 401) means the service is listening and speaking TLS.
    static func reachable(_ url: String, signIn: Bool = false) async -> Bool {
        guard let u = URL(string: url) else { return false }
        var r = URLRequest(url: u)
        if signIn { r.setValue("Basic " + Data("admin:\(Credentials.indexer)".utf8).base64EncodedString(), forHTTPHeaderField: "Authorization") }
        do {
            let (_, resp) = try await session.data(for: r)
            guard let code = (resp as? HTTPURLResponse)?.statusCode else { return false }
            return code < 500
        } catch { return false }
    }
}
