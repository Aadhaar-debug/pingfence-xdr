import SwiftUI
import AppKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var activity: NSObjectProtocol?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Keep status polling and agent checks running while the window is in the background (no App Nap).
        activity = ProcessInfo.processInfo.beginActivity(options: [.userInitiatedAllowingIdleSystemSleep],
                                                         reason: "Monitoring the local \(appName) stack")
        // Built as a plain SwiftPM executable: make sure it behaves like a regular Dock app.
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        MainWindow.show()
        return false
    }
}

/// Brings the window back after it was closed, from the Dock and from the menu bar.
@MainActor enum MainWindow {
    static var open: () -> Void = {}
    static var current: NSWindow? { NSApp.windows.first { $0.identifier?.rawValue.hasPrefix("main") == true && ($0.isVisible || $0.isMiniaturized) } }
    static func show() {
        NSApp.activate(ignoringOtherApps: true)
        if let w = current { w.deminiaturize(nil); w.makeKeyAndOrderFront(nil) } else { open() }
    }
}

@main
struct PingfenceXDRApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate
    @StateObject private var stack = StackManager()
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        WindowGroup(appName, id: "main") {
            ContentView()
                .environmentObject(stack)
                .frame(minWidth: 1100, minHeight: 720)
                .onAppear { stack.bootstrap(); MainWindow.open = { openWindow(id: "main") } }
        }
        .windowToolbarStyle(.unified)
        .commands {
            CommandMenu("Stack") {
                Button("Start \(appName)") { Task { await stack.start() } }
                    .keyboardShortcut("r", modifiers: [.command, .shift])
                Button("Stop \(appName)") { Task { await stack.stop() } }
                    .keyboardShortcut(".", modifiers: [.command, .shift])
                Divider()
                Button("Open Dashboard in Browser") {
                    NSWorkspace.shared.open(URL(string: "https://localhost")!)
                }
                Button("Reveal Stack Folder") {
                    NSWorkspace.shared.activateFileViewerSelecting([stack.stackDir])
                }
            }
        }

        MenuBarExtra {
            MenuBarContent().environmentObject(stack)
        } label: {
            Image(systemName: stack.allRunning ? "shield.lefthalf.filled" : "shield")
        }
    }
}

struct MenuBarContent: View {
    @EnvironmentObject var stack: StackManager
    var body: some View {
        Text("\(appName) \(engineVersion) — \(stack.allRunning ? "running" : stack.anyRunning ? "partly running" : "stopped")")
        Divider()
        ForEach(stack.services) { s in
            Text("\(s.isRunning ? "●" : "○")  \(s.title)")
        }
        Divider()
        Button("Open \(appName)") { MainWindow.show() }
        Button("Start \(appName)") { Task { await stack.start() } }.disabled(stack.busy || stack.allRunning)
        Button("Stop \(appName)") { Task { await stack.stop() } }.disabled(stack.busy || !stack.anyRunning)
        Button("Open Dashboard in Browser") { NSWorkspace.shared.open(URL(string: "https://localhost")!) }
        Divider()
        Button("Quit") { NSApp.terminate(nil) }.keyboardShortcut("q")
    }
}
