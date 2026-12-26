import AppKit
import ServiceManagement

@main
@MainActor
final class App: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private static let vaultKey = "vault"

    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private var engine: Engine!
    /// Why the last look at the vault's file, or the last sync, went wrong.
    private var fileTrouble: String?
    private var syncTrouble: String?
    private var trouble: String? { fileTrouble ?? syncTrouble }
    private var lastSync: Date?
    /// Syncing waits for the network, so it has a thread of its own.
    private let syncing = DispatchQueue(label: "com.magnetaros.locket.sync")

    static func main() {
        // No core dump of a process that holds the vault's key. The hardened
        // runtime keeps debuggers of other programs out.
        var none = rlimit(rlim_cur: 0, rlim_max: 0)
        setrlimit(RLIMIT_CORE, &none)

        let app = NSApplication.shared
        let delegate = App()
        app.delegate = delegate
        app.setActivationPolicy(.accessory)
        withExtendedLifetime(delegate) { app.run() }
    }

    private var vault: URL {
        if let chosen = UserDefaults.standard.string(forKey: Self.vaultKey) {
            return URL(fileURLWithPath: chosen)
        }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appending(path: "locket/default.vault")
    }

    func applicationDidFinishLaunching(_: Notification) {
        do {
            engine = try Engine(vault: vault)
        } catch {
            tell("Locket could not start", error.localizedDescription)
            NSApp.terminate(nil)
            return
        }
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        lockWithTheSession()

        let timer = Timer(timeInterval: 5, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
        timer.tolerance = 2
        RunLoop.main.add(timer, forMode: .common)
        let minutely = Timer(timeInterval: 60, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.sync() }
        }
        minutely.tolerance = 10
        RunLoop.main.add(minutely, forMode: .common)
        refresh()
        unlock()
    }

    /// Lock when the Mac sleeps, its screen locks or somebody else logs in.
    private func lockWithTheSession() {
        let engine = engine!
        let lock: @Sendable (Notification) -> Void = { [weak self] _ in
            engine.lock()
            onMain { self?.refresh() }
        }
        let workspace = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            workspace.addObserver(forName: name, object: nil, queue: nil, using: lock)
        }
        DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: nil, using: lock)
    }

    private func tick() {
        do {
            try engine.tick()
            fileTrouble = nil
        } catch {
            fileTrouble = error.localizedDescription
        }
        refresh()
    }

    private func refresh() {
        let unlocked = engine.isUnlocked
        let symbol = trouble != nil ? "exclamationmark.lock" : unlocked ? "lock.open" : "lock"
        let state = trouble ?? (unlocked ? "Locket: unlocked" : "Locket: locked")
        item.button?.image = NSImage(systemSymbolName: symbol, accessibilityDescription: state)
        item.button?.toolTip = state
    }

    // MARK: The menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        refresh()
        menu.removeAllItems()
        let exists = FileManager.default.fileExists(atPath: vault.path)
        if let trouble {
            menu.addItem(withTitle: trouble, action: nil, keyEquivalent: "")
            menu.addItem(.separator())
        }
        if engine.isUnlocked {
            add("Lock", #selector(lock), to: menu)
        } else {
            add(exists ? "Unlock…" : "Create Vault…", #selector(unlock), to: menu)
        }
        add("Choose Vault…", #selector(chooseVault), to: menu)
        menu.addItem(.separator())
        if let server = engine.syncServer {
            let host = URL(string: server)?.host() ?? server
            let when = lastSync.map { ", last synced at \($0.formatted(date: .omitted, time: .shortened))" }
            add("Sync Now", #selector(sync), to: menu).toolTip = host + (when ?? "")
            add("Sign Out of \(host)", #selector(signOutOfSync), to: menu)
        } else {
            add("Set Up Sync…", #selector(setUpSync), to: menu)
        }
        menu.addItem(.separator())
        add("Set Up Browsers…", #selector(setUpBrowsers), to: menu)
        let login = add("Open at Login", #selector(toggleLogin), to: menu)
        login.state = SMAppService.mainApp.status == .enabled ? .on : .off
        menu.addItem(.separator())
        menu.addItem(withTitle: "Quit Locket", action: #selector(NSApplication.terminate), keyEquivalent: "q")
    }

    @discardableResult
    private func add(_ title: String, _ action: Selector, to menu: NSMenu) -> NSMenuItem {
        let item = menu.addItem(withTitle: title, action: action, keyEquivalent: "")
        item.target = self
        return item
    }

    @objc private func lock() {
        engine.lock()
        refresh()
    }

    @objc private func unlock() {
        let creating = !FileManager.default.fileExists(atPath: vault.path)
        var problem: String?
        while !engine.isUnlocked {
            guard let passphrase = Self.askPassphrase(creating: creating, problem: problem, vault: vault)
            else { break }
            do {
                try creating ? engine.create(passphrase) : engine.unlock(passphrase)
            } catch {
                problem = error.localizedDescription
            }
        }
        refresh()
        sync()
    }

    // MARK: Sync

    /// Exchange the vault with the sync server, if there is one.
    @objc private func sync() {
        guard engine.syncServer != nil else { return }
        let engine = engine!
        syncing.async { [weak self] in
            let result = Result { try engine.sync() }
            onMain {
                switch result {
                case .success:
                    self?.lastSync = Date()
                    self?.syncTrouble = nil
                case let .failure(error):
                    self?.syncTrouble = "Sync: \(error.localizedDescription)"
                }
                self?.refresh()
            }
        }
    }

    @objc private func setUpSync() {
        let alert = NSAlert()
        alert.messageText = "Sync with your other machines"
        alert.informativeText =
            "Enter the address of your sync server. It stores your vault as the sealed file it is on this Mac, and cannot open it."
        alert.addButton(withTitle: "Continue")
        alert.addButton(withTitle: "Cancel")
        let address = NSTextField(frame: NSRect(x: 0, y: 0, width: 300, height: 24))
        address.placeholderString = "https://"
        address.setAccessibilityLabel("Sync server address")
        alert.accessoryView = address
        alert.window.initialFirstResponder = address
        guard alert.runInFront() == .alertFirstButtonReturn else { return }

        do {
            let (code, page) = try engine.beginSync(with: address.stringValue)
            NSWorkspace.shared.open(page)
            try waitForApproval(of: code)
        } catch {
            tell("Sync was not set up", error.localizedDescription)
            return
        }
        sync()
        if !FileManager.default.fileExists(atPath: vault.path) {
            // Wait for the vault it brings, or the menu would offer to make one.
            syncing.sync {}
            unlock()
        }
    }

    private func waitForApproval(of code: String) throws {
        let alert = NSAlert()
        alert.messageText = code
        alert.informativeText = "Your browser has opened the sync server. Connect this Mac there if the page shows this same code."
        alert.addButton(withTitle: "Cancel")
        let engine = engine!
        let window = alert.window
        final class Ended: @unchecked Sendable { var result: Result<Void, any Error>? }
        let ended = Ended()
        DispatchQueue.global().async {
            let result = Result { try engine.finishSync() }
            onMain {
                ended.result = result
                // Not whatever came up after this was cancelled.
                if NSApp.modalWindow === window { NSApp.abortModal() }
            }
        }
        alert.runInFront()
        guard let result = ended.result else {
            engine.cancelSync()
            throw EngineError(errorDescription: "It was cancelled.")
        }
        try result.get()
    }

    @objc private func signOutOfSync() {
        let engine = engine!
        syncing.async { [weak self] in
            let result = Result { try engine.signOutOfSync() }
            onMain {
                self?.syncTrouble = nil
                self?.lastSync = nil
                self?.refresh()
                if case let .failure(error) = result {
                    self?.tell("Signed out, but the server was not told", error.localizedDescription)
                }
            }
        }
    }

    /// `nil` when it was cancelled.
    static func askPassphrase(creating: Bool, problem: String?, vault: URL) -> String? {
        let alert = NSAlert()
        alert.messageText = creating ? "Create a vault" : "Unlock your vault"
        alert.informativeText = problem ?? (creating
            ? "Choose a passphrase. There is no way to recover it. If you already have a vault on another machine, cancel and choose its file instead."
            : vault.path)
        alert.addButton(withTitle: creating ? "Create" : "Unlock")
        alert.addButton(withTitle: "Cancel")

        let first = NSSecureTextField(frame: NSRect(x: 0, y: creating ? 32 : 0, width: 260, height: 24))
        first.placeholderString = "Passphrase"
        first.setAccessibilityLabel("Passphrase")
        let fields = NSView(frame: NSRect(x: 0, y: 0, width: 260, height: creating ? 56 : 24))
        fields.addSubview(first)
        let again = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        if creating {
            again.placeholderString = "Passphrase again"
            again.setAccessibilityLabel("Passphrase again")
            fields.addSubview(again)
            first.nextKeyView = again
        }
        alert.accessoryView = fields
        alert.window.initialFirstResponder = first

        guard alert.runInFront() == .alertFirstButtonReturn else { return nil }
        if creating {
            let mismatch = first.stringValue != again.stringValue
            if mismatch || first.stringValue.isEmpty {
                return askPassphrase(
                    creating: true,
                    problem: mismatch ? "The two did not match." : "The passphrase cannot be empty.",
                    vault: vault)
            }
        }
        return first.stringValue
    }

    @objc private func chooseVault() {
        let panel = NSOpenPanel()
        panel.message = "Choose your vault file, for example the one Syncthing keeps in step with your other machine."
        panel.prompt = "Use This Vault"
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let url = panel.url else { return }
        UserDefaults.standard.set(url.path, forKey: Self.vaultKey)
        relaunch()
    }

    /// The engine holds one vault for as long as it runs.
    private func relaunch() {
        engine.lock()
        let open = Process()
        open.executableURL = URL(fileURLWithPath: "/bin/sh")
        // The socket is free once this process is gone.
        open.arguments = [
            "-c", "while kill -0 \"$1\" 2>/dev/null; do sleep 0.1; done; exec /usr/bin/open \"$2\"",
            "sh", String(ProcessInfo.processInfo.processIdentifier), Bundle.main.bundlePath,
        ]
        do {
            try open.run()
            NSApp.terminate(nil)
        } catch {
            tell("Open Locket again to use that vault", error.localizedDescription)
        }
    }

    @objc private func setUpBrowsers() {
        let bundle = Bundle.main.bundleURL
        let folder = bundle.appending(path: "Contents/Resources/extension")
        let alert = NSAlert()
        alert.messageText = "Set up your browsers"
        alert.informativeText = """
            Locket will tell the browsers on this Mac how to reach it. Then load the extension: in \
            Chrome's extensions page, turn on Developer mode, choose Load unpacked and pick the \
            folder this opens.

            If you load it from somewhere else, enter the id Chrome shows for it.
            """
        alert.addButton(withTitle: "Set Up")
        alert.addButton(withTitle: "Cancel")
        let id = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        id.placeholderString = "Extension id (optional)"
        alert.accessoryView = id
        guard alert.runInFront() == .alertFirstButtonReturn else { return }
        do {
            let names = try Engine.setUpBrowsers(
                host: bundle.appending(path: "Contents/MacOS/locket-mac-host").path,
                extensionFolder: folder.path,
                otherID: id.stringValue)
            if names.isEmpty {
                tell("No browser found", "Open Chrome, Firefox or another supported browser once, then try again.")
                return
            }
            NSWorkspace.shared.activateFileViewerSelecting([folder])
            tell("Browsers set up", names.formatted(.list(type: .and)))
        } catch {
            tell("The browsers could not be set up", error.localizedDescription)
        }
    }

    @objc private func toggleLogin() {
        do {
            let service = SMAppService.mainApp
            try service.status == .enabled ? service.unregister() : service.register()
        } catch {
            tell("Could not change that", error.localizedDescription)
        }
    }

    private func tell(_ title: String, _ body: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = body
        alert.runInFront()
    }
}

/// Run `work` on the main thread, modal dialog or not. The main queue would
/// wait for a dialog that was itself started from the main queue.
func onMain(_ work: @escaping @MainActor @Sendable () -> Void) {
    RunLoop.main.perform(inModes: [.common]) {
        MainActor.assumeIsolated { work() }
    }
}
