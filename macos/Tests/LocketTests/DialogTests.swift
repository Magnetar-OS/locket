import AppKit
import XCTest

@testable import Locket

/// The dialogs as they are, with their own buttons pressed from in here.
@MainActor
final class DialogTests: XCTestCase {
    override func setUp() async throws {
        await MainActor.run {
            _ = NSApplication.shared.setActivationPolicy(.accessory)
        }
    }

    /// Run `act` on the next dialog, once it is up.
    private func onNextDialog(_ name: String, _ act: @escaping @MainActor (NSWindow) -> Void) {
        let timer = Timer(timeInterval: 0.2, repeats: true) { timer in
            let done = MainActor.assumeIsolated {
                guard let window = NSApp.modalWindow else { return false }
                snapshot(window, name)
                act(window)
                return true
            }
            if done { timer.invalidate() }
        }
        RunLoop.main.add(timer, forMode: .common)
    }

    private let accounts = Question.passkeyUse(site: "example.com", accounts: ["ada", "grace"])

    func testAllowingIsTheOnlyYes() {
        let question = Question.fill(site: "example.com", entry: "Example")
        onNextDialog("fill") { press("Allow Once", in: $0) }
        XCTAssertEqual(Approval.show(question), 0)
        onNextDialog("fill-refused") { press("Refuse", in: $0) }
        XCTAssertNil(Approval.show(question))
        onNextDialog("fill-given-up") { _ in NSApp.abortModal() }
        XCTAssertNil(Approval.show(question))
    }

    func testReturnDoesNotAllow() {
        onNextDialog("passkey-create") { window in
            let allow = views(NSButton.self, in: window).first { $0.title == "Allow Once" }
            XCTAssertEqual(allow?.keyEquivalent, "")
            XCTAssertNotEqual(window.defaultButtonCell, allow?.cell)
            press("Refuse", in: window)
        }
        XCTAssertNil(Approval.show(.passkeyCreate(site: "example.com", account: "ada")))
    }

    func testTheChosenAccountIsTheAnswer() {
        onNextDialog("passkey-use") { window in
            views(NSPopUpButton.self, in: window).first?.selectItem(at: 1)
            press("Allow Once", in: window)
        }
        XCTAssertEqual(Approval.show(accounts), 1)
    }

    func testADialogGivesUp() {
        let alert = NSAlert()
        alert.messageText = "Waiting"
        let start = Date()
        XCTAssertEqual(alert.runInFront(giveUpAfter: 0.5), .abort)
        XCTAssertLessThan(Date().timeIntervalSince(start), 5)
    }

    func testAnUnreadableQuestionIsRefusedUnasked() {
        XCTAssertNil(Approval.ask(#"{"kind":"signing","key":"work"}"#))
        XCTAssertNil(Approval.ask("nonsense"))
    }

    func testThePassphraseIsWhatWasTyped() {
        let vault = URL(fileURLWithPath: "/tmp/default.vault")
        onNextDialog("unlock") { window in
            views(NSSecureTextField.self, in: window).first?.stringValue = "pw"
            press("Unlock", in: window)
        }
        XCTAssertEqual(App.askPassphrase(creating: false, problem: nil, vault: vault), "pw")
        onNextDialog("create") { press("Cancel", in: $0) }
        XCTAssertNil(App.askPassphrase(creating: true, problem: nil, vault: vault))
    }
}

/// The whole app but its menu, for a browser to be driven against:
/// `LOCKET_E2E_VAULT` is a vault to open with the passphrase `pw`, and
/// `LOCKET_HOST_SOCKET` where to answer. Every question is allowed, by
/// pressing its button. With `LOCKET_E2E_SERVER` it first signs in to that sync
/// server, leaving the page to approve it on in `LOCKET_E2E_PAGE` until it is in. All of it until the file named by `LOCKET_E2E_STOP` appears.
@MainActor
final class BrowserSession: XCTestCase {
    func testServeABrowser() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let vault = environment["LOCKET_E2E_VAULT"], let stop = environment["LOCKET_E2E_STOP"] else {
            throw XCTSkip("no browser is being tested")
        }
        _ = NSApplication.shared.setActivationPolicy(.accessory)
        let engine = try Engine(vault: URL(fileURLWithPath: vault))
        if let server = environment["LOCKET_E2E_SERVER"], engine.syncServer == nil {
            // A file: `swift test` holds back what is printed until the end.
            let page = URL(fileURLWithPath: try XCTUnwrap(environment["LOCKET_E2E_PAGE"]))
            try engine.beginSync(with: server).page.absoluteString.write(to: page, atomically: true, encoding: .utf8)
            defer { try? FileManager.default.removeItem(at: page) }
            try engine.finishSync()
            try engine.sync()
        }
        try engine.sync()
        if FileManager.default.fileExists(atPath: vault) {
            try engine.unlock("pw")
        } else {
            try engine.create("pw")
        }
        // As the app does, when the test signed this folder in to a server.
        try engine.sync()
        var asked = 0
        let presser = Timer(timeInterval: 0.2, repeats: true) { _ in
            MainActor.assumeIsolated {
                guard let window = NSApp.modalWindow else { return }
                asked += 1
                snapshot(window, "browser-\(asked)")
                press("Allow Once", in: window)
            }
        }
        RunLoop.main.add(presser, forMode: .common)
        let deadline = Date().addingTimeInterval(120)
        while !FileManager.default.fileExists(atPath: stop), Date() < deadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        }
        presser.invalidate()
        try engine.sync()
        print("QUESTIONS ASKED", asked)
    }
}

@MainActor
private func views<V: NSView>(_: V.Type, in window: NSWindow) -> [V] {
    func below(_ view: NSView) -> [V] {
        (view as? V).map { [$0] } ?? view.subviews.flatMap(below)
    }
    return window.contentView.map(below) ?? []
}

@MainActor
private func press(_ title: String, in window: NSWindow) {
    guard let button = views(NSButton.self, in: window).first(where: { $0.title == title }) else {
        XCTFail("no button called \(title)")
        NSApp.abortModal()
        return
    }
    button.performClick(nil)
}

/// Keep a picture of the dialog in `LOCKET_SNAPSHOTS`, if that is set.
@MainActor
private func snapshot(_ window: NSWindow, _ name: String) {
    guard let folder = ProcessInfo.processInfo.environment["LOCKET_SNAPSHOTS"],
        let view = window.contentView?.superview ?? window.contentView,
        let image = view.bitmapImageRepForCachingDisplay(in: view.bounds)
    else { return }
    view.cacheDisplay(in: view.bounds, to: image)
    try? image.representation(using: .png, properties: [:])?
        .write(to: URL(fileURLWithPath: folder).appending(path: "\(name).png"))
}
