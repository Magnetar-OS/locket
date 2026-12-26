import AppKit

/// A question the engine needs a person's answer to. The names in it have
/// been made fit to show by the engine.
enum Question: Decodable {
    case fill(site: String, entry: String)
    case passkeyCreate(site: String, account: String)
    case passkeyUse(site: String, accounts: [String])

    private enum Key: String, CodingKey { case kind, site, entry, account, accounts }

    init(from decoder: any Decoder) throws {
        let values = try decoder.container(keyedBy: Key.self)
        let site = try values.decode(String.self, forKey: .site)
        switch try values.decode(String.self, forKey: .kind) {
        case "fill":
            self = .fill(site: site, entry: try values.decode(String.self, forKey: .entry))
        case "passkey_create":
            self = .passkeyCreate(site: site, account: try values.decode(String.self, forKey: .account))
        case "passkey_use":
            self = .passkeyUse(site: site, accounts: try values.decode([String].self, forKey: .accounts))
        case let other:
            throw DecodingError.dataCorruptedError(
                forKey: .kind, in: values, debugDescription: "unknown question \(other)")
        }
    }

    var title: String {
        switch self {
        case .fill: "Fill this password?"
        case .passkeyCreate: "Create a passkey?"
        case .passkeyUse: "Sign in with a passkey?"
        }
    }

    var body: String {
        switch self {
        case let .fill(site, entry):
            "The browser extension wants the password of “\(entry)” to type into a page on \(site). Nothing is handed over unless you allow it."
        case let .passkeyCreate(site, account):
            "\(site) wants to create a passkey for “\(account)”. It will be kept in your vault. Refuse to use your browser or a security key instead."
        case let .passkeyUse(site, accounts) where accounts.count == 1:
            "\(site) wants to sign you in as “\(accounts[0])” with the passkey in your vault. Nothing is sent unless you allow it."
        case let .passkeyUse(site, _):
            "\(site) wants to sign you in with a passkey in your vault. Choose the account. Nothing is sent unless you allow it."
        }
    }

    var choices: [String] {
        if case let .passkeyUse(_, accounts) = self, accounts.count > 1 { accounts } else { [] }
    }
}

/// The dialog that allows one use of one secret.
enum Approval {
    /// A browser tab is holding its request open on the other side. A use
    /// nobody has allowed by then is one nobody asked for.
    static let timeout: TimeInterval = 30

    /// Ask, from one of the engine's threads, and wait. `nil` is no, and so is
    /// everything that is not an explicit yes.
    static func ask(_ json: String) -> Int? {
        guard let question = try? JSONDecoder().decode(Question.self, from: Data(json.utf8)) else {
            return nil
        }
        final class Answer: @unchecked Sendable { var choice: Int? }
        let answer = Answer()
        let answered = DispatchSemaphore(value: 0)
        // Not the main queue: a modal dialog started from it would hold up
        // everything else sent there until it was answered.
        RunLoop.main.perform(inModes: [.common]) {
            answer.choice = MainActor.assumeIsolated { show(question) }
            answered.signal()
        }
        answered.wait()
        return answer.choice
    }

    @MainActor
    static func show(_ question: Question) -> Int? {
        let alert = NSAlert()
        alert.messageText = question.title
        alert.informativeText = question.body
        // No key says yes: a person typing when this appears has not answered.
        let allow = alert.addButton(withTitle: "Allow Once")
        allow.keyEquivalent = ""
        alert.addButton(withTitle: "Refuse").keyEquivalent = "\u{1b}"

        let accounts = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 230, height: 26))
        if !question.choices.isEmpty {
            // `addItems` would drop the second of two accounts of one name.
            for name in question.choices {
                accounts.menu?.addItem(NSMenuItem(title: name, action: nil, keyEquivalent: ""))
            }
            alert.accessoryView = accounts
        }
        let response = alert.runInFront(giveUpAfter: timeout)
        guard response == .alertFirstButtonReturn else { return nil }
        return question.choices.isEmpty ? 0 : accounts.indexOfSelectedItem
    }
}

extension NSAlert {
    /// Show the alert over whatever is in front, and close it unanswered when
    /// its time is up.
    @MainActor
    @discardableResult
    func runInFront(giveUpAfter seconds: TimeInterval? = nil) -> NSApplication.ModalResponse {
        window.level = .modalPanel
        window.collectionBehavior.insert([.canJoinAllSpaces, .fullScreenAuxiliary])
        // Out of screenshots and screen sharing: it names sites and accounts.
        window.sharingType = .none
        NSApp.activate(ignoringOtherApps: true)
        let timer = seconds.map { seconds in
            let timer = Timer(timeInterval: seconds, repeats: false) { [window] _ in
                MainActor.assumeIsolated {
                    if NSApp.modalWindow === window { NSApp.abortModal() }
                }
            }
            RunLoop.main.add(timer, forMode: .common)
            return timer
        }
        defer { timer?.invalidate() }
        return runModal()
    }
}
