import CLocket
import Foundation

struct EngineError: LocalizedError {
    let errorDescription: String?
}

/// The Rust half of the app: the vault, and the socket browsers reach it by.
/// It does its own locking, so any thread may call it.
final class Engine: @unchecked Sendable {
    private let handle: OpaquePointer

    init(vault: URL) throws {
        var error: UnsafeMutablePointer<CChar>?
        let started = locket_start(
            vault.path,
            { _, question in Int32(Approval.ask(String(cString: question)) ?? -1) },
            nil,
            &error
        )
        guard let started else {
            throw EngineError(errorDescription: take(error) ?? "The engine did not start.")
        }
        handle = started
    }

    var isUnlocked: Bool { locket_is_unlocked(handle) }

    func lock() { locket_lock(handle) }

    func unlock(_ passphrase: String) throws {
        try withBytes(of: passphrase) { locket_unlock(handle, $0, $1) }
    }

    func create(_ passphrase: String) throws {
        try withBytes(of: passphrase) { locket_create(handle, $0, $1) }
    }

    func tick() throws { try check(locket_tick(handle)) }

    /// The sync server this Mac is signed in to.
    var syncServer: String? { take(locket_sync_server(handle)) }

    /// Start signing in: the code to show, and the page to approve it on.
    func beginSync(with server: String) throws -> (code: String, page: URL) {
        var error: UnsafeMutablePointer<CChar>?
        let answer = take(locket_sync_begin(handle, server, &error))
        guard let lines = answer?.split(separator: "\n"), lines.count == 2, let page = URL(string: String(lines[1]))
        else {
            throw EngineError(errorDescription: take(error) ?? "The sync server's answer makes no sense.")
        }
        return (String(lines[0]), page)
    }

    /// Blocks until the code is approved, or `cancelSync`.
    func finishSync() throws { try check(locket_sync_finish(handle)) }
    func cancelSync() { locket_sync_cancel(handle) }
    /// Blocks for as long as the network takes.
    func sync() throws { try check(locket_sync_run(handle)) }
    func signOutOfSync() throws { try check(locket_sync_sign_out(handle)) }

    static func setUpBrowsers(host: String, extensionFolder: String, otherID: String) throws -> [String] {
        var error: UnsafeMutablePointer<CChar>?
        guard let names = take(locket_set_up_browsers(host, extensionFolder, otherID, &error)) else {
            throw EngineError(errorDescription: take(error) ?? "The browsers could not be set up.")
        }
        return names.split(separator: "\n").map(String.init)
    }

    /// The copy handed over is wiped. The `String` it was made from is
    /// AppKit's to free, and cannot be.
    private func withBytes(
        of passphrase: String,
        _ body: (UnsafePointer<UInt8>?, Int) -> UnsafeMutablePointer<CChar>?
    ) throws {
        var bytes = Array(passphrase.utf8)
        defer { bytes.withUnsafeMutableBytes { _ = memset_s($0.baseAddress, $0.count, 0, $0.count) } }
        try check(bytes.withUnsafeBufferPointer { body($0.baseAddress, $0.count) })
    }

    private func check(_ error: UnsafeMutablePointer<CChar>?) throws {
        if let message = take(error) { throw EngineError(errorDescription: message) }
    }
}

private func take(_ string: UnsafeMutablePointer<CChar>?) -> String? {
    guard let string else { return nil }
    defer { locket_string_free(string) }
    return String(cString: string)
}
