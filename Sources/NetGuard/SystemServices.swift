import AppKit
import Foundation
import NetGuardCore
import SafariServices

/// Installs and removes the DNS service. macOS shows its own password prompt for this step.
enum ServiceInstaller {
    enum Failure: LocalizedError {
        case cancelled, failed(String)
        var errorDescription: String? {
            switch self {
            case .cancelled: return "Cancelled."
            case .failed(let message): return message
            }
        }
    }

    static var isInstalled: Bool {
        FileManager.default.fileExists(atPath: "/Library/LaunchDaemons/io.github.kodekit.netguard.dns.plist")
    }

    static func install(_ store: DataStore) async throws {
        guard let binary = Bundle.main.url(forAuxiliaryExecutable: "netguardd") else { throw Failure.failed("NetGuard is damaged. Install it again.") }
        try await run(["install", NSUserName(), store.root.path, binary.path])
    }

    static func uninstall() async throws { try await run(["uninstall"]) }

    private static func run(_ arguments: [String]) async throws {
        guard let script = Bundle.main.url(forResource: "service", withExtension: "sh") else { throw Failure.failed("NetGuard is damaged. Install it again.") }
        let command = (["/bin/bash", script.path] + arguments).map(shellQuote).joined(separator: " ")
        let source = "do shell script \(appleScriptQuote(command)) with prompt \"NetGuard changes the DNS setting of this Mac.\" with administrator privileges"
        try await Task.detached {
            // osascript keeps the prompt outside this process, so the app stays responsive.
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            process.arguments = ["-e", source]
            let errors = Pipe()
            process.standardError = errors
            process.standardOutput = FileHandle.nullDevice
            try process.run()
            let message = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            process.waitUntilExit()
            guard process.terminationStatus != 0 else { return }
            if message.contains("-128") { throw Failure.cancelled }
            throw Failure.failed("DNS protection could not be changed. \(message.trimmingCharacters(in: .whitespacesAndNewlines))")
        }.value
    }

    private static func shellQuote(_ text: String) -> String { "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'" }

    private static func appleScriptQuote(_ text: String) -> String {
        "\"" + text.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }
}

/// Runs the bundled `netguardd` for downloads and compiling.
enum Helper {
    static func run(_ arguments: [String]) async throws {
        guard let binary = Bundle.main.url(forAuxiliaryExecutable: "netguardd") else { throw ServiceInstaller.Failure.failed("NetGuard is damaged. Install it again.") }
        try await Task.detached(priority: .utility) {
            let process = Process()
            process.executableURL = binary
            process.arguments = arguments
            let errors = Pipe()
            process.standardError = errors
            process.standardOutput = FileHandle.nullDevice
            try process.run()
            let message = String(decoding: errors.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            process.waitUntilExit()
            if process.terminationStatus != 0 { throw ServiceInstaller.Failure.failed("Filters could not be updated. \(message)") }
        }.value
    }
}

enum SystemDNS {
    /// Resolves the probe name the way every other app does.
    static func usesNetGuard() async -> Bool {
        await addresses(of: NetGuardInfo.probeName).contains(NetGuardInfo.probeAddress)
    }

    /// Resolves a normal name and returns the time it took, for diagnostics.
    static func resolve(_ name: String) async -> Duration? {
        let start = ContinuousClock.now
        return await addresses(of: name).isEmpty ? nil : ContinuousClock.now - start
    }

    private static func addresses(of name: String) async -> [[UInt8]] {
        await Task.detached {
            var hints = addrinfo()
            hints.ai_family = AF_INET
            hints.ai_socktype = SOCK_STREAM
            var list: UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo(name, nil, &hints, &list) == 0 else { return [] }
            defer { freeaddrinfo(list) }
            var result: [[UInt8]] = []
            var current = list
            while let info = current?.pointee {
                info.ai_addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { address in
                    result.append(withUnsafeBytes(of: address.pointee.sin_addr.s_addr) { Array($0) })
                }
                current = info.ai_next
            }
            return result
        }.value
    }
}

/// SafariServices fails with an unrecognized selector when two background threads use it for the first time at once,
/// so every call starts on the main thread. The calls return at once and answer later.
@MainActor
enum SafariBridge {
    static func isEnabled() async -> Bool {
        await withCheckedContinuation { continuation in
            SFContentBlockerManager.getStateOfContentBlocker(withIdentifier: NetGuardInfo.safariExtensionID) { @Sendable state, _ in
                continuation.resume(returning: state?.isEnabled ?? false)
            }
        }
    }

    /// Makes Safari compile the current rules. Returns a message when that fails.
    static func reload() async -> String? {
        await withCheckedContinuation { continuation in
            SFContentBlockerManager.reloadContentBlocker(withIdentifier: NetGuardInfo.safariExtensionID) { @Sendable error in
                continuation.resume(returning: error?.localizedDescription)
            }
        }
    }

    static func openSettings() {
        SFSafariApplication.showPreferencesForExtension(withIdentifier: NetGuardInfo.safariExtensionID) { @Sendable _ in }
    }
}
