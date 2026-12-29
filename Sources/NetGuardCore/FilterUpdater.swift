import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Downloads filter lists over HTTPS. The only network traffic NetGuard creates apart from DNS.
public final class FilterUpdater: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    public enum Failure: LocalizedError, Equatable {
        case notHTTPS, status(Int), tooLarge, notAList, shrank(from: Int, to: Int), blockedByDNS(String), blockedOnMac(String)

        public var errorDescription: String? {
            switch self {
            case .notHTTPS: return "The list must use https."
            case .status(let code): return "The server answered with status \(code)."
            case .tooLarge: return "The list is larger than 30 MB."
            case .notAList: return "The download is not a filter list."
            case .blockedByDNS(let host): return "Your DNS server blocks \(host). Allow it there, or choose another resolver on the DNS page."
            case .blockedOnMac(let host):
                return "The connection to \(host) was refused. A firewall, VPN or filter app may block it. Allow “netguardd” there."
            case .shrank(let old, let new): return "The new version has \(new) lines instead of \(old). The old one was kept."
            }
        }
    }

    public static let maximumSize = 30 * 1024 * 1024
    private let store: DataStore
    private var session: URLSession!

    public init(store: DataStore) {
        self.store = store
        super.init()
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 30
        configuration.timeoutIntervalForResource = 120
        configuration.httpAdditionalHeaders = ["User-Agent": "NetGuard"]
        configuration.httpCookieStorage = nil
        session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    }

    public static func isDue(_ state: FilterListState?, intervalHours: Int, now: Date = Date()) -> Bool {
        guard let checked = state?.lastChecked else { return true }
        // Retry a failed list after an hour instead of waiting for the full interval.
        return now.timeIntervalSince(checked) >= Double(state?.error == nil ? intervalHours : 1) * 3600
    }

    /// Updates enabled lists and returns true when at least one file changed.
    public func update(_ lists: [FilterList], intervalHours: Int, force: Bool) async throws -> Bool {
        try store.createFolders()
        var states = store.loadListStates()
        let due = lists.filter { list in
            list.enabled && (force || Self.isDue(states[list.id], intervalHours: intervalHours)
                || !FileManager.default.fileExists(atPath: store.listURL(list.id).path))
        }
        guard !due.isEmpty else { return false }

        var changed = false
        await withTaskGroup(of: (String, FilterListState, Bool).self) { group in
            for list in due {
                let state = states[list.id] ?? FilterListState()
                group.addTask { await self.update(list, state) }
            }
            for await (id, state, didChange) in group {
                states[id] = state
                changed = changed || didChange
            }
        }
        try store.save(states, to: store.listStateURL)
        return changed
    }

    private func update(_ list: FilterList, _ old: FilterListState) async -> (String, FilterListState, Bool) {
        var state = old
        state.lastChecked = Date()
        do {
            guard let data = try await fetchFromAnySource(list, &state) else {
                state.error = nil
                return (list.id, state, false)
            }
            try install(data, for: list.id)
            state.byteCount = data.count
            state.lastUpdated = Date()
            state.error = nil
            return (list.id, state, true)
        } catch {
            state.error = error.localizedDescription
            // A rejected version must be offered again next time.
            (state.etag, state.lastModified) = (old.etag, old.lastModified)
            return (list.id, state, false)
        }
    }

    /// Tries the publisher first and then its mirrors. The first error is the one to report.
    private func fetchFromAnySource(_ list: FilterList, _ state: inout FilterListState) async throws -> Data? {
        do { return try await fetch(list, from: list.url, &state) } catch let first {
            for mirror in FilterCatalog.mirrors[list.id] ?? [] where list.isBuiltIn {
                // Versions of one server mean nothing to another.
                (state.etag, state.lastModified) = (nil, nil)
                if let data = try? await fetch(list, from: mirror, &state) {
                    (state.etag, state.lastModified) = (nil, nil)
                    return data
                }
            }
            throw Self.explain(first, host: list.url.host ?? "the server")
        }
    }

    /// "Could not connect" has two common causes that need different steps from the user.
    static func explain(_ error: Error, host: String) -> Error {
        guard (error as? URLError)?.code == .cannotConnectToHost else { return error }
        return isBlockedByDNS(host) ? Failure.blockedByDNS(host) : Failure.blockedOnMac(host)
    }

    /// Filtering resolvers answer 0.0.0.0 or a loopback address for names that they block.
    private static func isBlockedByDNS(_ host: String) -> Bool {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        var list: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &list) == 0, let first = list?.pointee.ai_addr else { return false }
        defer { freeaddrinfo(list) }
        let address = first.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
        return address == 0 || address >> 24 == 127
    }

    /// Returns nil when the server says that the list has not changed.
    private func fetch(_ list: FilterList, from url: URL, _ state: inout FilterListState) async throws -> Data? {
        if url.isFileURL {
            let size = try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int ?? 0
            guard size <= Self.maximumSize else { throw Failure.tooLarge }
            return try Data(contentsOf: url)
        }
        guard url.scheme?.lowercased() == "https" else { throw Failure.notHTTPS }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        if FileManager.default.fileExists(atPath: store.listURL(list.id).path) {
            if let etag = state.etag { request.setValue(etag, forHTTPHeaderField: "If-None-Match") }
            if let modified = state.lastModified { request.setValue(modified, forHTTPHeaderField: "If-Modified-Since") }
        }
        // Downloads go to disk, so an endless response cannot fill memory.
        let (file, response) = try await session.download(for: request)
        defer { try? FileManager.default.removeItem(at: file) }
        guard let http = response as? HTTPURLResponse else { throw Failure.notAList }
        if http.statusCode == 304 { return nil }
        guard http.statusCode == 200 else { throw Failure.status(http.statusCode) }
        let size = try FileManager.default.attributesOfItem(atPath: file.path)[.size] as? Int ?? 0
        guard size <= Self.maximumSize else { throw Failure.tooLarge }
        state.etag = http.value(forHTTPHeaderField: "ETag")
        state.lastModified = http.value(forHTTPHeaderField: "Last-Modified")
        return try Data(contentsOf: file)
    }

    /// Checks a download and swaps it in. The previous version stays on disk for a rollback.
    func install(_ data: Data, for id: String) throws {
        guard Self.looksLikeList(data) else { throw Failure.notAList }
        let target = store.listURL(id)
        if let old = try? Data(contentsOf: target) {
            let oldLines = Self.lineCount(old), newLines = Self.lineCount(data)
            if oldLines > 500 && newLines < oldLines / 10 { throw Failure.shrank(from: oldLines, to: newLines) }
            try old.write(to: store.previousListURL(id), options: .atomic)
        }
        try data.write(to: target, options: .atomic)
    }

    /// Restores the version from before the last update.
    public static func rollBack(_ id: String, in store: DataStore) throws {
        let previous = try Data(contentsOf: store.previousListURL(id))
        try previous.write(to: store.listURL(id), options: .atomic)
        try FileManager.default.removeItem(at: store.previousListURL(id))
        var states = store.loadListStates()
        states[id]?.etag = nil
        states[id]?.lastModified = nil
        states[id]?.byteCount = previous.count
        try store.save(states, to: store.listStateURL)
    }

    static func lineCount(_ data: Data) -> Int { data.reduce(0) { $1 == 10 ? $0 + 1 : $0 } }

    /// Rejects login pages, error pages and binary files.
    static func looksLikeList(_ data: Data) -> Bool {
        let head = data.prefix(4096)
        guard !head.isEmpty, !head.contains(0) else { return false }
        let start = String(decoding: head, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !start.hasPrefix("<"), !start.hasPrefix("{") else { return false }
        return FilterParser.lines(in: String(decoding: data, as: UTF8.self)).contains { line in
            switch FilterParser.parse(line) {
            case .network, .cosmetic, .hosts: return true
            default: return false
            }
        }
    }

    /// Follows redirects only to https addresses.
    public func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(request.url?.scheme?.lowercased() == "https" ? request : nil)
    }
}
