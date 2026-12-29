import AppKit
import NetGuardCore
import Observation
import ServiceManagement

enum Page: String, CaseIterable, Identifiable {
    case dashboard, filters, rules, allowlist, log, dns, privacy, settings
    var id: String { rawValue }

    var title: String {
        switch self {
        case .dashboard: return "Dashboard"
        case .filters: return "Filters"
        case .rules: return "My Rules"
        case .allowlist: return "Allowlist"
        case .log: return "Blocking Log"
        case .dns: return "DNS Protection"
        case .privacy: return "Privacy"
        case .settings: return "Settings"
        }
    }

    var symbol: String {
        switch self {
        case .dashboard: return "house"
        case .filters: return "line.3.horizontal.decrease.circle"
        case .rules: return "checklist"
        case .allowlist: return "checkmark.circle"
        case .log: return "list.bullet.rectangle"
        case .dns: return "network"
        case .privacy: return "hand.raised"
        case .settings: return "gearshape"
        }
    }
}

enum ProtectionState: Equatable {
    case notSetUp, off, starting, paused(Date), attention(String), protected
}

/// State and actions shared by all views. Talks to the DNS service; never blocks the main thread on it.
@MainActor
@Observable
final class AppModel {
    enum Surface { case window, panel }

    let store = DataStore.standard
    var page: Page = UserDefaults.standard.string(forKey: "page").flatMap(Page.init) ?? .dashboard
    /// Text that another page asked the log or a form to start with.
    var logSearch = ""
    var newRuleKind: RuleKind?

    private(set) var settings: Settings
    private(set) var listStates: [String: FilterListState]
    private(set) var report: CompileReport?
    private(set) var status: ServiceStatus?
    private(set) var statistics = Statistics()
    private(set) var log: [LogEntry] = []
    var isLogLive = true
    /// True when a real macOS lookup went through NetGuard. This, not the settings, decides "protected".
    private(set) var systemUsesNetGuard = false
    /// Browsers whose extension is connected at the moment.
    private(set) var browserConnections: [ChromeConnection.Info] = []
    var isBrowserSetupOpen = false
    /// Names the work in progress, or nil.
    private(set) var activity: String?
    var errorMessage: String?
    private var undoStack: [[UserRule]] = []
    var canUndo: Bool { !undoStack.isEmpty }

    /// Kept for the life of the app; the DNS service and the browser helpers stop filtering when it is gone.
    @ObservationIgnored private var presence: AppPresence?
    private var isStarting = false
    @ObservationIgnored private var recovery: Task<Void, Never>?
    @ObservationIgnored var onStateChange: () -> Void = {}
    @ObservationIgnored var openMainWindow: () -> Void = {}
    @ObservationIgnored private var visible: Set<Surface> = []
    @ObservationIgnored private var timer: Timer?
    @ObservationIgnored private var compileTask: Task<Void, Never>?
    @ObservationIgnored private var ticks = 0
    @ObservationIgnored private var settingsDate: Date?

    init() {
        settings = store.loadSettings()
        listStates = store.loadListStates()
        report = store.load(CompileReport.self, from: store.compileReportURL)
        settingsDate = dateOfSettings()
    }

    func start() {
        try? store.createFolders()
        presence = AppPresence(holding: store)
        if !FileManager.default.fileExists(atPath: store.settingsURL.path) { try? store.save(settings) }
        if ExtensionInstaller.isInstalled(store) { installExtension() }     // brings an earlier version up to date
        Task { await startService() }
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in await self?.refresh(checkSystem: true) }
        }
    }

    // MARK: State

    var isInstalled: Bool { ServiceInstaller.isInstalled }

    var state: ProtectionState {
        guard isInstalled else { return .notSetUp }
        if isStarting { return .starting }
        guard let status else { return .attention("The DNS service is not running.") }
        guard status.version == NetGuardInfo.version else {
            return .attention("The DNS service is still version \(status.version). Repair updates it.")
        }
        guard settings.protectionEnabled else { return .off }
        if let until = status.pausedUntil { return .paused(until) }
        guard settings.dnsEnabled else {
            return isBrowserActive ? .attention("DNS protection is off. Only the browser is filtered.") : .off
        }
        guard status.rules > 0 else { return .attention(downloadProblem ?? "No filter rules are loaded. Update the filters.") }
        if !status.connected, let error = status.upstreamError {
            return .attention("NetGuard cannot reach your DNS servers, so DNS filtering waits and the Mac uses them directly. "
                + "If NetWatch or another firewall is running, allow “netguardd” there. (\(error))")
        }
        guard systemUsesNetGuard else { return .attention("macOS is not sending DNS queries to NetGuard. A VPN or a new network can cause this.") }
        guard status.upstreamHealthy else { return .attention("The DNS resolver is not answering: \(status.upstreamError ?? "").") }
        return .protected
    }

    var stateTitle: String {
        switch state {
        case .notSetUp: return "Set up protection"
        case .off: return "Protection is off"
        case .starting: return "Starting protection"
        case .paused(let date): return "Paused until \(date.formatted(date: .omitted, time: .standard))"
        case .attention: return "Needs attention"
        case .protected: return "You’re protected"
        }
    }

    /// Always names each layer, so DNS filtering is never mistaken for complete ad removal.
    var stateDetail: String {
        switch state {
        case .notSetUp: return "NetGuard filters DNS on this Mac. macOS asks for your password once."
        case .off: return "Ads and trackers are not blocked."
        case .starting: return "macOS switches to NetGuard for DNS."
        case .paused: return "Filtering resumes by itself."
        case .attention(let reason): return reason
        case .protected:
            return "System DNS is active  •  \(browserTitle)"
        }
    }

    var browserTitle: String {
        if !settings.browserInUse { return "Browser extension is not set up" }
        if !settings.browserEnabled { return "Page filtering is off" }
        guard let browser = browserConnections.first?.browser else { return "No browser is connected" }
        return "\(browser) page filtering is active"
    }

    var isBrowserActive: Bool { settings.protectionEnabled && settings.browserEnabled && !browserConnections.isEmpty }

    var activeCategories: [String] {
        FilterCategory.allCases.filter { category in settings.lists.contains { $0.enabled && $0.category == category } }
            .map { $0 == .privacy ? "Trackers" : $0 == .security ? "Malware" : $0.title }
    }

    /// Why no list could be downloaded, or nil when at least one is there.
    var downloadProblem: String? {
        let states = settings.lists.filter(\.enabled).map { listStates[$0.id] }
        guard states.allSatisfy({ ($0?.ruleCount ?? 0) == 0 }), let error = states.lazy.compactMap({ $0?.error }).first else { return nil }
        return "The filter lists could not be downloaded. \(error)"
    }

    // MARK: Refresh

    /// Polls only while something is on screen.
    func setVisible(_ surface: Surface, _ isVisible: Bool) {
        let before = visible
        if isVisible { visible.insert(surface) } else { visible.remove(surface) }
        guard before != visible else { return }
        timer?.invalidate()
        timer = nil
        guard !visible.isEmpty else { log = []; return }
        Task { await refresh(checkSystem: true) }
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.ticks += 1
                await self.refresh(checkSystem: self.ticks % 5 == 0)
            }
        }
        timer?.tolerance = 0.5
    }

    func refresh(checkSystem: Bool = false) async {
        readOutsideChanges()
        let store = store
        let wantsLog = page == .log && isLogLive && visible.contains(.window)
        let lastID = log.last?.id ?? 0
        let result = await Task.detached { () -> (ServiceStatus?, Statistics?, [LogEntry]) in
            let response = try? ControlClient.send(ControlRequest(.statistics), to: store)
            let log = wantsLog ? try? ControlClient.send(ControlRequest(.log, after: lastID, limit: 2000), to: store).log : nil
            return (response?.status, response?.statistics, log ?? [])
        }.value
        let before = state
        if status != result.0 { status = result.0 }
        if let new = result.1, new != statistics { statistics = new }
        if !result.2.isEmpty, result.2.first!.id > (log.last?.id ?? 0) || log.isEmpty {
            log.append(contentsOf: result.2)
            if log.count > 4000 { log.removeFirst(log.count - 4000) }
        }
        if checkSystem {
            systemUsesNetGuard = await SystemDNS.usesNetGuard()
            let compiled = store.load(CompileReport.self, from: store.compileReportURL)
            if compiled != report { report = compiled }
            let states = store.loadListStates()
            if states != listStates { listStates = states }
            removeExpiredEntries()
        }
        if before != state { onStateChange() }
    }

    // MARK: Settings

    /// Saves a change. `compiles` is true when the change affects the rule files, not only the running service.
    func update(compiles: Bool = false, _ change: (inout Settings) -> Void) {
        do {
            let new = try store.editSettings(change)
            settingsDate = dateOfSettings()
            guard new != settings else { return }
            settings = new
        } catch {
            errorMessage = "Settings could not be saved. \(error.localizedDescription)"
            return
        }
        send(ControlRequest(.reload))
        if compiles { scheduleCompile() }
        onStateChange()
    }

    /// The browser extension changes the same settings, so look for a newer file and for connections.
    private func readOutsideChanges() {
        let connections = ChromeConnection.active(in: store)
        if connections != browserConnections { browserConnections = connections }
        let date = dateOfSettings()
        guard date != settingsDate else { return }
        settingsDate = date
        guard let new = store.load(Settings.self, from: store.settingsURL), new != settings else { return }
        settings = new
        undoStack = []                                        // an undo would also remove what came from the browser
    }

    private func dateOfSettings() -> Date? {
        try? FileManager.default.attributesOfItem(atPath: store.settingsURL.path)[.modificationDate] as? Date
    }

    private func send(_ request: ControlRequest) {
        let store = store
        Task {
            await Task.detached { _ = try? ControlClient.send(request, to: store) }.value
            await refresh()
        }
    }

    func setProtection(_ isOn: Bool) {
        if isOn && !isInstalled { setUp(); return }
        if isOn { send(ControlRequest(.resume)) }
        update(compiles: true) { settings in
            settings.protectionEnabled = isOn
            if isOn && !settings.dnsEnabled && !settings.browserEnabled { settings.dnsEnabled = true }
        }
    }

    func pause(seconds: Int) { send(ControlRequest(.pause, seconds: seconds)) }
    func resume() { send(ControlRequest(.resume)) }
    func clearLog() { log = []; send(ControlRequest(.clearLog)) }
    func resetStatistics() { send(ControlRequest(.resetStatistics)) }

    // MARK: Filters

    func updateFilters(only id: String? = nil) {
        run("Updating filters", ["update", "--force"] + (id.map { ["--list", $0] } ?? []))
    }

    func rollBack(_ list: FilterList) {
        do {
            try FilterUpdater.rollBack(list.id, in: store)
            run("Compiling rules", ["update", "--compile-only"])
        } catch { errorMessage = "The earlier version could not be restored. \(error.localizedDescription)" }
    }

    /// Returns a message when the list cannot be added.
    func addList(name: String, url: URL, category: FilterCategory, layers: FilterLayers) -> String? {
        guard url.isFileURL || (url.scheme?.lowercased() == "https" && url.host() != nil) else { return "Enter an https address." }
        if let existing = settings.lists.first(where: { $0.url == url }) { return "“\(existing.name)” already uses this address." }
        let list = FilterList(
            id: "custom-" + UUID().uuidString.lowercased(), name: name.isEmpty ? url.deletingPathExtension().lastPathComponent : name,
            url: url, category: category, layers: layers, enabled: true)
        update { $0.lists.append(list) }
        updateFilters(only: list.id)
        return nil
    }

    func removeList(_ list: FilterList) {
        update(compiles: true) { $0.lists.removeAll { $0.id == list.id } }
        try? FileManager.default.removeItem(at: store.listURL(list.id))
        try? FileManager.default.removeItem(at: store.previousListURL(list.id))
    }

    func setList(_ list: FilterList, enabled: Bool) {
        let needsDownload = enabled && !FileManager.default.fileExists(atPath: store.listURL(list.id).path)
        update(compiles: !needsDownload) { settings in
            guard let index = settings.lists.firstIndex(where: { $0.id == list.id }) else { return }
            settings.lists[index].enabled = enabled
        }
        if needsDownload { updateFilters(only: list.id) }
    }

    // MARK: Rules

    func editRules(_ change: (inout [UserRule]) -> Void) {
        undoStack.append(settings.userRules)
        if undoStack.count > 20 { undoStack.removeFirst() }
        update(compiles: true) { change(&$0.userRules) }
    }

    func undoRuleEdit() {
        guard let previous = undoStack.popLast() else { return }
        update(compiles: true) { $0.userRules = previous }
    }

    func addRule(_ text: String) {
        guard !settings.userRules.contains(where: { $0.text == text }) else { return }
        editRules { $0.insert(UserRule(text: text), at: 0) }
    }

    /// Blocks or allows exactly this host, like the buttons of the browser extension.
    func choose(_ choice: DomainChoice, for host: String) {
        var new = settings
        new.choose(choice, for: host)
        guard new.userRules.map(\.text) != settings.userRules.map(\.text) || new.allowlist != settings.allowlist else { return }
        undoStack = []                                        // it can also change the allowlist, which Undo does not cover
        update(compiles: true) { $0.choose(choice, for: host) }
    }

    func allow(_ entry: AllowlistEntry) {
        update(compiles: true) { settings in
            settings.allowlist.removeAll { $0.domain == entry.domain && $0.scope == entry.scope }
            settings.allowlist.insert(entry, at: 0)
        }
    }

    private func removeExpiredEntries() {
        guard settings.allowlist.contains(where: { !$0.isActive() }) else { return }
        update(compiles: true) { $0.allowlist.removeAll { !$0.isActive() } }
    }

    // MARK: Background work

    /// Waits briefly, so that several quick changes lead to one compile.
    private func scheduleCompile() {
        compileTask?.cancel()
        compileTask = Task {
            try? await Task.sleep(for: .milliseconds(600))
            guard !Task.isCancelled else { return }
            run("Compiling rules", ["update", "--compile-only"])
        }
    }

    /// Runs the helper as a separate process. Its memory returns to the system when it ends.
    private func run(_ title: String, _ arguments: [String]) {
        Task {
            while activity != nil { try? await Task.sleep(for: .milliseconds(200)) }
            await runHelper(title, arguments)
        }
    }

    private func runHelper(_ title: String, _ arguments: [String]) async {
        activity = title
        defer { activity = nil }
        do { try await Helper.run(arguments) } catch { errorMessage = error.localizedDescription }
        listStates = store.loadListStates()
        report = store.load(CompileReport.self, from: store.compileReportURL)
        await refresh(checkSystem: true)
    }

    // MARK: Browser extension

    func setUpBrowser() {
        if installExtension() { isBrowserSetupOpen = true }
    }

    @discardableResult
    private func installExtension() -> Bool {
        do { try ExtensionInstaller.install(store); return true } catch { errorMessage = error.localizedDescription; return false }
    }

    func removeBrowser() {
        ExtensionInstaller.uninstall(store)
        update { $0.browserInUse = false }
    }

    // MARK: Service

    /// The service runs only while the app is open. Waits until macOS asks it.
    private func startService() async {
        if isInstalled {
            isStarting = true
            onStateChange()
            for _ in 0..<40 {
                ServiceStarter.wake()
                if await SystemDNS.usesNetGuard() { break }
                await refresh()
                if let status, !status.connected, status.upstreamError != nil { break }
                try? await Task.sleep(for: .milliseconds(250))
            }
            isStarting = false
        }
        await refresh(checkSystem: true)
        onStateChange()
        followRecovery()
    }

    /// The service connects by itself once nothing blocks it. The menu bar item must show that also while no window is open.
    private func followRecovery() {
        recovery?.cancel()
        recovery = Task {
            while !Task.isCancelled, case .attention = state {
                try? await Task.sleep(for: .seconds(5))
                await refresh(checkSystem: true)
            }
        }
    }

    func setUp() {
        Task {
            if (report?.dnsRules ?? 0) == 0 { await runHelper("Downloading filters", ["update"]) }
            activity = "Setting up DNS protection"
            defer { activity = nil }
            do {
                try await ServiceInstaller.install(store)
                update { $0.protectionEnabled = true; $0.dnsEnabled = true }
            } catch ServiceInstaller.Failure.cancelled {
            } catch {
                // Both steps often fail for the same reason, so show both.
                errorMessage = [error.localizedDescription, downloadProblem].compactMap { $0 }.joined(separator: "\n\n")
            }
            await startService()
        }
    }

    func removeService() {
        Task {
            activity = "Removing DNS protection"
            defer { activity = nil }
            do { try await ServiceInstaller.uninstall() } catch ServiceInstaller.Failure.cancelled {
            } catch { errorMessage = error.localizedDescription }
            status = nil
            await refresh(checkSystem: true)
            onStateChange()
        }
    }

    var startsAtLogin: Bool { SMAppService.mainApp.status == .enabled }

    func setStartsAtLogin(_ isOn: Bool) {
        do { try isOn ? SMAppService.mainApp.register() : SMAppService.mainApp.unregister() } catch {
            errorMessage = "The login item could not be changed. \(error.localizedDescription)"
        }
    }

    // MARK: Import and export

    func exportSettings() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "NetGuard settings.json"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try store.save(settings, to: url) } catch { errorMessage = error.localizedDescription }
    }

    func importSettings() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        guard let imported = store.load(Settings.self, from: url) else {
            errorMessage = "This file does not contain NetGuard settings."
            return
        }
        update { $0 = imported }
        updateFilters()
    }

    func exportRules() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "My rules.txt"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let text = settings.userRules.map { ($0.enabled ? "" : "! off: ") + $0.text }.joined(separator: "\n") + "\n"
        do { try Data(text.utf8).write(to: url) } catch { errorMessage = error.localizedDescription }
    }

    func importRules() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.plainText]
        guard panel.runModal() == .OK, let url = panel.url, let text = try? String(contentsOf: url, encoding: .utf8) else { return }
        let existing = Set(settings.userRules.map(\.text))
        let lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("!") && !existing.contains($0) }
        let valid = lines.filter { UserRule.problem(in: $0) == nil }
        editRules { $0.append(contentsOf: valid.map { UserRule(text: $0) }) }
        if valid.count < lines.count { errorMessage = "\(valid.count) rules were imported. \(lines.count - valid.count) are not supported and were skipped." }
    }

    func copyDiagnostics() {
        let lines = [
            "NetGuard \(NetGuardInfo.version), macOS \(ProcessInfo.processInfo.operatingSystemVersionString)",
            "State: \(stateTitle)",
            "Service installed: \(isInstalled), running: \(status != nil), version: \(status?.version ?? "none")",
            "macOS uses NetGuard for DNS: \(systemUsesNetGuard)",
            "Resolver source: \(status?.upstreamOrigin ?? "none"), error: \(status?.upstreamError ?? "none")",
            "DNS rules: \(report?.dnsRules ?? 0), browser rules: \(report?.browserRules ?? 0), left out: \(report?.browserOmitted ?? 0)",
            "Browser extension: \(browserTitle), versions: \(browserConnections.map(\.extensionVersion))",
        ] + settings.lists.filter(\.enabled).map { "List \($0.name): \(listStates[$0.id]?.ruleCount ?? 0) rules, error: \(listStates[$0.id]?.error ?? "none")" }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
    }
}
