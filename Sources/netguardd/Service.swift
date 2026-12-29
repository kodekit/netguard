import Foundation
import NetGuardCore
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

/// Connects the DNS server with the rules, the counters and the app.
final class Service {
    private let store: DataStore
    private let queue = DispatchQueue(label: "netguard.service", qos: .userInitiated)
    private let resolvers = Resolvers()
    private var server: DNSServer!
    private var control: ControlServer!

    private var settings = Settings()
    private var policy: Policy
    private var ruleCount = 0
    private var pausedUntil: Date?
    private var log = RequestLog()
    private var statistics: Statistics
    private var statisticsChanged = false
    private var upstreamError: String?
    private var housekeeping: DispatchSourceTimer?
    private var terminationSources: [DispatchSourceSignal] = []
    private var updater: Process?
    /// Missing in tests, which run the service without the app.
    private var session: AppSession?

    init(store: DataStore) {
        self.store = store
        policy = Policy(settings: Settings(), ruleSet: nil)
        statistics = store.load(Statistics.self, from: store.statisticsURL) ?? Statistics()
    }

    func start(udp: Int32, tcp: Int32, followsApp: Bool) {
        try? store.createFolders()
        queue.sync {
            pausedUntil = store.loadPause()
            resolvers.watch(on: queue)
            reload()
            server = DNSServer(queue: queue, handlers: .init(
                query: { [unowned self] in handle($0, $1) },
                answer: { [unowned self] in inspect($0, $1, query: $2) },
                servers: { [unowned self] in resolvers.servers },
                upstreamHealth: { [unowned self] error in
                    upstreamError = error
                    if error != nil { session?.upstreamFailed() }
                }))
            resolvers.onChange = { [unowned self] in
                server.forgetHealth()
                session?.checkNow()
            }
            // Creates its socket file before the first query, because `Privileges.asRoot` changes the whole process.
            control = ControlServer(path: store.controlSocketURL.path, queue: queue) { [unowned self] in respond(to: $0) }
            control.start()
            server.start(udp: udp, tcp: tcp)
            startHousekeeping()
            guard followsApp else { return }
            let follower = AppSession(store: store, queue: queue, handlers: .init(
                checkUpstream: { [unowned self] in server.checkUpstream($0) },
                ended: { [unowned self] in stop() }))
            session = follower
            follower.start()
        }
        saveOnTermination()
    }

    // MARK: Decisions

    private var isFiltering: Bool {
        session?.isOpen != false && settings.protectionEnabled && settings.dnsEnabled && (pausedUntil.map { $0 <= Date() } ?? true)
    }

    private func handle(_ question: DNSMessage.Question, _ query: UnsafeBufferPointer<UInt8>) -> DNSServer.Verdict {
        if question.nameString == NetGuardInfo.probeName {
            return .reply(DNSMessage.addressReply(to: query, question: question, address: NetGuardInfo.probeAddress))
        }
        guard isFiltering, question.qclass == 1 else { return .forward }
        let decision = policy.decide(question.name)
        record(question, decision, alias: nil)
        return decision.action == .blocked ? .reply(DNSMessage.blockedReply(to: query, question: question)) : .forward
    }

    /// Blocks a name that is only an alias of a blocked tracker. A user's own allow rule still wins.
    private func inspect(_ question: DNSMessage.Question, _ answer: UnsafeBufferPointer<UInt8>, query: [UInt8]) -> [UInt8]? {
        guard isFiltering, settings.blockCNAMETrackers else { return nil }
        let targets = DNSMessage.cnameTargets(answer, after: question)
        guard !targets.isEmpty, policy.decide(question.name).action == .passed else { return nil }
        for target in targets {
            let decision = policy.decide(target)
            if decision.action == .allowed { return nil }
            guard decision.action == .blocked else { continue }
            record(question, decision, alias: String(decoding: target, as: UTF8.self), isRepeat: true)
            return query.withUnsafeBufferPointer { DNSMessage.blockedReply(to: $0, question: question) }
        }
        return nil
    }

    private func record(_ question: DNSMessage.Question, _ decision: Decision, alias: String?, isRepeat: Bool = false) {
        let now = Date()
        let name = question.nameString
        statistics.record(name, decision, countsQuery: !isRepeat, at: now)
        statisticsChanged = true
        if settings.logEnabled { log.append(name, DNSMessage.typeName(question.type), decision, alias: alias, at: now) }
    }

    /// Counts what a browser blocked. The DNS counters stay as they are, because these requests never reached DNS.
    private func record(_ block: BrowserBlock) {
        let now = Date()
        statistics.record(block.domain, block.decision, countsQuery: false, at: now)
        statisticsChanged = true
        if settings.logEnabled { log.append(block.domain, block.type, block.decision, alias: nil, browser: block.browser, at: now) }
    }

    // MARK: State

    private func reload() {
        let before = settings
        settings = store.loadSettings()
        // Without this, macOS keeps an earlier answer and a new rule seems not to work.
        if server != nil, before != settings { SystemCache.flush() }
        let ruleSet = try? DNSRuleSet(contentsOf: store.dnsRulesURL)
        ruleCount = ruleSet?.ruleCount ?? 0
        policy = Policy(settings: settings, ruleSet: ruleSet)
        resolvers.use(custom: settings.upstreamServers)
        if !settings.logEnabled { log.clear() }
    }

    private func respond(to request: ControlRequest) -> ControlResponse {
        var response = ControlResponse()
        switch request.command {
        case .status: break
        case .statistics: response.statistics = statistics
        case .log: response.log = log.entries(after: request.after ?? 0, limit: min(request.limit ?? 1000, log.capacity))
        case .pause:
            pausedUntil = Date().addingTimeInterval(Double(min(max(request.seconds ?? 30, 1), 86_400)))
            store.savePause(until: pausedUntil)
        case .resume:
            pausedUntil = nil
            store.savePause(until: nil)
        case .reload: reload()
        case .clearLog: log.clear()
        case .resetStatistics:
            statistics = Statistics()
            saveStatistics()
        case .record: request.blocked?.forEach(record)
        case .explain: response.decision = request.domain.map(policy.decide)
        }
        var status = ServiceStatus()
        status.version = NetGuardInfo.version
        status.filtering = isFiltering
        status.pausedUntil = pausedUntil.flatMap { $0 > Date() ? $0 : nil }
        status.rules = ruleCount
        status.upstreams = resolvers.servers
        status.upstreamOrigin = resolvers.origin
        status.upstreamError = upstreamError
        status.connected = session?.isConnected ?? false
        response.status = status
        return response
    }

    // MARK: Background work

    /// Every 15 minutes: save counters and check whether a list is due. The leeway lets macOS group wakeups.
    private func startHousekeeping() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 30, repeating: 900, leeway: .seconds(30))
        timer.setEventHandler { [unowned self] in
            if statisticsChanged { saveStatistics() }
            updateListsIfDue()
        }
        timer.resume()
        housekeeping = timer
    }

    private func updateListsIfDue() {
        guard updater?.isRunning != true else { return }
        let states = store.loadListStates()
        let isDue = settings.lists.contains {
            $0.enabled && FilterUpdater.isDue(states[$0.id], intervalHours: settings.updateIntervalHours)
        }
        guard isDue, let executable = Bundle.main.executableURL else { return }
        let process = Process()
        process.executableURL = executable
        process.arguments = ["update", "--data", store.root.path]
        process.qualityOfService = .utility
        updater = process
        try? process.run()
    }

    private func saveStatistics() {
        statisticsChanged = false
        try? store.save(statistics, to: store.statisticsURL)
    }

    /// launchd keeps the port and starts the service again when the app wakes it.
    private func stop() -> Never {
        if statisticsChanged { saveStatistics() }
        unlink(store.controlSocketURL.path)
        exit(0)
    }

    private func saveOnTermination() {
        for number in [SIGTERM, SIGINT] {
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: queue)
            source.setEventHandler { [unowned self] in
                stop()
            }
            source.resume()
            terminationSources.append(source)
        }
    }
}
