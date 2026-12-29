import CLaunch
import Foundation
import NetGuardCore

// One binary does several jobs, so memory used while compiling lists is returned to the system when that process ends:
//   netguardd serve   answers DNS queries (started by launchd)
//   netguardd update  downloads lists, compiles rules and tells the service to reload
//   netguardd chrome   serves the Chrome extension (started by Chrome)
//   netguardd bench   measures lookups on the compiled rules

setvbuf(stdout, nil, _IOLBF, 0)
signal(SIGPIPE, SIG_IGN)

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("netguardd: \(message)\n".utf8))
    exit(1)
}

Privileges.dropPermanently()

var arguments = CommandLine.arguments.dropFirst()
// Chrome starts the program with the address of the extension as its first argument.
if arguments.first?.hasPrefix("chrome-extension://") == true { arguments = ["chrome"] + arguments }
func option(_ name: String) -> String? {
    guard let index = arguments.firstIndex(of: name), index + 1 < arguments.endIndex else { return nil }
    return arguments[index + 1]
}
let store = option("--data").map { DataStore(root: URL(fileURLWithPath: $0, isDirectory: true)) } ?? .standard

switch arguments.first {
case "serve":
    let sockets: (udp: Int32, tcp: Int32)
    if let port = option("--port").flatMap(UInt16.init) {
        guard let bound = try? Sockets.listen(port: port) else { fail("cannot listen on 127.0.0.1:\(port)") }
        sockets = bound
    } else {
        func activated(_ name: String) -> Int32 {
            var fd: Int32 = -1
            let count = netguard_activate_socket(name, &fd, 1)
            guard count == 1 else { fail("launchd did not provide socket \(name) (\(count))") }
            return fd
        }
        sockets = (activated("DNSUDP"), activated("DNSTCP"))
    }
    if let user = option("--user"), !Privileges.workAs(user) { fail("cannot work as \(user)") }
    let service = Service(store: store)
    service.start(udp: sockets.udp, tcp: sockets.tcp, followsApp: option("--user") != nil)
    dispatchMain()

case "update":
    let settings = store.loadSettings()
    do {
        if !arguments.contains("--compile-only") {
            let only = option("--list")
            let lists = settings.lists.filter { only == nil || $0.id == only }
            _ = try await FilterUpdater(store: store).update(
                lists, intervalHours: settings.updateIntervalHours, force: arguments.contains("--force"))
        }
        let report = try RuleCompiler.compile(store, settings: settings, forBrowser: arguments.contains("--browser"))
        print("DNS rules: \(report.dnsRules)  Browser rules: \(report.browserRules)  left out: \(report.browserOmitted)")
        _ = try? ControlClient.send(ControlRequest(.reload), to: store)
    } catch {
        fail(error.localizedDescription)
    }

case "chrome":
    guard arguments.contains(ChromeConnection.origin) else { fail("only the NetGuard extension may connect") }
    ChromeMessaging(store: store).run()

case "register-chrome":
    guard let binary = Bundle.main.executableURL else { fail("cannot find this program") }
    do { try ChromeConnection.register(binary) } catch { fail(error.localizedDescription) }

case "status":
    do {
        let response = try ControlClient.send(ControlRequest(.status), to: store)
        print(String(decoding: try DataStore.encoder.encode(response.status), as: UTF8.self))
    } catch {
        fail("the service is not running")
    }

case "probe":
    // The install script calls this before it changes any network setting.
    // With --resolve it also proves that a real name gets an answer from the upstream resolver.
    let port = option("--port").flatMap(UInt16.init) ?? 53
    guard let name = option("--resolve") else { exit(Probe.isRunning(port: port) ? 0 : 1) }
    if Probe.resolves(name, port: port) { exit(0) }
    // The script shows this to the user.
    print((try? ControlClient.send(ControlRequest(.status), to: store))?.status?.upstreamError ?? "no answer")
    exit(1)

case "explain":
    guard let domain = option("--domain") else { fail("--domain is required") }
    let policy = Policy(settings: store.loadSettings(), ruleSet: try? DNSRuleSet(contentsOf: store.dnsRulesURL))
    print(String(decoding: try DataStore.encoder.encode(policy.decide(domain)), as: UTF8.self))

case "bench":
    Benchmark.run(store)

default:
    print("""
        netguardd \(NetGuardInfo.version)
        usage: netguardd serve [--port N] [--user NAME] | update [--force] [--compile-only] [--browser] [--list ID] | register-chrome | status | probe [--port N] [--resolve NAME] | explain --domain NAME | bench
               every command accepts --data FOLDER
        """)
    exit(arguments.isEmpty ? 0 : 1)
}
