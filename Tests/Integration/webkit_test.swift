// Loads compiled rules into the real WebKit engine, the one Safari uses, and checks what a page can load.
//
// usage: swift webkit_test.swift PATH_TO_NETGUARDD [SAFARI_JSON_OF_REAL_LISTS]
import AppKit
import Network
import WebKit

setvbuf(stdout, nil, _IOLBF, 0)
let binary = CommandLine.arguments[1]
var failures = 0
func check(_ name: String, _ condition: Bool, _ detail: String = "") {
    print((condition ? "ok    " : "FAIL  ") + name + (detail.isEmpty ? "" : "  (\(detail))"))
    if !condition { failures += 1 }
}

/// Serves the test page and scripts that record their own name.
final class Server {
    let listener = try! NWListener(using: .tcp, on: .any)
    static let page = """
        <html><body><div id=generic class=ad-box>x</div><div id=site class=promo>x</div><div id=plain>x</div>
        <script>window.loaded=[]</script>
        <script src="/ads/banner.js"></script><script src="/ads/allowed.js"></script><script src="/content.js"></script>
        <script src="http://127.0.0.1:PORT/third.js"></script></body></html>
        """
    func start(_ ready: @escaping (UInt16) -> Void) {
        listener.stateUpdateHandler = { if case .ready = $0 { ready(self.listener.port!.rawValue) } }
        listener.newConnectionHandler = { connection in
            connection.start(queue: .main)
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, _ in
                let request = String(decoding: data ?? Data(), as: UTF8.self)
                let path = request.split(separator: " ").dropFirst().first.map(String.init) ?? "/"
                let isScript = path.hasSuffix(".js")
                let body = isScript ? "window.loaded.push('\(path)')" : Self.page.replacingOccurrences(of: "PORT", with: String(self.listener.port!.rawValue))
                let reply = "HTTP/1.1 200 OK\r\nContent-Type: \(isScript ? "text/javascript" : "text/html")\r\nContent-Length: \(body.utf8.count)\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n\(body)"
                connection.send(content: Data(reply.utf8), completion: .contentProcessed { _ in connection.cancel() })
            }
        }
        listener.start(queue: .main)
    }
}

final class Loader: NSObject, WKNavigationDelegate {
    var finished: CheckedContinuation<Void, Never>?
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) { finished?.resume(); finished = nil }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        print("load failed: \(error)"); finished?.resume(); finished = nil
    }
}

struct Outcome { var loaded: Set<String>; var hidden: Set<String> }

func compileRules(_ list: String, allowSite: Bool) throws -> String {
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
    let source = folder.appendingPathComponent("list.txt")
    try list.write(to: source, atomically: true, encoding: .utf8)
    var lists: [[String: Any]] = ["adguard-dns", "easylist", "easyprivacy", "urlhaus", "apple-telemetry", "easylist-cookies"].map {
        ["id": $0, "name": $0, "url": "https://invalid.example/", "category": "ads", "layers": 1, "enabled": false]
    }
    lists.append(["id": "test", "name": "test", "url": source.absoluteString, "category": "ads", "layers": 2, "enabled": true])
    var settings: [String: Any] = ["lists": lists]
    if allowSite { settings["allowlist"] = [["id": UUID().uuidString, "domain": "localhost", "includeSubdomains": true, "scope": "site"]] }
    try JSONSerialization.data(withJSONObject: settings).write(to: folder.appendingPathComponent("settings.json"))
    let process = Process()
    process.executableURL = URL(fileURLWithPath: binary)
    process.arguments = ["update", "--browsers", "--data", folder.path]
    process.standardOutput = FileHandle.nullDevice
    try process.run()
    process.waitUntilExit()
    return try String(contentsOf: folder.appendingPathComponent("safari.json"), encoding: .utf8)
}

@MainActor func load(_ port: UInt16, rules: String) async throws -> Outcome {
    let store = WKContentRuleListStore(url: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString))!
    let list = try await store.compileContentRuleList(forIdentifier: "test", encodedContentRuleList: rules)!
    let configuration = WKWebViewConfiguration()
    configuration.websiteDataStore = .nonPersistent()
    configuration.userContentController.add(list)
    let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 400, height: 300), configuration: configuration)
    let loader = Loader()
    view.navigationDelegate = loader
    await withCheckedContinuation { continuation in
        loader.finished = continuation
        view.load(URLRequest(url: URL(string: "http://localhost:\(port)/")!))
    }
    let loaded = try await view.evaluateJavaScript("window.loaded") as? [String] ?? []
    let hidden = try await view.evaluateJavaScript(
        "['generic','site','plain'].filter(i=>getComputedStyle(document.getElementById(i)).display==='none')") as? [String] ?? []
    return Outcome(loaded: Set(loaded), hidden: Set(hidden))
}

@MainActor func runTests(_ port: UInt16) async {
    do {
        let list = "/ads/*$script\n@@/ads/allowed.js\n||127.0.0.1^$third-party\n##.ad-box\nlocalhost##.promo\nother.example###plain\n"
        var outcome = try await load(port, rules: compileRules(list, allowSite: false))
        check("requests are blocked, exceptions and content load", outcome.loaded == ["/ads/allowed.js", "/content.js"], "\(outcome.loaded.sorted())")
        check("elements are hidden on the right site only", outcome.hidden == ["generic", "site"], "\(outcome.hidden.sorted())")

        outcome = try await load(port, rules: compileRules(list + "@@||localhost^$generichide\n", allowSite: false))
        check("generichide keeps site rules", outcome.hidden == ["site"] && !outcome.loaded.contains("/ads/banner.js"), "\(outcome.hidden.sorted())")

        outcome = try await load(port, rules: compileRules(list, allowSite: true))
        check("an allowlisted site is untouched", outcome.loaded.count == 4 && outcome.hidden.isEmpty, "\(outcome.loaded.count) scripts")

        outcome = try await load(port, rules: compileRules("||localhost^\n", allowSite: false))
        check("a listed site can still be opened", outcome.hidden.isEmpty)

        if CommandLine.arguments.count > 2 {
            let rules = try String(contentsOfFile: CommandLine.arguments[2], encoding: .utf8)
            let start = Date()
            let outcome = try await load(port, rules: rules)
            check("WebKit accepts the real lists", outcome.loaded.contains("/content.js"), String(format: "compiled in %.1f s", Date().timeIntervalSince(start)))
        }
    } catch { check("WebKit test ran", false, "\(error)") }
    print("\n\(failures) failed")
    exit(failures == 0 ? 0 : 1)
}

let server = Server()
NSApplication.shared.setActivationPolicy(.prohibited)
server.start { port in Task { @MainActor in await runTests(port) } }
DispatchQueue.main.asyncAfter(deadline: .now() + 300) { print("timed out"); exit(1) }
NSApplication.shared.run()
