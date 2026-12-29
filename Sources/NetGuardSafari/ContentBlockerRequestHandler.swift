import Foundation

/// Hands the compiled rules to Safari. Safari calls this only when the app asks for a reload, then runs the rules by itself,
/// so there is no NetGuard process or script inside web pages.
@objc(ContentBlockerRequestHandler)
final class ContentBlockerRequestHandler: NSObject, NSExtensionRequestHandling {
    private static let fallback = Data(#"[{"trigger":{"url-filter":"^netguard-off:"},"action":{"type":"block"}}]"#.utf8)

    func beginRequest(with context: NSExtensionContext) {
        // The sandbox replaces the home folder, so the real one comes from the user database.
        // The entitlement allows reading this single file.
        let home = getpwuid(getuid()).map { String(cString: $0.pointee.pw_dir) } ?? NSHomeDirectory()
        let rules = URL(fileURLWithPath: home).appendingPathComponent("Library/Application Support/NetGuard/safari.json")
        let data = (try? Data(contentsOf: rules)) ?? Self.fallback

        // Safari can only read files that belong to the extension.
        let copy = FileManager.default.temporaryDirectory.appendingPathComponent("rules.json")
        let item = NSExtensionItem()
        do {
            try data.write(to: copy, options: .atomic)
            item.attachments = [NSItemProvider(contentsOf: copy)].compactMap { $0 }
            context.completeRequest(returningItems: [item])
        } catch {
            context.cancelRequest(withError: error)
        }
    }
}
