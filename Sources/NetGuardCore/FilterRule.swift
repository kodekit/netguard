import Foundation

/// One line of a filter list, in the common Adblock Plus / uBlock / AdGuard syntax or hosts format.
/// Syntax reference: https://github.com/gorhill/uBlock/wiki/Static-filter-syntax
public enum FilterLine: Equatable {
    case empty
    case network(NetworkRule)
    case cosmetic(CosmeticRule)
    case hosts([String])
    case unsupported(String)
}

public struct ResourceTypes: OptionSet, Hashable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }

    public static let script = ResourceTypes(rawValue: 1 << 0)
    public static let image = ResourceTypes(rawValue: 1 << 1)
    public static let stylesheet = ResourceTypes(rawValue: 1 << 2)
    public static let font = ResourceTypes(rawValue: 1 << 3)
    public static let media = ResourceTypes(rawValue: 1 << 4)
    public static let fetch = ResourceTypes(rawValue: 1 << 5)
    public static let websocket = ResourceTypes(rawValue: 1 << 6)
    public static let ping = ResourceTypes(rawValue: 1 << 7)
    public static let other = ResourceTypes(rawValue: 1 << 8)
    public static let subdocument = ResourceTypes(rawValue: 1 << 9)
    public static let popup = ResourceTypes(rawValue: 1 << 10)
    public static let document = ResourceTypes(rawValue: 1 << 11)

    /// What a rule covers when it names no type: everything a page loads, but not the page itself.
    public static let subresources: ResourceTypes = [
        .script, .image, .stylesheet, .font, .media, .fetch, .websocket, .ping, .other, .subdocument,
    ]

    static let names: [String: ResourceTypes] = [
        "script": .script, "image": .image, "stylesheet": .stylesheet, "css": .stylesheet, "font": .font,
        "media": .media, "object": .other, "xmlhttprequest": .fetch, "xhr": .fetch, "websocket": .websocket,
        "ping": .ping, "beacon": .ping, "other": .other, "subdocument": .subdocument, "frame": .subdocument,
        "popup": .popup, "document": .document, "doc": .document,
    ]
}

public struct NetworkRule: Equatable {
    public var pattern: String
    public var isException = false
    public var isImportant = false
    public var isBadFilter = false
    public var matchCase = false
    public var hidesGenericOnly = false                   // $generichide exception
    public var hidesAll = false                           // $elemhide exception
    public var thirdParty: Bool?
    public var types: ResourceTypes = .subresources
    public var hasExplicitTypes = false
    public var includeDomains: [String] = []
    public var excludeDomains: [String] = []

    /// True when only the host decides, so DNS can apply the rule without changing its meaning.
    public var isPlainHostRule: Bool {
        thirdParty == nil && !hasExplicitTypes && includeDomains.isEmpty && excludeDomains.isEmpty
            && !hidesGenericOnly && !hidesAll
    }

    /// The domain in `||example.com^`, or nil when the pattern is anything else.
    public var anchoredDomain: String? {
        guard pattern.hasPrefix("||") else { return nil }
        var body = pattern.dropFirst(2)
        if body.hasSuffix("^|") { body = body.dropLast(2) } else if body.hasSuffix("^") { body = body.dropLast() } else { return nil }
        return DomainName.normalize(body)
    }

    /// The host in `|news.example.com^`, a rule for this host without its subdomains.
    public var exactHost: String? {
        guard pattern.hasPrefix("|"), !pattern.hasPrefix("||"), pattern.hasSuffix("^") else { return nil }
        return DomainName.normalize(pattern.dropFirst().dropLast())
    }

    /// The rules that the app writes for "block" and "allow".
    public static func text(blocking host: String, includesSubdomains: Bool = false) -> String { (includesSubdomains ? "||" : "|") + host + "^" }
    public static func text(allowing host: String, includesSubdomains: Bool = false) -> String {
        "@@" + text(blocking: host, includesSubdomains: includesSubdomains)
    }
}

public struct CosmeticRule: Equatable {
    public var selector: String
    public var isException: Bool
    public var includeDomains: [String]
    public var excludeDomains: [String]
}

public enum FilterParser {
    /// Selectors that need scripts in the page. They are not supported.
    private static let proceduralMarkers = [
        ":has-text(", ":contains(", ":xpath(", ":upward(", ":remove(", ":style(", ":matches-css", ":matches-path(",
        ":matches-attr(", ":matches-prop(", ":matches-media(", ":min-text-length(", ":nth-ancestor(", ":watch-attr(",
        ":others(", ":if(", ":if-not(", ":-abp-", ":remove-attr(", ":remove-class(", "+js(", "^script",
    ]

    public static func parse(_ rawLine: Substring) -> FilterLine {
        let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = line.utf8.first, first != UInt8(ascii: "!"), first != UInt8(ascii: "[") else { return .empty }
        if let cosmetic = parseCosmetic(line) { return cosmetic }
        if first == UInt8(ascii: "#") { return .empty }
        if let hosts = parseHosts(line) { return hosts }
        return parseNetwork(line)
    }

    /// Splits on newline bytes, which is much faster than splitting on characters.
    public static func lines(in text: String) -> [Substring] {
        text.utf8.split(separator: UInt8(ascii: "\n")).map { Substring($0) }
    }

    // MARK: Hosts format

    private static let hostsPlaceholders: Set<String> = [
        "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback",
        "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0",
    ]

    private static let fileExtensions: Set<String> = [
        "js", "php", "asp", "aspx", "cgi", "html", "htm", "gif", "png", "jpg", "jpeg", "webp", "svg", "css", "json", "xml", "swf", "mp4",
    ]

    private static func parseHosts(_ line: String) -> FilterLine? {
        let content = line.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)[0]
        let fields = content.split(whereSeparator: { $0 == " " || $0 == "\t" })
        guard let first = fields.first else { return .empty }
        if fields.count == 1 {
            // A bare domain per line. Anything with rule syntax is not a host name and falls through.
            // The same goes for a file name such as "-banner.js", which is a pattern for part of an address.
            guard first.contains("."), let start = first.first, start.isLetter || start.isNumber, !first.hasSuffix("."),
                  !fileExtensions.contains(first.split(separator: ".").last!.lowercased()),
                  let name = DomainName.normalize(first) else { return nil }
            return .hosts([name])
        }
        guard ["0.0.0.0", "127.0.0.1", "::", "::1"].contains(String(first)) else {
            if first.allSatisfy({ $0.isHexDigit || $0 == "." || $0 == ":" }) && first.contains(where: { $0 == "." || $0 == ":" }) {
                return .unsupported("address rewrite")
            }
            return nil
        }
        let names = fields.dropFirst().compactMap { DomainName.normalize($0) }.filter { !hostsPlaceholders.contains($0) }
        return names.isEmpty ? .empty : .hosts(names)
    }

    // MARK: Cosmetic rules

    private static func parseCosmetic(_ line: String) -> FilterLine? {
        guard let marker = line.range(of: "#(@?[?$%]?)#", options: .regularExpression) else { return nil }
        let domains = line[..<marker.lowerBound]
        // A "#" inside a URL is not a cosmetic marker.
        guard !domains.contains("/"), !domains.contains("|"), !domains.contains(" ") else { return nil }
        let kind = line[marker].dropFirst().dropLast()
        let selector = line[marker.upperBound...].trimmingCharacters(in: .whitespaces)
        guard !selector.isEmpty else { return domains.isEmpty ? .empty : .unsupported("empty selector") }
        guard kind.isEmpty || kind == "@" else { return .unsupported("scriptlet, style or procedural cosmetic rule") }
        guard !proceduralMarkers.contains(where: { selector.contains($0) }) else {
            return .unsupported("procedural cosmetic rule")
        }
        guard !selector.contains("{"), selector.allSatisfy({ $0.isASCII }) else { return .unsupported("selector") }
        guard let (include, exclude) = parseDomains(domains, separator: ",") else {
            return .unsupported("domain list")
        }
        return .cosmetic(CosmeticRule(
            selector: selector, isException: kind == "@", includeDomains: include, excludeDomains: exclude))
    }

    private static func parseDomains(_ text: Substring, separator: Character) -> ([String], [String])? {
        var include: [String] = [], exclude: [String] = []
        for part in text.split(separator: separator) {
            let isExcluded = part.hasPrefix("~")
            guard let name = DomainName.normalize(isExcluded ? part.dropFirst() : part) else { return nil }
            if isExcluded { exclude.append(name) } else { include.append(name) }
        }
        return (include, exclude)
    }

    // MARK: Network rules

    private static func parseNetwork(_ line: String) -> FilterLine {
        var body = Substring(line)
        var rule = NetworkRule(pattern: "")
        if body.hasPrefix("@@") {
            rule.isException = true
            body = body.dropFirst(2)
        }
        let isRegex = body.hasPrefix("/") && (body.hasSuffix("/") || body.contains("/$")) && body.count > 2
        if isRegex { return .unsupported("regular expression") }
        if let dollar = body.lastIndex(of: "$") {
            if let reason = parseOptions(body[body.index(after: dollar)...], into: &rule) { return .unsupported(reason) }
            body = body[..<dollar]
        }
        guard body.allSatisfy({ $0.isASCII && $0 != " " }) else { return .unsupported("pattern") }
        // A rule such as "a" or "*" would block nearly everything, so it must be scoped to sites.
        let letters = body.filter { $0 != "*" && $0 != "|" && $0 != "^" }
        if letters.count < 3 && rule.includeDomains.isEmpty && !rule.isException { return .unsupported("pattern is too broad") }
        rule.pattern = String(body)
        return .network(rule)
    }

    /// Returns a reason when an option is not supported. Guessing would block the wrong things.
    private static func parseOptions(_ text: Substring, into rule: inout NetworkRule) -> String? {
        var included: ResourceTypes = [], excluded: ResourceTypes = []
        for option in text.split(separator: ",") {
            let negated = option.hasPrefix("~")
            let name = String(negated ? option.dropFirst() : option)
            if let type = ResourceTypes.names[name] {
                if negated { excluded.insert(type) } else { included.insert(type) }
                continue
            }
            switch name {
            case "third-party", "3p": rule.thirdParty = !negated
            case "first-party", "1p": rule.thirdParty = negated
            case "important": rule.isImportant = true
            case "badfilter": rule.isBadFilter = true
            case "match-case": rule.matchCase = true
            case "generichide", "ghide": rule.hidesGenericOnly = true
            case "elemhide", "ehide": rule.hidesAll = true
            case "all": included.formUnion(ResourceTypes.subresources.union([.popup, .document]))
            case _ where name.hasPrefix("domain=") || name.hasPrefix("from="):
                let list = name[name.index(after: name.firstIndex(of: "=")!)...]
                guard let (include, exclude) = parseDomains(list, separator: "|") else { return "domain list" }
                rule.includeDomains = include
                rule.excludeDomains = exclude
            default:
                return "option " + (name.split(separator: "=").first.map(String.init) ?? name)
            }
        }
        if (rule.hidesGenericOnly || rule.hidesAll) && !rule.isException { return "option elemhide" }
        rule.hasExplicitTypes = !included.isEmpty || !excluded.isEmpty
        if rule.hasExplicitTypes {
            rule.types = (included.isEmpty ? .subresources : included).subtracting(excluded)
        }
        return nil
    }
}
