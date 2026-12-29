# Architecture

```
 NetGuard.app (menu bar, window)          Safari
   │ settings.json      ▲ control.sock      ▲ safari.json
   ▼                    ▼                   │
 ~/Library/Application Support/NetGuard ────┤
   ▲ dns.rules (mapped)                     │
   │                                  NetGuardSafari.appex
 netguardd serve ◄── 127.0.0.1:53 ◄── macOS resolver ◄── every app
   │
   └─► upstream resolver
```

| Part | Role |
| --- | --- |
| `NetGuardCore` | Rule parser, compilers, decisions, list downloads, counters. No UI, builds on Linux. |
| `netguardd` | `serve` answers DNS. `update` downloads and compiles lists in a short-lived process. |
| `NetGuard` | SwiftUI window and menu bar panel, AppKit life cycle. Optional once set up. |
| `NetGuardSafari` | Hands `safari.json` to Safari, then exits. |
| `Resources/service.sh` | The only code that runs as root: installs, removes and restores DNS settings. |

## Decisions

**Local DNS service instead of a Network Extension.** `NEDNSProxyProvider` needs a paid Apple Developer team, a
provisioning profile and notarization ([Apple forum](https://developer.apple.com/forums/thread/825136)). The service works without them. `Service.swift`
only depends on `NetGuardCore`, so an extension can replace `DNSServer.swift` later and keep the rest.

**launchd owns port 53.** The socket is opened by launchd ([launch_activate_socket](https://developer.apple.com/documentation/xpc/launch_activate_socket(_:_:_:)))
and the service works with the user's rights. If it crashes, launchd keeps the socket and starts it again on the next query.

**Compiled rule file.** Domains are 64-bit hashes in an open-addressing table that is mapped from disk. A decision takes
microseconds and the table does not count as dirty memory. Damaged files are refused and DNS continues unfiltered.

**No cache.** macOS already caches answers. A second cache would only make allow rules slower to take effect.

**"Protected" is measured.** The app resolves `check.netguard.internal` through macOS. Only NetGuard can answer it,
so a VPN or a changed network shows as "Needs attention".

## Security and privacy

- macOS blocks packets to the local network, where most DNS resolvers are, unless the sender is root or has a permission
  ([TN3179](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy)). The service starts as root, switches its effective
  user at once, and raises it only while it opens an upstream socket. Files are never opened as root.
- The service listens on 127.0.0.1 only. Each upstream query uses a new random port and ID (RFC 5452).
- The control socket is in a folder that only the user can open, and the peer's user ID is checked.
- Lists need HTTPS, also after redirects. Size limits, a format check and a shrink check run before a list replaces the
  old one, and the earlier version is kept for a rollback.
- The query log is in memory only. Hourly counts and the names of the most blocked domains are stored locally.
- If macOS offers no resolver (for example on IPv6-only networks), Cloudflare and Quad9 are used and the app says so.

## Known limits

- Apps with their own encrypted DNS, iCloud Private Relay and most VPNs bypass system DNS. The Privacy page can block
  Private Relay and Firefox's automatic switch.
- DNS counts are queries, not ads. One page view can cause several queries for the same domain.
- Upstream DNS is not encrypted yet.

## References

- [Creating a content blocker](https://developer.apple.com/documentation/safariservices/creating-a-content-blocker)
- [uBlock Origin static filter syntax](https://github.com/gorhill/uBlock/wiki/Static-filter-syntax)
- RFC 1035 (DNS), RFC 2308 (negative caching), RFC 5452 (forgery resilience)
