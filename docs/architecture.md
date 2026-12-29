# Architecture

```
 Browser ── extension ◄── native messaging ──► netguardd chrome
                                                 │ settings.json, browser rules (mapped)
                                                 ▼
 NetGuard.app ── settings.json ──► ~/Library/Application Support/NetGuard
   │ control.sock                                ▲ dns.rules (mapped)
   ▼                                             │
 netguardd serve ◄── 127.0.0.1:53 ◄── macOS resolver ◄── every app
   │
   └─► your DNS servers
```

| Part | Role |
| --- | --- |
| `NetGuardCore` | Rule parser, compilers, decisions, list downloads, counters. No UI, builds on Linux. |
| `netguardd` | `serve` answers DNS. `update` downloads and compiles lists in a short-lived process. |
| `netguardd chrome` | Same program, started by the browser. Answers the extension and saves its changes in the settings of the app. |
| `Extension` | Applies the answers in the browser. Holds no lists or settings of its own. |
| `NetGuard` | SwiftUI window and menu bar panel, AppKit life cycle. Filtering stops when it ends. |
| `Resources/service.sh` | The only code that runs as root: installs, removes and restores DNS settings. |

## Decisions

**Local DNS service instead of a Network Extension.** `NEDNSProxyProvider` needs a paid Apple Developer team, a
provisioning profile and notarization ([Apple forum](https://developer.apple.com/forums/thread/825136)). The service works without them. `Service.swift`
only depends on `NetGuardCore`, so an extension can replace `DNSServer.swift` later and keep the rest.

**launchd owns port 53.** The socket is opened by launchd ([launch_activate_socket](https://developer.apple.com/documentation/xpc/launch_activate_socket(_:_:_:)))
and the service works with the user's rights. If it crashes, launchd keeps the socket and starts it again on the next query.

**Compiled rule file.** Domains are 64-bit hashes in an open-addressing table that is mapped from disk. A decision takes
microseconds and the table does not count as dirty memory. Damaged files are refused and DNS continues unfiltered.

**Protection lasts as long as the app is open.** The app holds a file lock (`AppPresence.swift`) that the kernel releases when it ends, also after
a crash or a force quit. The service and the browser helpers wait for that without polling. While the app is open, `AppSession.swift` points
macOS to NetGuard. When it ends, the service puts the user's DNS servers back and stops. The app wakes it with a packet to port 53, where
launchd still listens, so no password is needed. After a power cut, launchd starts the service at boot, finds no app and restores the servers.

**Working DNS comes before filtering.** The service points macOS to itself only after it has reached the user's DNS servers. When it loses
them, for example because a firewall refuses it, macOS gets its own servers back, the app names the reason, and the service keeps trying.

**No cache.** macOS already caches answers. A second cache would only make allow rules slower to take effect. When a rule changes, the
service asks `mDNSResponder` to drop its cache, so Block and Allow work at once.

**Your DNS servers stay in charge.** `service.sh` saves the servers of each network service before anything changes. The service forwards
to servers entered by hand first, then to those of the network, in the same order. A server that is down or refuses is skipped for the
next one. Public resolvers are used only when the Mac has none at all.

**Choices are exact.** Block and Allow write `|host^` and `@@|host^`, which leave subdomains and the parent domain alone. `DomainChoice.swift`
is the only place that writes them, for the app and for the extension.

**Flat black surfaces.** The window uses the grays and system colours of macOS in dark mode without live glass, which would redraw
with everything behind the window.

**"Protected" is measured.** The app resolves `check.netguard.internal` through macOS. Only NetGuard can answer it,
so a VPN or a changed network shows as "Needs attention".

**The extension asks, the app decides.** Lists, rules and the allowlist exist once, in the NetGuard folder. The app and `netguardd chrome`
both write `settings.json` under a file lock, and each notices the other's changes. A change made in the browser therefore also reaches DNS,
and the main switch and pause also reach the browser. The settings file is never replaced when it cannot be read.

**Pages get only the styles they need.** The default lists have about 13,000 general hiding rules. The content script reports the classes
and IDs that occur, and a binary search in a mapped file finds the matching selectors.

**Rules for a browser are compiled only when its extension is in use.** This saves time and disk space on each update.

**YouTube ads.** They come from the same hosts as the videos. `video.js` removes the ad fields from the player's data. It depends
on YouTube's format and can need an update when that changes.

## Security and privacy

- The browser starts the helper only for the extension with the fixed ID, and the helper checks that ID again. It runs with the user's rights.
- Pages can only ask about themselves. The background script takes the host from the browser, not from the message. Changes to domains
  come only from the popup, and the element picker runs in a closed shadow tree.
- The extension sends hosts, classes and IDs to the local helper only. Blocked requests appear in the log and the counters.

- macOS blocks packets to the local network, where most DNS resolvers are, unless the sender is root or has a permission
  ([TN3179](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy)). The service starts as root, switches its effective
  user at once, and raises it only to open an upstream socket, to signal `mDNSResponder` and to start `service.sh`,
  a copy that only root can change. Files are never opened as root.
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
- A browser with a custom secure DNS provider bypasses the DNS layer. Page filtering continues.
- Chromium reports matched rules only to extensions loaded from a folder. In a store build the log would lack browser entries.

## References

- [chrome.declarativeNetRequest](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest) and [native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)
- [uBlock Origin static filter syntax](https://github.com/gorhill/uBlock/wiki/Static-filter-syntax)
- RFC 1035 (DNS), RFC 2308 (negative caching), RFC 5452 (forgery resilience)
