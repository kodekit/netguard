# NetGuard for Chrome and other Chromium browsers

A thin extension. It holds no filter lists and no settings: it asks the NetGuard app and applies the answers.
Chrome starts `netguardd` for it ([native messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)),
and `Sources/NetGuardCore/ChromeHost.swift` answers.

| File | Role |
| --- | --- |
| `app.js` | Connection to the app |
| `rules.js` | Hands compiled request rules to `declarativeNetRequest` |
| `background.js` | Routes messages, reports blocked requests, removes empty boxes |
| `content.js` | Reports classes, IDs and frame hosts of a page |
| `video.js` | Removes ad fields from YouTube's player data |
| `popup.*` | Site switch, domains of the page |
| `picker.js` | Hide an element |

## Messages

Every request has an `id` and a `type`. The answer has the same `id`, and `error` when it failed.

| Type | Fields | Answer |
| --- | --- | --- |
| `hello` | `browser`, `version` | `state` |
| `rules` | `from` | `rules`, `next`, `revision` |
| `page` | `host`, `page` | `css`, `isFiltering` |
| `names` | `host`, `page`, `names`, `hosts` | `css`, `blockedHosts` |
| `site` | `host`, `hosts` | `site` |
| `setSite` | `host`, `isOn`, `hosts` | `site`, `state` |
| `setDomain` | `host`, `page`, `action`, `hosts` | `site`, `state` |
| `hideElement` | `host`, `selector` | `site`, `state` |
| `blocked` | `blocked` | |
| `openApp` | | |

The app sends `state` without an `id` when something changed there.

The `key` in the manifest is a public key. It keeps the ID of the extension the same on every Mac, which the app
needs to accept the connection. The version must equal the version of the app.
