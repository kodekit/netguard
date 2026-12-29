# NetGuard

A native ad, tracker and malicious domain blocker for macOS 26 (Tahoe) on Intel Macs. It has three layers:

| Layer | What it does | What it cannot do |
| --- | --- | --- |
| System DNS | Blocks listed domains for every app on the Mac | See URLs or hide page elements |
| Chrome extension | Blocks requests by URL, hides page elements, removes YouTube ads | Work without the app, which holds all lists and rules |
| Safari content blocker | Blocks requests by URL and hides page elements | Stay on after Safari quits, without a paid Apple signature |

![Dashboard](docs/screenshots/dashboard.jpg)

Everything runs on your Mac. There is no account, no analytics and no NetGuard server.

## Install

1. Unzip `NetGuard-0.2.0-x86_64.zip` and move NetGuard to Applications.
2. Open it. This build is not notarized by Apple, so macOS refuses the first time.
   Go to **System Settings > Privacy & Security** and choose **Open Anyway**.
3. Choose **Set Up Protection** and enter your password once.

After an update from an earlier version, the dashboard shows **Repair**. It replaces the DNS service and needs your password again.

### Chrome

1. In NetGuard, choose **Settings > Set Up Chrome**.
2. Open `chrome://extensions` in Chrome and turn on **Developer mode**.
3. Drag the folder **NetGuard for Chrome** onto that page. Chrome loads it from there, so leave it in place.

<img src="docs/screenshots/chrome-popup.jpg" alt="The extension in Chrome" width="300">

The extension shows the current site and its domains. Every choice made there is saved in the app: **Filter this site** changes the
allowlist, and **Block**, **Allow** and **Hide an element** change My Rules. It needs Chrome 128 or newer, and also works in Edge, Brave and Vivaldi.
Chrome's **Use secure DNS** must stay on the current provider or off. With another provider, Chrome bypasses the DNS layer.

### Safari

Safari only loads extensions from unidentified developers for testing.
Turn on **Safari > Settings > Advanced > Show features for web developers**, then
**Developer > Allow unsigned extensions**, then **Extensions > NetGuard**. Safari resets this when it quits.
A build signed with an Apple Developer ID does not have this limit.

To remove NetGuard, open **DNS Protection > Remove** first. That restores your earlier DNS settings. Then delete the app.

## Build and test

Requires Xcode 26.

```sh
scripts/build-app.sh                                  # dist/NetGuard.app and a zip
swift test                                            # engine tests, also run on Linux
python3 Tests/Integration/dns_service_test.py dist/NetGuard.app/Contents/MacOS/netguardd
node Tests/Browser/chrome_test.js dist/NetGuard.app/Contents/MacOS/netguardd      # needs Playwright and its Chromium
```

`scripts/system-test.sh` installs and removes the real service. It changes DNS settings, so it runs only in CI.
Set `SIGN_IDENTITY` to sign with your own certificate.

## Documentation

- [Architecture](docs/architecture.md): parts, data flow, security and design decisions
- [Chrome extension](Extension/README.md): files and messages
- [Rule support](docs/rules.md): which filter syntax works in which layer
- [Roadmap](docs/roadmap.md): what the product specification asks for and when

Filter lists are downloaded from their publishers and keep their own licences. None are part of this repository.
