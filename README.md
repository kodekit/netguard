# NetGuard

A native ad, tracker and malicious domain blocker for macOS 26 (Tahoe) on Intel Macs. It has two layers:

| Layer | What it does | What it cannot do |
| --- | --- | --- |
| System DNS | Blocks listed domains for every app on the Mac | See URLs or hide page elements |
| Browser extension for Chrome, Edge, Brave and other Chromium browsers | Blocks requests by URL, hides page elements, removes YouTube ads | Work without the app, which holds all lists and rules |

![Dashboard](docs/screenshots/dashboard.jpg)

Everything runs on your Mac. There is no account, no analytics and no NetGuard server.

## Install

1. Unzip `NetGuard-0.4.0-x86_64.zip` and move NetGuard to Applications.
2. Open it. This build is not notarized by Apple, so macOS refuses the first time.
   Go to **System Settings > Privacy & Security** and choose **Open Anyway**.
3. Choose **Set Up Protection** and enter your password once.

**NetGuard protects only while it is open.** Closing the window leaves it in the menu bar, and protection stays on. **Quit NetGuard** stops all
blocking, also in the browser, and gives the Mac its own DNS servers back. Opening and quitting need no password. After a restart, open it
again, or turn on **Settings > Open at login**.

DNS servers that you entered by hand stay in use: NetGuard forwards to them in the same order and puts them back when you quit it.

After an update from an earlier version, the dashboard shows **Repair**. It replaces the DNS service and needs your password again.

### Browser

1. In NetGuard, choose **Settings > Set Up Browser**.
2. Open `chrome://extensions` in the browser and turn on **Developer mode**.
3. Drag the folder **NetGuard for Chrome** onto that page. The browser loads it from there, so leave it in place.

<img src="docs/screenshots/chrome-popup.jpg" alt="The extension" width="300">

The extension shows the open host and the hosts it loads from. Every choice made there is saved in the app: the switch changes the
allowlist, and **Block**, **Allow** and **Hide an element** change My Rules. A choice applies to exactly that host, so blocking
`ads.example.com` leaves `example.com` and `img.ads.example.com` alone. The extension needs Chromium 128 or newer.
The browser's **Use secure DNS** must stay on the current provider or off. With another provider, it bypasses the DNS layer.

### With a firewall such as NetWatch

A firewall that blocks unknown programs also blocks NetGuard. The dashboard then says so, DNS filtering waits, and the Mac uses your DNS servers
directly. Allow both copies of `netguardd` in the firewall, and NetGuard connects by itself within about ten seconds:

- `/Applications/NetGuard.app/Contents/MacOS/netguardd` downloads the lists.
- `/Library/Application Support/NetGuard/netguardd` answers DNS on 127.0.0.1, port 53, and forwards to your servers.

Apps that watch connections see these lookups as coming from `netguardd`, because macOS asks NetGuard on behalf of every app.
**Settings > Diagnostics** copies the details for a report.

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
- [Browser extension](Extension/README.md): files and messages
- [Rule support](docs/rules.md): which filter syntax works in which layer
- [Roadmap](docs/roadmap.md): what the product specification asks for and when

Filter lists are downloaded from their publishers and keep their own licences. None are part of this repository.
