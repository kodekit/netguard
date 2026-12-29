# NetGuard

A native ad, tracker and malicious domain blocker for macOS 26 (Tahoe) on Intel Macs. It has two layers:

| Layer | What it does | What it cannot do |
| --- | --- | --- |
| System DNS | Blocks listed domains for every app on the Mac | See URLs or hide page elements |
| Safari content blocker | Blocks requests by URL and hides page elements | Work in other browsers |

![Dashboard](docs/screenshots/dashboard.jpg)

Everything runs on your Mac. There is no account, no analytics and no NetGuard server.

## Install

1. Unzip `NetGuard-0.1.0-x86_64.zip` and move NetGuard to Applications.
2. Open it. This build is not notarized by Apple, so macOS refuses the first time.
   Go to **System Settings > Privacy & Security** and choose **Open Anyway**.
3. Choose **Set Up Protection** and enter your password once.

Safari filtering is separate, and Safari only loads extensions from unidentified developers for testing.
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
```

`scripts/system-test.sh` installs and removes the real service. It changes DNS settings, so it runs only in CI.
Set `SIGN_IDENTITY` to sign with your own certificate.

## Documentation

- [Architecture](docs/architecture.md): parts, data flow, security and design decisions
- [Rule support](docs/rules.md): which filter syntax works in which layer
- [Roadmap](docs/roadmap.md): what the product specification asks for and when

Filter lists are downloaded from their publishers and keep their own licences. None are part of this repository.
