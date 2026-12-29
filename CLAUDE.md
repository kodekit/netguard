# NetGuard handover

For the next person or Claude session that works on NetGuard. State of 29 December 2026, version 0.4.0.
When this file and newer instructions from raj (the owner) differ, raj's instructions win. Update this file with each version.

**This repository is public.** Never commit details of raj's own Mac or network, such as DNS server addresses, logs or lists of installed software.

## What it is

A native ad, tracker and malware domain blocker for macOS 26 (Tahoe) on Intel Macs. It has a SwiftUI app with a menu bar panel, a local DNS service
(`netguardd`) and a thin extension for Chromium browsers. It is like AdGuard in purpose, but nothing is copied from it.

| Read this | For |
| --- | --- |
| [README.md](README.md) | Installing, the browser setup, use with a firewall, build commands |
| [docs/architecture.md](docs/architecture.md) | Parts, data flow, security and the reason behind each design decision |
| [docs/rules.md](docs/rules.md) | Filter syntax per layer and the order in which rules win |
| [docs/roadmap.md](docs/roadmap.md) | Content of each version and what is planned |
| [Extension/README.md](Extension/README.md) | Extension files and the messages between browser and app |

## Rules from raj

**Way of working**
- Each version gets its own new branch (`v0.1`, `v0.2`, ...). Never open a pull request.
- Work and test locally first, then test on the GitHub Mac runner, then push the version branch. Show raj screenshots.
- Check the existing code, branches and earlier discussions before starting.
- Do not design icons. Do not test on old hardware or old macOS versions unless asked.
- Do not spend credit or runner time on things that are not needed.
- Write clean code with references to its sources, ready for later upgrades.

**Product**
- Target only macOS Tahoe 26.7.3 on Intel x64.
- Speed and a small footprint come before looks. No animated or decorative backgrounds.
- The layout follows raj's two mockups (cards, action tiles, round power button). The colours are black like macOS Tahoe, not the mockups' purple.
- Only show numbers that are measured. Figures such as "data saved" are left out on purpose.
- There is no Apple Developer account and none is planned, so do not plan work that needs one (Network Extension, notarization). raj allows the app in System Settings.
- Only Chromium browsers are supported. Safari support was removed in 0.3.
- The app is the only place that holds lists, rules and the allowlist. The extension only asks the app and applies the answers.
- Block and Allow apply to the exact host, never to the whole domain. Test both directions.
- DNS servers entered by hand stay in use, in the same order, and come back when NetGuard stops.
- Protection runs only while the app is open. Closing the window keeps it on through the menu bar. A full quit stops everything, also in the browser.
- AdGuard's extension is GPL-3.0. Use it as a reference only and copy no code.

## Where things stand

| Branch | Content |
| --- | --- |
| `v0.1` | DNS filtering, lists, rules, allowlist, log |
| `v0.2` | Browser extension that works from the app |
| `v0.3` | Keeps manual DNS, exact host rules, black look, Safari removed |
| `v0.4` | **Latest.** Filters only while the app is open and restores DNS on quit |
| `claude/project-thread-a2ox0o` | Test branch for 0.1 to 0.4. GitHub's default branch only because it was pushed first. Slightly behind `v0.4` |

The [0.4 test run](https://github.com/kodekit/netguard/actions/runs/52568665452) passed all tests on `macos-26-intel`. Its `NetGuard-app` artifact is the
download and expires on 29 March 2027. Measured in that run: app with open window 29 MB, DNS service 4 MB resident and idle at 0% CPU, browser helper 7 MB,
about 215,000 DNS rules with the default lists.

**Not verified yet**
- NetGuard together with the real NetWatch app on one Mac. The test uses a firewall rule instead.
- YouTube ads on the real site, because YouTube asks the runner to sign in. Only simulated player data was tested.
- Branded Chrome. The tests use Chromium.
- Dragging the extension folder into the browser by hand, and the password prompt by clicking. The tests use `sudo`.

**Next:** 0.5 is planned as encrypted upstream DNS and the app name in the log, 0.6 as procedural hiding rules and a per-site matrix. raj has not asked for either to start yet.

## Code map

| Path | Role |
| --- | --- |
| `Sources/NetGuardCore` | Rule parser, compilers, decisions, downloads, settings. No UI |
| `Sources/netguardd` | The DNS service, the list updater and the browser helper in one program. Run it without arguments to list its commands |
| `Sources/NetGuard` | SwiftUI app. Colours and shared views are in `Views/Theme.swift` |
| `Sources/CLaunch` | C bridge to launchd's socket activation |
| `Extension` | Browser extension, Manifest V3 |
| `Resources/service.sh` | Installs and removes the service and changes DNS settings. The only script that runs as root |
| `Tests`, `scripts` | Unit, DNS service, browser and full system tests, build and screenshot tools |

On a Mac, settings, lists and compiled rules are in `~/Library/Application Support/NetGuard`. The root-owned copies of `netguardd` and `service.sh` are in
`/Library/Application Support/NetGuard`. The launchd label is `io.github.kodekit.netguard.dns`.

## Build and test

On a Mac with Xcode 26, use the commands in [README.md](README.md#build-and-test).

On Linux, `NetGuardCore` and `netguardd` build, but the app does not. This runs everything that does not need a Mac:

```sh
docker run --rm -v "$PWD:/src" -w /src -v /tmp/ng-test:/b swift:6.2.4-noble swift test --scratch-path /b
docker run --rm -v "$PWD:/src" -w /src -v /tmp/ng:/b swift:6.2.4-noble swift build -c release --static-swift-stdlib --scratch-path /b
python3 Tests/Integration/dns_service_test.py /tmp/ng/release/netguardd
node Tests/Browser/chrome_test.js /tmp/ng/release/netguardd     # needs Playwright and its Chromium
```

`scripts/system-test.sh` changes the DNS settings of the machine and refuses to run outside CI. Never work around that on raj's Mac.

`.github/workflows/build.yml` runs on every push to `v*` and `claude/**` and takes about 11 minutes. Test branches (`claude/**`) also print their
screenshots into the job log as base64, for sessions that cannot download artifacts. Put `[skip ci]` in the message of a commit that changes only documents.

## Making a new version

1. Start from the latest version branch, not from GitHub's default branch.
2. Set the version in `Sources/NetGuardCore/Control.swift`, `Resources/App-Info.plist`, `Extension/manifest.json` and the install steps in `README.md`.
   The extension and the app must have the same version.
3. Test locally, then push to a `claude/**` branch and wait for a green run.
4. Update `docs/roadmap.md`, this file and the screenshots in `docs/screenshots` if the look changed.
5. Push to a new `vX.Y` branch and wait for its run, which builds the download.
6. Give raj the direct artifact link (`.../actions/runs/RUN/artifacts/ID`). After a job was run again, raj did not see the artifact on the run page.
   raj replaces the app, opens it and clicks **Repair** once.

## Traps

- **Local network privacy:** macOS blocks DNS packets to a router from programs that are not root. That is why the service starts as root and raises
  its rights only for a few calls. See `Sources/netguardd/Privileges.swift` before changing it.
- **DNS must always survive:** a quit, crash, force quit, power cut or blocked service must leave the Mac with its own DNS servers. The system test covers each case.
- **Extension key:** the `key` in `Extension/manifest.json` fixes the extension's ID, and the helper accepts only that ID. Do not change it.
- **Runner and real Macs differ:** 0.2 passed on the runner and failed on raj's Mac, because a firewall refused `netguardd` and because manual DNS servers were ignored.
- **Settings file:** the app and the browser helper both write `settings.json`. Always go through `DataStore.editSettings`, which takes the lock.

## NetWatch

NetWatch is raj's own network firewall for the Mac, in its own project and repository. raj wants both apps to work together.

- Since NetWatch 0.3.2 it asks about each new app and blocks it until raj clicks Allow. After a full quit it blocks nothing.
- `netguardd` runs from two paths, so NetWatch may ask twice: `/Applications/NetGuard.app/Contents/MacOS/netguardd` downloads lists, and
  `/Library/Application Support/NetGuard/netguardd` answers DNS.
- Until it is allowed, the Mac uses its own DNS servers and the dashboard says what to do.
- NetWatch recognises programs by path. Keep both paths, and restart the service straight after an update. This comes from NetWatch's code and was not tested.
- NetWatch uses the macOS packet filter (`pf`). NetGuard must never replace its main rules or turn it off.
