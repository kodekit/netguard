#!/bin/bash
# Installs NetGuard for real, checks system-wide blocking, takes screenshots, then uninstalls and checks the clean-up.
# It changes the DNS settings of the machine, so it is meant for a throwaway CI runner.
#
#   scripts/system-test.sh OUTPUT_FOLDER
set -uo pipefail
cd "$(dirname "$0")/.."
OUT="$1"; mkdir -p "$OUT"
APP="/Applications/NetGuard.app"
DATA="$HOME/Library/Application Support/NetGuard"
HELPER="$APP/Contents/MacOS/netguardd"
FAILED=0
[ "${CI:-}" = "true" ] || { echo "Refusing to run outside CI." >&2; exit 2; }

check() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; FAILED=$((FAILED + 1)); fi; }
lookup() { dscacheutil -q host -a name "$1" | awk '/^ip_address/ { print $2; exit }'; }
dns_settings() { networksetup -listallnetworkservices | tail -n +2 | sed 's/^\*//' | while IFS= read -r s; do echo "$s: $(networksetup -getdnsservers "$s" | tr '\n' ' ')"; done; }

# Asks again on each round, because a start that macOS delayed can appear after the first request.
quit_app() { for _ in $(seq 1 40); do pkill -x NetGuard || return 0; sleep 0.5; done; echo "FAIL  the app does not quit"; FAILED=$((FAILED + 1)); pkill -9 -x NetGuard; }

ditto dist/NetGuard.app "$APP"

# Servers entered by hand, and the first one never answers. They must stay in use, in this order, and come back at the end.
NETWORK_DNS=$(scutil --dns | awk '/nameserver\[0\]/ { print $3; exit }')
SERVERS="192.0.2.1 $NETWORK_DNS 9.9.9.9"
networksetup -listallnetworkservices | tail -n +2 | sed 's/^\*//' | while IFS= read -r s; do sudo networksetup -setdnsservers "$s" $SERVERS; done
BEFORE="$(dns_settings)"
echo "--- DNS before"; echo "$BEFORE"

echo "--- Download and compile the real lists"
/usr/bin/time -l "$HELPER" update --force 2>"$OUT/update-usage.txt" || FAILED=$((FAILED + 1))
grep -E "real|maximum resident" "$OUT/update-usage.txt"
"$HELPER" bench
cat "$DATA/lists.json"; echo

echo "--- Screens before setup"
swiftc -O scripts/window-shot.swift -o /tmp/window-shot
shot() { # name, then app arguments
    local name="$1"; shift
    quit_app
    open -n "$APP" --args "$@"
    sleep "${WAIT:-5}"
    /tmp/window-shot "$OUT/$name.png" || { echo "FAIL  screenshot $name"; FAILED=$((FAILED + 1)); }
    LAST_PID=$(pgrep -x NetGuard | tail -1)
    [ "${KEEP:-}" = 1 ] || { quit_app; }
}
shot 00-first-start -page dashboard

echo "--- Repeated starts"
for i in $(seq 1 16); do
    pages=(dashboard filters rules allowlist log dns privacy settings)
    open -n "$APP" --args -page "${pages[$((i % 8))]}"; sleep 3
    pgrep -x NetGuard >/dev/null || echo "start $i ended early"
    quit_app
done

echo "--- Install"
check "install succeeds" 'sudo "$APP/Contents/Resources/service.sh" install "$USER" "$DATA" "$HELPER"'
check "install again, as after an update" 'sudo "$APP/Contents/Resources/service.sh" install "$USER" "$DATA" "$HELPER"'

echo "--- Protection follows the app"
is_on() { [ "$(lookup check.netguard.internal)" = 127.0.0.2 ]; }
is_off() { [ "$(dns_settings)" = "$BEFORE" ] && ! pgrep -f "netguardd serve" >/dev/null; }
# Prints the seconds until a condition holds, and fails after 15.
within() { local start; start=$(python3 -c 'import time; print(time.time())')
    for _ in $(seq 1 60); do if "$1"; then python3 -c "import time; print('      after %.1f s' % (time.time() - $start))"; return 0; fi; sleep 0.2; done; return 1; }
check "without the app, the DNS settings stay as they were" 'within is_off'
open -n "$APP" --args -page dashboard
check "opening the app turns protection on" 'within is_on'
check "ads are blocked" '[ -z "$(lookup doubleclick.net)" ]'
pkill -x NetGuard
check "quitting restores the DNS servers and stops the service" 'within is_off'
check "nothing is blocked any more" '[ -n "$(lookup doubleclick.net)" ]'
open -n "$APP" --args -showPanel YES
check "it works with the menu bar item alone" 'within is_on'
pkill -9 -x NetGuard
check "a force quit restores everything too" 'within is_off'
check "names resolve after a force quit" '[ -n "$(lookup www.apple.com)" ]'

# From here on a stand-in plays the open app, so that the app can be started for each picture.
hold() { mkfifo /tmp/app-open 2>/dev/null; python3 Tests/app_open.py "$DATA" </tmp/app-open & APP_OPEN=$!; exec 9>/tmp/app-open; sleep 0.5; dig +time=1 +tries=1 @127.0.0.1 wake.test >/dev/null; }
hold
check "the stand-in turns protection on" 'within is_on'
# As after a power cut: the service is gone, and macOS still points to it.
sudo launchctl bootout system/io.github.kodekit.netguard.dns
check "macOS still points to NetGuard" '[ "$(dns_settings)" != "$BEFORE" ]'
kill "$APP_OPEN"; exec 9>&-
sudo launchctl bootstrap system /Library/LaunchDaemons/io.github.kodekit.netguard.dns.plist
check "the next start of the Mac restores the DNS servers" 'within is_off'
hold
check "and protection can start again" 'within is_on'

echo "--- A firewall blocks the service"
# It refuses the service's lookups, which run as root. macOS itself still gets answers, and loopback stays open.
firewall() { if [ "$1" = on ]; then printf 'set skip on lo0\nblock return out quick proto udp to any port 53 user root\n' | sudo pfctl -q -ef - 2>/dev/null
    else sudo pfctl -q -d; sudo pfctl -q -f /etc/pf.conf 2>/dev/null; fi; }
has_own_dns() { [ "$(dns_settings)" = "$BEFORE" ]; }
firewall on
lookup example.net >/dev/null
check "the Mac gets its own DNS servers back" 'within has_own_dns'
check "names still resolve" '[ -n "$(lookup www.wikipedia.org)" ]'
"$HELPER" status
check "the service says why" '"$HELPER" status | grep -q "\"connected\":false.*Connection refused"'
shot blocked -page dashboard
firewall off
check "protection comes back by itself" 'within is_on'
dns_settings
"$HELPER" status
check "service works with user rights" '[ "$(ps -o user= -p "$(pgrep -f "netguardd serve")" | tr -d " ")" = "$USER" ]'
check "it forwards to the servers entered by hand, in their order" '"$HELPER" status | grep -q "\"upstreams\":\[\"${SERVERS// /\",\"}\"\]"'
check "system lookups reach NetGuard" '[ "$(lookup check.netguard.internal)" = 127.0.0.2 ]'
check "ad domain is blocked" '[ -z "$(lookup doubleclick.net)" ]'
check "normal domain resolves" '[ -n "$(lookup www.apple.com)" ]'
check "curl reaches a normal site" 'curl -sS -o /dev/null --max-time 20 https://github.com'
# Some resolvers, such as the one of the virtual machine, do not offer TCP. dns_service_test.py covers TCP in any case.
[ -z "$(dig +tcp +short +time=3 +tries=1 "@$NETWORK_DNS" www.apple.com 2>/dev/null | grep -v '^;')" ] || check "TCP lookup works" '[ -n "$(dig +tcp +short @127.0.0.1 www.apple.com)" ]'
check "files belong to the user" '[ -z "$(find "$DATA" ! -user "$USER")" ]'
check "curl cannot reach an ad host" '! curl -s -o /dev/null --max-time 10 https://googleads.g.doubleclick.net'

echo "--- Crash recovery"
sudo pkill -9 -f "netguardd serve"
check "lookups survive a crash" '[ -n "$(lookup www.wikipedia.org)" ] && [ "$(lookup check.netguard.internal)" = 127.0.0.2 ]'

# Makes one list due. The service must update it by itself, checked further down.
sudo launchctl bootout system/io.github.kodekit.netguard.dns
python3 - <<'PY'
import json, os
path = os.path.expanduser("~/Library/Application Support/NetGuard/lists.json")
states = json.load(open(path)); states["urlhaus"]["lastChecked"] = 1; json.dump(states, open(path, "w"))
PY
sleep 2; sudo launchctl bootstrap system /Library/LaunchDaemons/io.github.kodekit.netguard.dns.plist
check "service restarts" '"$HELPER" probe'

echo "--- Traffic for the log"
for name in ad.doubleclick.net pagead2.googlesyndication.com www.google-analytics.com static.ads-twitter.com \
    connect.facebook.net bat.bing.com cdn.taboola.com widgets.outbrain.com securepubads.g.doubleclick.net sb.scorecardresearch.com \
    www.googletagmanager.com static.hotjar.com api.mixpanel.com c.amazon-adsystem.com ads.pubmatic.com \
    github.com www.wikipedia.org swift.org developer.apple.com news.ycombinator.com; do lookup "$name" >/dev/null; done
for _ in 1 2 3; do dig +short @127.0.0.1 ad.doubleclick.net >/dev/null; dig +short @127.0.0.1 cdn.taboola.com >/dev/null; done

"$HELPER" status
cat > /tmp/edit.py <<'PY'
import json, os, sys, time, uuid
path = os.path.expanduser("~/Library/Application Support/NetGuard/settings.json")
s = json.load(open(path)) if os.path.exists(path) else {}
now = time.time()
s["userRules"] = [{"id": str(uuid.uuid4()).upper(), "text": t, "enabled": e, "modified": now} for t, e in
                  [("|telemetry.example.com^", True), ("@@|bat.bing.com^", True), ("news.example.org##.sponsored", True), ("|old-tracker.example.net^", False)]]
s["allowlist"] = [{"id": str(uuid.uuid4()).upper(), "domain": "connect.facebook.net", "includeSubdomains": False, "scope": "dns"},
                  {"id": str(uuid.uuid4()).upper(), "domain": "example.org", "includeSubdomains": False, "scope": "site", "expires": now + 86400}]
json.dump(s, open(path, "w"))
PY
python3 /tmp/edit.py
"$HELPER" update --compile-only
check "user allow rule wins" '[ -n "$(dig +short @127.0.0.1 bat.bing.com)" ]'

echo "--- Browser"
CHROME="$HOME/Library/Application Support/Google/Chrome"
KEEP=1 shot browser-setup -page settings -showBrowserSetup YES
check "the app registers with Chrome" 'grep -q "\"path\" : \"$HELPER\"" "$CHROME/NativeMessagingHosts/io.github.kodekit.netguard.json"'
check "the app puts the extension in place" '[ -f "$DATA/NetGuard for Chrome/manifest.json" ]'
quit_app
# As after a download that the user approved in System Settings.
xattr -w com.apple.quarantine "01c1;00000000;Chrome;00000000-0000-0000-0000-000000000000" "$HELPER"
BROWSER_LOG="$OUT/browser.txt"
HOLD=40 node Tests/Browser/live_test.js "$DATA/NetGuard for Chrome" "$CHROME" "$OUT" >"$BROWSER_LOG" 2>&1 &
BROWSER=$!
for _ in $(seq 1 120); do grep -q "YouTube player\|video page" "$BROWSER_LOG" && break; kill -0 "$BROWSER" 2>/dev/null || break; sleep 1; done
sleep 3
HOST_PROCESS=$(pgrep -f "netguardd chrome-extension")
echo "Chrome helper:    $(ps -o rss=,%cpu=,time= -p "$HOST_PROCESS")"
footprint -p "$HOST_PROCESS" 2>/dev/null | grep -m1 -i footprint
shot dashboard-browser -page dashboard
shot settings-browser -page settings
shot log-browser -page log
wait "$BROWSER" || FAILED=$((FAILED + 1))
cat "$BROWSER_LOG"
check "the browser rules are compiled" '[ "$(python3 -c "import json,os; print(json.load(open(os.path.expanduser(\"~/Library/Application Support/NetGuard/compile.json\")))[\"browserRules\"])")" -gt 1000 ]'
check "the helper ends with the browser" '! pgrep -f "netguardd chrome-extension"'
"$HELPER" status

echo "--- Screens"
for page in dashboard filters rules allowlist log dns privacy settings; do
    if [ "$page" = log ]; then for name in ad.doubleclick.net bat.bing.com www.wikipedia.org api.mixpanel.com ads.pubmatic.com static.hotjar.com swift.org; do dig +short @127.0.0.1 "$name" >/dev/null; done; fi
    shot "$page" -page "$page"
done
KEEP=1 shot panel -showPanel YES
echo "--- Position of the menu bar panel"
swiftc -O scripts/panel-position.swift -o /tmp/panel-position
check "the panel is below the menu bar" '/tmp/panel-position | tee /tmp/panel-1'
# The panel explains a problem while it is open and gets taller. Its top must not move.
"$HELPER" status >/dev/null; sudo launchctl bootout system/io.github.kodekit.netguard.dns; sleep 5
check "a taller panel stays below the menu bar" '/tmp/panel-position | tee /tmp/panel-2'
check "it grows downward" '[ "$(cut -d" " -f1 /tmp/panel-1)" = "$(cut -d" " -f1 /tmp/panel-2)" ] && [ "$(cut -d" " -f2 /tmp/panel-2)" -gt "$(cut -d" " -f2 /tmp/panel-1)" ]'
screencapture -x "$OUT/panel-on-screen.png"
quit_app
sudo launchctl bootstrap system /Library/LaunchDaemons/io.github.kodekit.netguard.dns.plist
KEEP=1 shot dashboard-last -page dashboard
rm -f "$OUT/dashboard-last.png"
echo "app with window:  $(ps -o rss=,%cpu= -p "$LAST_PID")"
footprint -p "$LAST_PID" 2>/dev/null | grep -m1 -i footprint
DAEMON=$(pgrep -f "netguardd serve")
echo "DNS service:      $(ps -o rss=,%cpu=,time= -p "$DAEMON")"
footprint -p "$DAEMON" 2>/dev/null | grep -m1 -i footprint
sleep 5; echo "DNS service idle: $(ps -o rss=,%cpu=,time= -p "$DAEMON")"
pkill -x NetGuard

python3 scripts/crash-report.py
check "the app did not crash" '! ls "$HOME/Library/Logs/DiagnosticReports" 2>/dev/null | grep -i netguard'

check "service updated the list by itself" 'python3 -c "import json,os,sys; sys.exit(json.load(open(os.path.expanduser(\"~/Library/Application Support/NetGuard/lists.json\")))[\"urlhaus\"][\"lastChecked\"] < 1e9)"'
check "files still belong to the user" '[ -z "$(find "$DATA" ! -user "$USER")" ]'

echo "--- Uninstall, while the app is open"
check "uninstall succeeds" 'sudo "$APP/Contents/Resources/service.sh" uninstall'
check "DNS settings are restored" '[ "$(dns_settings)" = "$BEFORE" ]'
check "nothing is left in system folders" '[ ! -e "/Library/Application Support/NetGuard" ] && [ ! -e /Library/LaunchDaemons/io.github.kodekit.netguard.dns.plist ]'
check "no process is left" '! pgrep -f "netguardd serve"'
check "network works after removal" 'curl -sS -o /dev/null --max-time 20 https://github.com'

echo; echo "$FAILED failed"
[ "$FAILED" = 0 ]
