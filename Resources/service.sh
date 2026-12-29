#!/bin/bash
# Installs or removes the NetGuard DNS service. Runs as root, after the user approves the macOS password prompt.
#
#   service.sh install USER DATA_FOLDER PATH_TO_NETGUARDD
#   service.sh uninstall
#   service.sh connect | disconnect      run by the service when the app opens and closes
#
# launchd opens port 53 on 127.0.0.1. The service works with the rights of USER; see Privileges.swift for the one exception.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

LABEL="io.github.kodekit.netguard.dns"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
SUPPORT="/Library/Application Support/NetGuard"
BINARY="$SUPPORT/netguardd"
SCRIPT="$SUPPORT/service.sh"
BACKUP="$SUPPORT/previous-dns.tsv"
# Exists once an installation has passed its test. Before that, the service must not change network settings.
READY="$SUPPORT/ready"
LOCAL="127.0.0.1"
TEST_NAME="www.apple.com"

xml_escape() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' <<<"$1"; }

# Prints one network service name per line. The first line of the tool's output is a note, and "*" marks disabled ones.
network_services() { networksetup -listallnetworkservices | tail -n +2 | sed 's/^\*//'; }

# Prints the DNS servers of a service on one line, or "Empty" when the network decides.
dns_of() {
    local servers
    servers=$(networksetup -getdnsservers "$1" 2>/dev/null || true)
    if grep -qE '^[0-9a-fA-F:.%a-z]+$' <<<"$servers" && ! grep -q ' ' <<<"$servers"; then
        tr '\n' ' ' <<<"$servers" | sed 's/ *$//'
    else
        echo "Empty"
    fi
}

previous_dns_of() {
    [ -f "$BACKUP" ] && awk -F'\t' -v name="$1" '$1 == name { print $2; exit }' "$BACKUP"
    return 0
}

flush_cache() {
    dscacheutil -flushcache || true
    killall -HUP mDNSResponder 2>/dev/null || true
}

stop_service() {
    launchctl bootout "system/$LABEL" 2>/dev/null || true
    # bootout returns before the port is free.
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        launchctl print "system/$LABEL" >/dev/null 2>&1 || return 0
        sleep 0.3
    done
}

restore_dns() {
    network_services | while IFS= read -r service; do
        [ "$(dns_of "$service")" = "$LOCAL" ] || continue
        previous=$(previous_dns_of "$service")
        # Word splitting is wanted here: each server is one argument.
        # shellcheck disable=SC2086
        networksetup -setdnsservers "$service" ${previous:-Empty}
    done
}

is_online() { [ "$ONLINE" = yes ]; }

# Remembers the DNS servers of each network service. The service forwards to them, and removing NetGuard restores them.
save_dns() {
    touch "$BACKUP"
    chmod 644 "$BACKUP"
    network_services | while IFS= read -r service; do
        current=$(dns_of "$service")
        [ "$current" = "$LOCAL" ] && continue
        awk -F'\t' -v name="$service" '$1 != name' "$BACKUP" >"$BACKUP.new"
        printf '%s\t%s\n' "$service" "$current" >>"$BACKUP.new"
        mv "$BACKUP.new" "$BACKUP"
    done
    chmod 644 "$BACKUP"
}

# Leaves the Mac as it was before the installation.
give_up() {
    local reason="$1"
    uninstall_service
    echo "$reason Your earlier DNS settings are in place." >&2
    exit 1
}

install_service() {
    local user="$1" data="$2" source="$3"
    [ "$user" != "root" ] && id -u "$user" >/dev/null || { echo "Unknown user: $user" >&2; exit 1; }

    # Checked with the settings that work now, before anything changes.
    ONLINE=no
    if dscacheutil -q host -a name "$TEST_NAME" | grep -q ip_address; then ONLINE=yes; fi

    mkdir -p "$SUPPORT"
    chown root:wheel "$SUPPORT"
    chmod 755 "$SUPPORT"
    rm -f "$READY"
    stop_service
    save_dns
    # The service runs this copy as root, so only root may be able to change it.
    install -o root -g wheel -m 755 "$0" "$SCRIPT"
    install -o root -g wheel -m 755 "$source" "$BINARY"

    cat >"$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>$LABEL</string>
    <key>ProgramArguments</key>
    <array>
        <string>$BINARY</string>
        <string>serve</string>
        <string>--data</string>
        <string>$(xml_escape "$data")</string>
        <string>--user</string>
        <string>$(xml_escape "$user")</string>
    </array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
    <key>ThrottleInterval</key><integer>1</integer>
    <key>ProcessType</key><string>Interactive</string>
    <key>Sockets</key>
    <dict>
        <key>DNSUDP</key>
        <dict>
            <key>SockNodeName</key><string>$LOCAL</string>
            <key>SockServiceName</key><string>53</string>
            <key>SockType</key><string>dgram</string>
            <key>SockFamily</key><string>IPv4</string>
        </dict>
        <key>DNSTCP</key>
        <dict>
            <key>SockNodeName</key><string>$LOCAL</string>
            <key>SockServiceName</key><string>53</string>
            <key>SockType</key><string>stream</string>
            <key>SockFamily</key><string>IPv4</string>
        </dict>
    </dict>
</dict>
</plist>
PLIST
    chown root:wheel "$PLIST"
    chmod 644 "$PLIST"
    launchctl bootstrap system "$PLIST"

    # Network settings change only after the service has resolved a real name.
    # Without a network connection that test means nothing, so then it is enough that the service runs.
    if ! "$BINARY" probe; then give_up "The DNS service did not start."; fi
    if is_online && ! reason=$("$BINARY" probe --resolve "$TEST_NAME" --data "$data"); then
        give_up "NetGuard cannot reach your DNS servers ($reason). A firewall, VPN or filter app may block it. Allow “netguardd” there and try again."
    fi

    touch "$READY"                                        # the service connects within a second if the app is open
}

# macOS asks NetGuard from now on. Servers that the user entered while the app was closed are saved first.
connect() {
    [ -f "$READY" ] || exit 3
    save_dns
    network_services | while IFS= read -r service; do
        [ "$(dns_of "$service")" = "$LOCAL" ] || networksetup -setdnsservers "$service" "$LOCAL"
    done
    flush_cache
}

# macOS asks the user's own servers again.
disconnect() {
    [ -f "$READY" ] || exit 3
    restore_dns
    flush_cache
}

uninstall_service() {
    # DNS first, so that the Mac is never left pointing at a stopped service.
    rm -f "$READY"
    restore_dns
    stop_service
    restore_dns                                           # in case the service was connecting at that moment
    rm -f "$PLIST" "$BINARY" "$SCRIPT" "$BACKUP"
    rmdir "$SUPPORT" 2>/dev/null || true
    flush_cache
}

case "${1:-}" in
    install) [ $# -eq 4 ] || { echo "usage: $0 install USER DATA_FOLDER NETGUARDD" >&2; exit 2; }; install_service "$2" "$3" "$4" ;;
    uninstall) uninstall_service ;;
    connect) connect ;;
    disconnect) disconnect ;;
    *) echo "usage: $0 install USER DATA_FOLDER NETGUARDD | uninstall" >&2; exit 2 ;;
esac
