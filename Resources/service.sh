#!/bin/bash
# Installs or removes the NetGuard DNS service. Runs as root, after the user approves the macOS password prompt.
#
#   service.sh install USER DATA_FOLDER PATH_TO_NETGUARDD
#   service.sh uninstall
#
# launchd opens port 53 on 127.0.0.1 and starts the service as USER, so no NetGuard process runs as root.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

LABEL="io.github.kodekit.netguard.dns"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
SUPPORT="/Library/Application Support/NetGuard"
BINARY="$SUPPORT/netguardd"
BACKUP="$SUPPORT/previous-dns.tsv"
LOCAL="127.0.0.1"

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

install_service() {
    local user="$1" data="$2" source="$3"
    [ "$user" != "root" ] && id -u "$user" >/dev/null || { echo "Unknown user: $user" >&2; exit 1; }

    mkdir -p "$SUPPORT"
    chown root:wheel "$SUPPORT"
    chmod 755 "$SUPPORT"
    stop_service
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
    </array>
    <key>UserName</key><string>$(xml_escape "$user")</string>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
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

    # Network settings change only after the service has answered a real query.
    if ! "$BINARY" probe; then
        stop_service
        restore_dns
        rm -f "$PLIST"
        echo "The DNS service did not start. Your network settings were not changed." >&2
        exit 1
    fi

    touch "$BACKUP"
    chmod 644 "$BACKUP"
    network_services | while IFS= read -r service; do
        current=$(dns_of "$service")
        [ "$current" = "$LOCAL" ] && continue
        awk -F'\t' -v name="$service" '$1 != name' "$BACKUP" >"$BACKUP.new"
        printf '%s\t%s\n' "$service" "$current" >>"$BACKUP.new"
        mv "$BACKUP.new" "$BACKUP"
        networksetup -setdnsservers "$service" "$LOCAL"
    done
    # The service reads the saved resolvers at start.
    launchctl kickstart -k "system/$LABEL"
    "$BINARY" probe || { restore_dns; flush_cache; echo "The DNS service stopped answering. DNS was restored." >&2; exit 1; }
    flush_cache
}

uninstall_service() {
    # DNS first, so that the Mac is never left pointing at a stopped service.
    restore_dns
    stop_service
    rm -f "$PLIST" "$BINARY" "$BACKUP"
    rmdir "$SUPPORT" 2>/dev/null || true
    flush_cache
}

case "${1:-}" in
    install) [ $# -eq 4 ] || { echo "usage: $0 install USER DATA_FOLDER NETGUARDD" >&2; exit 2; }; install_service "$2" "$3" "$4" ;;
    uninstall) uninstall_service ;;
    *) echo "usage: $0 install USER DATA_FOLDER NETGUARDD | uninstall" >&2; exit 2 ;;
esac
