#!/usr/bin/env bash
# LAB-ONLY / DEFENSIVE. An IPv6 host-exposure validator: checks the Linux
# host's own v6 attack surface (the half of dual-stack nobody audits) --
# kernel knobs that decide whether this host trusts router advertisements,
# redirects, and autoconfiguration -- and optionally listens for RAs on the
# wire to catch a rogue advertisement live. Run it on hosts YOU administer.
# It changes nothing; it reads /proc/sys and, with --listen, tcpdump.
#
# What it proves: the v6 RA-based MITM (fake router advertisement wins the
# neighbor's default route) is open on any host whose kernel knobs are at
# their distro defaults -- and the check is four sysctls, not a product.
#
# Expected output shape:
#   == ipv6 host exposure ==
#   [VULN] net.ipv6.conf.eth0.accept_ra=1 -- host autoconfigures from any RA
#   [VULN] net.ipv6.conf.eth0.accept_redirects=1 -- ICMPv6 redirects honored
#   [OK]   net.ipv6.conf.all.forwarding=0 -- not a router
#   [VULN] net.ipv6.conf.eth0.accept_source_route=1 (or missing)
#   RA monitor: 0 advertisements in 10s -- no rogue RA observed right now
#   verdict: 3 of 4 checks vulnerable (RA-MITM surface present)
#
# Usage:
#   sudo ./ipv6-security-assessment-poc.sh              # sysctl audit
#   sudo ./ipv6-security-assessment-poc.sh --listen 10  # + tcpdump RA watch

set -u

LISTEN=0
if [ "${1:-}" = "--listen" ]; then LISTEN=1; DUR="${2:-10}"; fi

echo "== ipv6 host exposure =="
vuln=0; total=0

check() {
    # check <sysctl-name> <safe-value> <why-it-matters>
    local key="$1" safe="$2" why="$3" val=""
    total=$((total+1))
    for f in "/proc/sys/${key//./\/}" "/proc/sys/net/ipv6/conf/all/${key##*.}"; do
        [ -r "$f" ] && val=$(cat "$f" 2>/dev/null) && break
    done
    if [ -z "$val" ]; then
        echo "[MISS] $key unreadable -- distro moved it; find the real knob"
        return
    fi
    if [ "$val" = "$safe" ]; then
        echo "[OK]   $key=$val"
    else
        echo "[VULN] $key=$val -- $why"
        vuln=$((vuln+1))
    fi
}

IFACE=$(ip -o -6 route show default 2>/dev/null | head -1 | awk '{print $5}')
IFACE=${IFACE:-eth0}
echo "interface from default route: $IFACE"

check "net.ipv6.conf.$IFACE.accept_ra" 0 \
    "host autoconfigures routes/DNS from any RA on the segment"
check "net.ipv6.conf.$IFACE.accept_redirects" 0 \
    "ICMPv6 redirects honored -> ND-level MITM possible"
check "net.ipv6.conf.all.forwarding" 0 \
    "host is a router; RAs it sends may be trusted elsewhere"
check "net.ipv6.conf.$IFACE.accept_source_route" 0 \
    "source-routed v6 packets accepted"

if [ "$LISTEN" = "1" ]; then
    # Router Advertisements are ICMPv6 type 134. Any RA whose source is not
    # your real gateway's link-local is a rogue-router attempt in progress.
    GW_LL=$(ip -o -6 route show default 2>/dev/null | grep -oP 'via \K[0-9a-f:]+')
    echo "RA monitor: watching for ${DUR}s (legitimate gateway: ${GW_LL:-unknown})"
    if command -v tcpdump >/dev/null 2>&1; then
        tcpdump -c 20 -nn -vv -i "$IFACE" -XX \
            "icmp6 && ip6[40]==134" -w /tmp/ra.pcap >/dev/null 2>&1 &
        TCPID=$!
        sleep "$DUR"; kill $TCPID 2>/dev/null
        n=$(tcpdump -nn -r /tmp/ra.pcap 2>/dev/null | wc -l)
        echo "RA monitor: $n advertisements captured -- diff sources against $GW_LL"
    else
        echo "RA monitor: tcpdump missing; install it or run 'rdisc6 $IFACE'"
    fi
fi

echo "verdict: $vuln of $total checks vulnerable (RA-MITM surface present)"
[ "$vuln" -eq 0 ]
