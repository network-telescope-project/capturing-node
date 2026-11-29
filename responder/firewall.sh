#!/usr/bin/env bash
# Keeps the node's own kernel out of the responder's connections (run by nt-responder.service before start / after stop)
#
#   firewall.sh start <addresses> <mark>     addresses: R_IRREGULAR_ADDRS + R_REGULAR_ADDRS, comma separated
#   firewall.sh stop
#

set -euo pipefail

TABLE="nt_responder"

usage() { echo "usage: $0 start <addresses> <mark> | stop" >&2; exit 2; }

case "${1:-}" in
    start)
        [[ $# -eq 3 ]] || usage
        ADDRS="$2"
        MARK="$3"
        [[ "${MARK}" =~ ^[1-9][0-9]*$ ]] || { echo "$0: the mark must be a positive number" >&2; exit 2; }
        [[ "${ADDRS}" =~ ^[0-9./,\ ]+$ && "${ADDRS}" =~ [0-9] ]] || { echo "$0: no valid address list" >&2; exit 2; }
        ELEMENTS="$(echo "${ADDRS}" | tr ' ' ',' | tr -s ',' | sed 's/^,//; s/,$//; s/,/, /g')"
        nft delete table ip "${TABLE}" 2>/dev/null || true
        nft -f - <<EOF
table ip ${TABLE} {
    set answered {
        type ipv4_addr
        flags interval
        elements = { ${ELEMENTS} }
    }
    chain prerouting_raw {
        type filter hook prerouting priority raw; policy accept;
        ip daddr @answered meta l4proto tcp notrack
    }
    chain output_raw {
        type filter hook output priority raw; policy accept;
        ip saddr @answered meta l4proto tcp notrack
    }
    chain output {
        type filter hook output priority filter; policy accept;
        ip saddr @answered meta l4proto tcp meta mark != ${MARK} counter drop
    }
}
EOF
        ;;
    stop)
        nft delete table ip "${TABLE}" 2>/dev/null || true
        ;;
    *)
        usage
        ;;
esac
