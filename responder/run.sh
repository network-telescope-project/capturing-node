#!/usr/bin/env bash
# Starts nt-responder with the settings of the env file (run by nt-responder.service)

set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f "$0")")"
BIN="${SCRIPT_DIR}/bin/nt-responder"

INTERFACE="${INTERFACE:-}"
DATA_DIR="${DATA_DIR:-/var/lib/network-telescope/data/raw}"
DURATION="${DURATION:-3600}"
R_IRREGULAR_ADDRS="${R_IRREGULAR_ADDRS:-}"
R_REGULAR_ADDRS="${R_REGULAR_ADDRS:-}"
RESPONDER_MODE="${RESPONDER_MODE:-dry-run}"
RESPONDER_MAX_PPS="${RESPONDER_MAX_PPS:-2000}"
RESPONDER_MAX_CONNS="${RESPONDER_MAX_CONNS:-250000}"
NT_RESPONDER_MARK="${NT_RESPONDER_MARK:-20052}"
METRICS_FILE="${METRICS_FILE:-/run/nt-metrics/nt_responder.prom}"

fail() { echo "[responder] ERROR: $*" >&2; exit 1; }

[[ -x "${BIN}" ]] || fail "${BIN} is missing: build it (responder/build.sh) and copy it to the node (responder/README.md)"
[[ -n "${INTERFACE}" && "${INTERFACE}" != "lo" ]] || fail "INTERFACE is not set in the env file"
[[ -n "${R_IRREGULAR_ADDRS}${R_REGULAR_ADDRS}" ]] || fail "R_IRREGULAR_ADDRS and R_REGULAR_ADDRS are empty: nothing to answer"
[[ "${RESPONDER_MAX_PPS}" =~ ^[1-9][0-9]*$ ]] || fail "RESPONDER_MAX_PPS must be a positive number"
[[ "${RESPONDER_MAX_CONNS}" =~ ^[1-9][0-9]*$ ]] || fail "RESPONDER_MAX_CONNS must be a positive number"

ARGS=(
    live
    --interface "${INTERFACE}"
    --out-dir "${DATA_DIR}"
    --duration "${DURATION}"
    --irregular "${R_IRREGULAR_ADDRS}"
    --regular "${R_REGULAR_ADDRS}"
    --max-pps "${RESPONDER_MAX_PPS}"
    --max-conns "${RESPONDER_MAX_CONNS}"
    --mark "${NT_RESPONDER_MARK}"
    --metrics-file "${METRICS_FILE}"
)

case "${RESPONDER_MODE}" in
    live)    ;;
    dry-run) ARGS+=(--dry-run) ;;
    off)     fail "RESPONDER_MODE=off: the unit should not have started (disable it: systemctl disable --now nt-responder)" ;;
    *)       fail "RESPONDER_MODE must be off, dry-run or live (is '${RESPONDER_MODE}')" ;;
esac

echo "[responder] mode=${RESPONDER_MODE}, r-irregular=${R_IRREGULAR_ADDRS:-none}, r-regular=${R_REGULAR_ADDRS:-none}, max ${RESPONDER_MAX_PPS} packets/s"
exec "${BIN}" "${ARGS[@]}"
