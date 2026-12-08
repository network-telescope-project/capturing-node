#!/usr/bin/env bash

set -Eeuo pipefail

# --Configuration-------------------------------------------------------------
SCRIPT_DIR=$(dirname "$(readlink -f "$0")")
PROJECT_ROOT=$(dirname "$SCRIPT_DIR")

NT_USER="nt-capture"
NT_GROUP="nt-capture"

NT_HOME="/var/lib/network-telescope"
DATA_DIR="${NT_HOME}/data/raw"
SSH_DIR="${NT_HOME}/.ssh"
CONF_DIR="/etc/network-telescope"
ENV_FILE="${CONF_DIR}/capturing-node.env"
LOG="/var/log/nt-setup.log"

RESPONDER_SRC="${PROJECT_ROOT}/responder"
RESPONDER_BIN="${RESPONDER_SRC}/bin/nt-responder"

# WireGuard tunnel to the processing node (the transfer and the metrics go through it)
WG_IF="wg-nt"
WG_CONF="/etc/wireguard/${WG_IF}.conf"
WG_KEY="/etc/wireguard/${WG_IF}.key"
WG_MTU=1280                         # leaves room for the WireGuard and the TCP wrapper headers
WG_WRAPPER_LISTEN="127.0.0.1:51820" # the local end of the wstunnel client (nt-wstunnel.service), WireGuard's Endpoint

# wstunnel (carries WireGuard over TCP): pinned release and the checksums published with it
WSTUNNEL_VERSION="11.1.0"
declare -A WSTUNNEL_SHA256=(
    [amd64]="512edf4e7bb64fc133522220123514868fae75b5bae4124b53e396787276aa23"
    [arm64]="148895f957a68be39e2b65d28c5f2065b9c58c4a0cfd48c560b2b3267f398464"
)
WSTUNNEL_BIN="/usr/local/bin/wstunnel"

STEPS=12

# --Helpers-------------------------------------------------------------------
info() { echo "[*] $*"; }
ok()   { echo -e "\033[1;32m[+]\033[0m $*"; }
warn() { echo -e "\033[1;33m[!]\033[0m $*"; }
err()  { echo -e "\033[1;31m[x]\033[0m ERROR: $*" >&2; }

STEP=0
step() {
    STEP=$(( STEP + 1 ))
    echo ""
    echo -e "\033[1m── [${STEP}/${STEPS}] $1 ──\033[0m"
    [[ -z "${2:-}" ]] || echo -e "\033[2m    $2\033[0m"
    echo "---- [${STEP}/${STEPS}] $1 ($(date -u '+%H:%M:%S'))" >> "${LOG}"
}

action() {
    local line
    printf '\a'
    echo ""
    echo -e "\033[1;36m┌─ ACTION NEEDED ──────────────────────────────────────────────────────\033[0m"
    for line in "$@"; do
        echo -e "\033[1;36m│\033[0m ${line}"
    done
    echo -e "\033[1;36m└──────────────────────────────────────────────────────────────────────\033[0m"
}

quiet() { "$@" >> "${LOG}" 2>&1; }

DONE=()
NEXT=()
mark() { DONE+=("$1|$2"); }
todo() { NEXT+=("$1"); }

on_error() {
    [[ ${BASH_SUBSHELL} -eq 0 ]] || return 0   # report once, from the main shell
    err "setup.sh stopped at line $2 (exit code $1). The last lines of ${LOG}:"
    tail -n 15 "${LOG}" | sed 's/^/      /' >&2
}

env_value() { grep "^$1=" "${ENV_FILE}" | tail -1 | cut -d= -f2- | tr -d "\"' " || true; }
set_env() {
    # Unchanged values leave the file alone: its time tells which running services read an older version
    if [[ "$(grep "^$1=" "${ENV_FILE}" | tail -1 | cut -d= -f2-)" == "$2" ]] && grep -q "^$1=" "${ENV_FILE}"; then
        return 0
    elif grep -q "^$1=" "${ENV_FILE}"; then
        sed -i "s|^$1=.*|$1=$2|" "${ENV_FILE}"
    else
        [[ -z "$(tail -c1 "${ENV_FILE}")" ]] || echo >> "${ENV_FILE}"
        echo "$1=$2" >> "${ENV_FILE}"
    fi
}
require_root() {
    if [[ $EUID -ne 0 ]]; then
        err "This script must be run as root (use sudo)."
        exit 1
    fi
}

is_valid_ip() {
    local ip=$1
    local stat=1
    if [[ $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        OIFS=$IFS
        IFS='.'
        ip=($ip)
        IFS=$OIFS
        [[ ${ip[0]} -le 255 && ${ip[1]} -le 255 && \
           ${ip[2]} -le 255 && ${ip[3]} -le 255 ]]
        stat=$?
    fi
    return $stat
}

install_wstunnel() {
    if [[ "$("${WSTUNNEL_BIN}" --version 2>/dev/null)" == "wstunnel-cli ${WSTUNNEL_VERSION}" ]]; then
        ok "wstunnel ${WSTUNNEL_VERSION} installed."
        return
    fi
    local arch sha tmp
    arch=$(dpkg --print-architecture)
    sha="${WSTUNNEL_SHA256[${arch}]:-}"
    [[ -n "${sha}" ]] || { err "No pinned wstunnel build for architecture '${arch}'."; exit 1; }
    tmp=$(mktemp -d)
    info "Installing wstunnel ${WSTUNNEL_VERSION} (${arch})..."
    if ! curl -fsSL --retry 3 -o "${tmp}/wstunnel.tar.gz" \
            "https://github.com/erebe/wstunnel/releases/download/v${WSTUNNEL_VERSION}/wstunnel_${WSTUNNEL_VERSION}_linux_${arch}.tar.gz" \
        || ! echo "${sha}  ${tmp}/wstunnel.tar.gz" | sha256sum -c --quiet; then
        rm -rf "${tmp}"
        err "wstunnel download failed or its checksum does not match - not installed."
        exit 1
    fi
    tar -xzf "${tmp}/wstunnel.tar.gz" -C "${tmp}" wstunnel
    install -m 755 -o root -g root "${tmp}/wstunnel" "${WSTUNNEL_BIN}"
    rm -rf "${tmp}"
    ok "wstunnel ${WSTUNNEL_VERSION} installed: ${WSTUNNEL_BIN}"
}

# Time sync
sync_clock() {
    timedatectl set-ntp true 2>/dev/null || true
    for _ in $(seq 1 20); do
        if [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" == "yes" ]]; then
            ok "Clock synchronised (NTP): $(date -u '+%Y-%m-%d %H:%M:%S') UTC"
            mark ok "Clock: UTC, synchronised by NTP"
            return
        fi
        sleep 1
    done

    local host before after header server offsets=()
    for host in www.debian.org www.google.com www.cloudflare.com www.wikipedia.org; do
        before=$(date +%s%3N)
        header=$(curl -sI --max-time 5 "https://${host}" 2>/dev/null | tr -d '\r' | sed -n 's/^[Dd]ate: //p' | head -1) || true
        after=$(date +%s%3N)
        [[ -n "${header}" ]] && server=$(date -d "${header}" +%s 2>/dev/null) || continue
        offsets+=($(( server * 1000 + 500 - (before + after) / 2 )))
        [[ ${#offsets[@]} -eq 3 ]] && break
    done
    if [[ ${#offsets[@]} -lt 3 ]]; then
        warn "Clock NOT verified: NTP does not answer and neither do enough web servers."
        mark todo "Clock: not verified"
        todo "Set the clock by hand (date -u -s '...'): packet timestamps depend on it"
        return
    fi
    local sorted diff
    mapfile -t sorted < <(printf '%s\n' "${offsets[@]}" | sort -n)
    diff=${sorted[1]}
    if (( sorted[2] - diff > 2000 && diff - sorted[0] > 2000 )); then
        warn "Clock NOT verified: the web servers disagree (offsets ${sorted[*]} ms)."
        mark todo "Clock: not verified"
        todo "Check the clock by hand (now $(date -u '+%Y-%m-%d %H:%M:%S') UTC): packet timestamps depend on it"
    elif (( diff >= -2000 && diff <= 2000 )); then
        ok "Clock OK: within 2 s of the web servers (no NTP)"
        mark ok "Clock: UTC, within 2 s of the web servers (no NTP)"
    elif systemctl is-active --quiet nt-capture 2>/dev/null; then
        warn "Clock is off by $(( diff / 1000 )) s, but not changed while nt-capture runs."
        mark todo "Clock: off by $(( diff / 1000 )) s"
        todo "Stop the capture (sudo systemctl stop nt-capture) and re-run setup.sh to set the clock"
    else
        date -s "@$(( ($(date +%s%3N) + diff) / 1000 ))" > /dev/null
        ok "Clock was off by $(( diff / 1000 )) s, set from the web servers (no NTP): $(date -u '+%Y-%m-%d %H:%M:%S') UTC"
        mark ok "Clock: UTC, set from the web servers (no NTP)"
    fi
}

# Builds nt-responder
build_responder() {
    if [[ -x "${RESPONDER_BIN}" && -z "$(find "${RESPONDER_SRC}/src" "${RESPONDER_SRC}/CMakeLists.txt" -newer "${RESPONDER_BIN}" -print -quit)" ]]; then
        ok "Responder binary is up to date with responder/src: ${RESPONDER_BIN}"
        return 0
    fi
    info "Building the responder from responder/src (a minute or two)..."
    if quiet cmake -S "${RESPONDER_SRC}" -B "${RESPONDER_SRC}/build" -DCMAKE_BUILD_TYPE=Release \
        && quiet nice -n 19 taskset -c "${MGMT_CPUS}" cmake --build "${RESPONDER_SRC}/build" -j "$(taskset -c "${MGMT_CPUS}" nproc)" \
        && install -D -m 755 -s "${RESPONDER_SRC}/build/nt-responder" "${RESPONDER_BIN}"; then
        ok "Responder built: ${RESPONDER_BIN}"
        return 0
    fi
    warn "The responder could not be built (compiler output in ${LOG})."
    return 1
}

# --Pre flight----------------------------------------------------------------
require_root

REDRAW_BRANCHES=0
if [[ "${1:-}" == "--redraw-branches" ]]; then
    REDRAW_BRANCHES=1
elif [[ $# -gt 0 ]]; then
    err "usage: sudo $0 [--redraw-branches]"
    exit 1
fi

OS=$(. /etc/os-release && echo "${ID}")
if [[ ! "${OS}" =~ ^(ubuntu|debian)$ ]]; then
    err "Only Ubuntu/Debian supported."
    exit 1
fi

if [[ "${PROJECT_ROOT}" == /home/* || "${PROJECT_ROOT}" == /root/* ]]; then
    err "The repo is in ${PROJECT_ROOT}, which user '${NT_USER}' cannot read."
    err "Clone it to /opt/network-telescope and run scripts/setup.sh from there."
    exit 1
fi

touch "${LOG}" && chmod 600 "${LOG}"
echo -e "\n==== setup.sh $(date -u '+%Y-%m-%d %H:%M:%S') UTC ====" >> "${LOG}"
trap 'on_error $? ${LINENO}' ERR

echo -e "\033[1mNetwork Telescope - capturing node setup\033[0m"
info "Repository: ${PROJECT_ROOT}   Settings: ${ENV_FILE}   Setup tools output: ${LOG}"

# --1. Packages----------------------------------------------------------------
step "Packages" "System packages the node needs, and the compiler for the responder"
SYSTEM_DEPS=("wireshark-common" "python3" "inotify-tools" "psmisc" "prometheus-node-exporter" "openssh-client" "rsync" "ethtool" "util-linux" "cpufrequtils" "net-tools" "procps" "curl" "jq" "ufw" "wireguard-tools" "nftables")
BUILD_DEPS=("g++" "make" "cmake")
MISSING_DEPS=()

for pkg in "${SYSTEM_DEPS[@]}" "${BUILD_DEPS[@]}"; do
    if [[ "$(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null)" != "installed" ]]; then
        MISSING_DEPS+=("$pkg")
    fi
done

if [ ${#MISSING_DEPS[@]} -gt 0 ]; then
    info "Installing ${#MISSING_DEPS[@]} package(s), this can take a few minutes: ${MISSING_DEPS[*]}"
    quiet apt-get update
    quiet env DEBIAN_FRONTEND=noninteractive apt-get install -y "${MISSING_DEPS[@]}"
    ok "Packages installed."
else
    ok "All packages already installed."
fi
mark ok "Packages"

# --2. Clock-------------------------------------------------------------------
step "Clock" "UTC and a synchronised clock: the packet timestamps depend on it"
timedatectl set-timezone UTC || warn "Could not set the timezone to UTC."
sync_clock

# --3. User and directories----------------------------------------------------
step "User and directories" "The '${NT_USER}' service user, its capture directory and the right to capture"
if ! getent group "${NT_GROUP}" &>/dev/null; then
    groupadd --system "${NT_GROUP}"
    ok "Created group '${NT_GROUP}'."
fi

if ! id "${NT_USER}" &>/dev/null; then
    useradd --system --no-create-home -d "${NT_HOME}" --shell /usr/sbin/nologin \
        -g "${NT_GROUP}" --comment "Network Telescope capture daemon" "${NT_USER}"
    ok "Created user '${NT_USER}'."
fi

# Make dumpcap accessible to nt-capture user
if ! getent group wireshark &>/dev/null; then
    groupadd wireshark
fi
usermod -aG wireshark "${NT_USER}" 2>/dev/null || true
chmod 750 /usr/bin/dumpcap
chgrp wireshark /usr/bin/dumpcap
setcap cap_net_raw,cap_net_admin+eip /usr/bin/dumpcap

mkdir -p "${DATA_DIR}" "${SSH_DIR}" "${CONF_DIR}"
chown -R "${NT_USER}:${NT_GROUP}" "${NT_HOME}"
chown root:"${NT_GROUP}" "${CONF_DIR}"
chmod 750 "${NT_HOME}"
chmod 700 "${SSH_DIR}"
chmod 750 "${DATA_DIR}"
ok "User '${NT_USER}' can capture; PCAPs go to ${DATA_DIR}"
mark ok "User '${NT_USER}' and directories"

# --4. Settings file-----------------------------------------------------------
step "Settings file" "${ENV_FILE}: everything the services read"
ENV_CREATED=0
if [[ ! -f "${ENV_FILE}" ]]; then
    ENV_CREATED=1
    cp "${PROJECT_ROOT}/.env.example" "${ENV_FILE}"
    sed -i "s|^PROJECT_ROOT=.*|PROJECT_ROOT=${PROJECT_ROOT}|" "${ENV_FILE}"
    sed -i "s|^DATA_DIR=.*|DATA_DIR=${DATA_DIR}|" "${ENV_FILE}"
    sed -i "s|^NT_HOME=.*|NT_HOME=${NT_HOME}|" "${ENV_FILE}"
    sed -i "s|^SSH_KEY_PATH=.*|SSH_KEY_PATH=${SSH_DIR}/id_ed25519|" "${ENV_FILE}"
    chmod 640 "${ENV_FILE}"
    chown root:"${NT_GROUP}" "${ENV_FILE}"
    ok "Created ${ENV_FILE} from .env.example"

    action "Which processing node receives this node's PCAPs?" \
           "Type its public IPv4 address, or 'x' to skip (then set REMOTE_HOST in ${ENV_FILE} and re-run setup.sh)."
    while true; do
        read -r -p "Processing node IPv4: " REMOTE_HOST

        if [[ "$REMOTE_HOST" == "x" ]]; then
            sed -i "s|^REMOTE_HOST=.*|REMOTE_HOST=CHANGE_ME|" "${ENV_FILE}"
            warn "Skipped: REMOTE_HOST is not set."
            break
        fi

        if is_valid_ip "$REMOTE_HOST"; then
            sed -i "s|^REMOTE_HOST=.*|REMOTE_HOST=${REMOTE_HOST}|" "${ENV_FILE}"
            ok "Processing node IP set: $REMOTE_HOST"
            break
        else
            err "Invalid format. Please enter a valid IPv4 (e.g., 192.168.1.1)."
        fi
    done
else
    ok "Settings file already exists, kept as it is (setup.sh only fills in missing values)."
fi
mark ok "Settings file: ${ENV_FILE}"

# --5. CPU and kernel tuning---------------------------------------------------
step "CPU and kernel tuning" "Capture on its own CPUs, fixed CPU speed, larger network buffers"
TOTAL_CORES=$(getconf _NPROCESSORS_ONLN)

if [[ ${TOTAL_CORES} -le 2 ]]; then
    MGMT_CPUS="0"
    CAPTURE_CPUS="0-$((TOTAL_CORES - 1))"
    warn "Only ${TOTAL_CORES} CPUs: management and capture share all of them."
elif [[ ${TOTAL_CORES} -le 4 ]]; then
    MGMT_CPUS="0"
    CAPTURE_CPUS="1-$((TOTAL_CORES - 1))"
else
    MGMT_CPUS="0-1"
    CAPTURE_CPUS="2-$((TOTAL_CORES - 1))"
fi
ok "${TOTAL_CORES} CPUs: management (OS, SSH, metrics, transfer) on ${MGMT_CPUS}, capture (dumpcap, responder, NIC interrupts) on ${CAPTURE_CPUS}"

set_env CAPTURE_CPUS "${CAPTURE_CPUS}"
set_env DETECTOR_CPUS "${MGMT_CPUS}"

GRUB_DROPIN="/etc/default/grub.d/99-nt-capture.cfg"
GRUB_CHANGED=0
WANT_ISOL=""
[[ ${TOTAL_CORES} -le 2 ]] || WANT_ISOL="isolcpus=${CAPTURE_CPUS} nohz_full=${CAPTURE_CPUS} rcu_nocbs=${CAPTURE_CPUS}"

if grep -q ' isolcpus=[^ "]* nohz_full=[^ "]* rcu_nocbs=[^ "]*' /etc/default/grub; then
    sed -i 's| isolcpus=[^ "]* nohz_full=[^ "]* rcu_nocbs=[^ "]*||' /etc/default/grub
    GRUB_CHANGED=1
fi
if [[ -n "${WANT_ISOL}" ]]; then
    DROPIN_TEXT="# Written by the network telescope's setup.sh: the capture CPUs, isolated from the rest of the system
GRUB_CMDLINE_LINUX_DEFAULT=\"\${GRUB_CMDLINE_LINUX_DEFAULT} ${WANT_ISOL}\""
    if [[ "$(cat "${GRUB_DROPIN}" 2>/dev/null)" != "${DROPIN_TEXT}" ]]; then
        mkdir -p /etc/default/grub.d
        echo "${DROPIN_TEXT}" > "${GRUB_DROPIN}"
        GRUB_CHANGED=1
    fi
elif [[ -f "${GRUB_DROPIN}" ]]; then
    rm -f "${GRUB_DROPIN}"
    GRUB_CHANGED=1
fi
if [[ ${GRUB_CHANGED} -eq 1 ]]; then
    quiet update-grub || quiet grub-mkconfig -o /boot/grub/grub.cfg
fi

# A reboot is needed while the running kernel's isolation differs from the one wanted
REBOOT_NEEDED=0
RUNNING_ISOL=$(grep -o 'isolcpus=[^ ]*' /proc/cmdline || true)
if [[ "${RUNNING_ISOL}" != "${WANT_ISOL%% *}" ]]; then
    REBOOT_NEEDED=1
fi
if [[ -z "${WANT_ISOL}" ]]; then
    ok "No CPU isolation: with ${TOTAL_CORES} CPUs none is left for the rest of the system"
    [[ ${REBOOT_NEEDED} -eq 0 ]] || warn "The running kernel still isolates ${RUNNING_ISOL}, until the next reboot."
elif [[ ${REBOOT_NEEDED} -eq 0 ]]; then
    ok "Capture CPUs isolated by the kernel: ${WANT_ISOL}"
else
    ok "CPU isolation set in ${GRUB_DROPIN} (${WANT_ISOL}): takes effect after a reboot"
fi

# CPU governor → performance
if command -v cpupower &>/dev/null; then
    quiet cpupower frequency-set -g performance || info "CPU speed governor not available on this machine (normal on cloud VMs)."
elif command -v cpufreq-set &>/dev/null; then
    for cpu in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_governor; do
        echo performance > "${cpu}" 2>/dev/null || true
    done
fi

# Persist CPU governor via systemd
cat > /etc/systemd/system/nt-cpu-governor.service <<'EOF'
[Unit]
Description=Set CPU governor to performance for Network Telescope
After=multi-user.target

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'for f in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance > $f 2>/dev/null || true; done'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
quiet systemctl daemon-reload
quiet systemctl enable --now nt-cpu-governor.service

# Sysctl tuning
cat > /etc/sysctl.d/90-nt-capture.conf <<EOF
# Network Telescope - capturing node tuning
# Increase socket receive buffer sizes
net.core.rmem_max = 268435456
net.core.rmem_default = 67108864
net.core.netdev_max_backlog = 1000000
net.core.netdev_budget = 50000
net.core.netdev_budget_usecs = 8000

# Disable unnecessary packet processing to reduce CPU load
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0
EOF
quiet sysctl --system
ok "CPU speed and network buffers tuned (/etc/sysctl.d/90-nt-capture.conf)"
mark ok "CPU pinning (management ${MGMT_CPUS}, capture ${CAPTURE_CPUS}) and kernel tuning"

# --6. Capture interface-------------------------------------------------------
step "Capture interface" "The interface that receives the darknet traffic"
DETECTED_IFACE=$(ip route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}') || true
if [ -z "$DETECTED_IFACE" ]; then  # local routing table fallback
    DETECTED_IFACE=$(ip route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}' | head -n 1) || true
fi

ENV_IFACE=$(grep "^INTERFACE=" "${ENV_FILE}" | cut -d= -f2- | tr -d '"'\'' ' | xargs 2>/dev/null) || true
if [[ -n "${ENV_IFACE}" && "${ENV_IFACE}" != "lo" ]]; then
    IFACE="${ENV_IFACE}"
    ok "Interface from the settings file: ${IFACE}"

    if [[ -n "${DETECTED_IFACE}" && "${IFACE}" != "${DETECTED_IFACE}" ]]; then
        warn "The internet route goes through ${DETECTED_IFACE}, not ${IFACE} (INTERFACE in ${ENV_FILE})."
    fi
elif [ -n "$DETECTED_IFACE" ]; then
    IFACE="${DETECTED_IFACE}"
    sed -i "s|^INTERFACE=.*|INTERFACE=${IFACE}|" "${ENV_FILE}"
    ok "Interface detected (the one with the internet route): ${IFACE}"
else
    err "No internet-facing interface found: set INTERFACE in ${ENV_FILE} and re-run setup.sh."
    exit 1
fi

if ! ip link show "${IFACE}" 2>/dev/null | grep -q "state UP"; then
    warn "Interface '${IFACE}' is not UP."
fi

# Receive ring, no packet merging, the NIC's interrupts on the capture CPUs
chmod +x "${PROJECT_ROOT}/capture/nic_tuning.sh"
sed "s|@PROJECT_ROOT@|${PROJECT_ROOT}|g" "${PROJECT_ROOT}/capture/nt-nic-tuning.service" > /etc/systemd/system/nt-nic-tuning.service
quiet systemctl daemon-reload
quiet systemctl enable nt-nic-tuning
if systemctl restart nt-nic-tuning; then
    { journalctl -q -u nt-nic-tuning --no-pager -o cat -n 6 --since "-1 min" 2>/dev/null | grep nic_tuning || true; } | sed 's/^/    /'
    mark ok "Interface ${IFACE}, tuned for capture"
else
    warn "NIC tuning failed: journalctl -u nt-nic-tuning"
    mark todo "Interface ${IFACE}: NIC tuning failed"
    todo "Check the NIC tuning (journalctl -u nt-nic-tuning) and re-run setup.sh"
fi

# --7. Darknet addresses and branches------------------------------------------
step "Darknet addresses and branches" "Which addresses are captured, and which of them are answered"
# Prefixes routed to the node but not configured on it cannot be detected and has to be appended manually
grep -q "^DARKNET_NETS=" "${ENV_FILE}" || echo -e "\nDARKNET_NETS=" >> "${ENV_FILE}"
CURRENT_NETS=$(grep "^DARKNET_NETS=" "${ENV_FILE}" | cut -d= -f2- | tr -d '"' | xargs || true)
if ip link show "${IFACE}" &>/dev/null; then
    if [[ -z "${CURRENT_NETS}" ]]; then
        DETECTED=$(python3 "${PROJECT_ROOT}/helpers/darknet.py" detect "${IFACE}")
        if [[ -n "${DETECTED}" ]]; then
            sed -i "s|^DARKNET_NETS=.*|DARKNET_NETS=${DETECTED}|" "${ENV_FILE}"
            ok "DARKNET_NETS set from the public addresses of ${IFACE}: ${DETECTED}"
            todo "Check DARKNET_NETS in ${ENV_FILE} (detected: ${DETECTED}): add any prefix routed to this node that is not configured on it, then re-run setup.sh"
        else
            warn "No public address found on ${IFACE}."
            todo "Set DARKNET_NETS in ${ENV_FILE} (the capture does not start without it) and re-run setup.sh"
        fi
    else
        UNCOVERED=$(python3 "${PROJECT_ROOT}/helpers/darknet.py" missing "${IFACE}" "${CURRENT_NETS}")
        ok "DARKNET_NETS: ${CURRENT_NETS}"
        [[ -z "${UNCOVERED}" ]] || warn "Public address(es) on ${IFACE} not in DARKNET_NETS (not captured): ${UNCOVERED}"
    fi
else
    warn "Interface '${IFACE}' not found: DARKNET_NETS not detected."
    todo "Fix INTERFACE in ${ENV_FILE} and re-run setup.sh"
fi

# --Management address-----------------------------------------------------
MGMT_ADDR=$(env_value MGMT_ADDR)
if [[ -z "${MGMT_ADDR}" ]]; then
    MGMT_ADDR=$(ip -4 route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}') || true
    if is_valid_ip "${MGMT_ADDR}"; then
        set_env MGMT_ADDR "${MGMT_ADDR}"
    else
        MGMT_ADDR=""
        warn "Could not detect this node's own address."
        todo "Set MGMT_ADDR (this node's own address) in ${ENV_FILE} and re-run setup.sh"
    fi
fi
[[ -z "${MGMT_ADDR}" ]] || ok "Management address (this node's own, not captured): ${MGMT_ADDR}"

SSH_PORTS=$(ss -ltnpH | awk '/"sshd"/ {n=split($4, a, ":"); print a[n]}' | sort -u)
if [[ -n "${SSH_PORTS}" ]]; then
    set_env MGMT_PORTS "$(echo ${SSH_PORTS} 9100 | tr ' ' ',')"     # sshd + node-exporter
elif [[ -z "$(env_value MGMT_PORTS)" ]]; then
    set_env MGMT_PORTS "22,9100"
    warn "Could not find the port sshd listens on: assuming 22 for MGMT_PORTS in ${ENV_FILE}."
fi

NETS=$(env_value DARKNET_NETS)
if [[ -n "${NETS}" ]]; then
    branches() { python3 "${PROJECT_ROOT}/helpers/branches.py" "$@"; }
    if [[ -z "$(env_value BRANCH_SEED)" || ${REDRAW_BRANCHES} -eq 1 ]]; then
        rc=0
        DRAWN=$(branches draw "${NETS}" --mgmt "${MGMT_ADDR}") || rc=$?
        if [[ ${rc} -eq 3 ]]; then
            DRAWN=$'BRANCH_SEED=\nBRANCH_NETS=\nR_IRREGULAR_ADDRS=\nR_REGULAR_ADDRS='
            warn "Too few addresses in DARKNET_NETS to answer on any: all stay passive (drawn again once there are more)."
        elif [[ ${rc} -ne 0 ]]; then
            err "Could not draw the branches for DARKNET_NETS=${NETS}"
            exit 1
        fi
        while IFS='=' read -r key value; do
            set_env "${key}" "${value}"
        done <<< "${DRAWN}"
        [[ ${rc} -ne 0 ]] || ok "Branches drawn at random (seed $(env_value BRANCH_SEED)) and written to ${ENV_FILE}"
    elif ! python3 "${PROJECT_ROOT}/helpers/darknet.py" same "$(env_value BRANCH_NETS)" "${NETS}"; then
        warn "DARKNET_NETS changed since the branches were drawn (for $(env_value BRANCH_NETS)): the answered addresses stay"
        warn "  as they are and any new address is passive. To draw again: sudo $0 --redraw-branches"
    fi
    if SUMMARY=$(branches check "${NETS}" --mgmt "${MGMT_ADDR}" --irregular "$(env_value R_IRREGULAR_ADDRS)" --regular "$(env_value R_REGULAR_ADDRS)" 2>&1); then
        ok "Branches: ${SUMMARY}"
        mark ok "Darknet addresses and branches: ${SUMMARY}"
    else
        err "Branches in ${ENV_FILE} are invalid: ${SUMMARY}"
        exit 1
    fi
else
    mark todo "Darknet addresses: DARKNET_NETS is empty"
fi

# --8. Responder---------------------------------------------------------------
step "Responder" "Checks its settings and builds it from responder/src"
for setting in RESPONDER_MODE=dry-run RESPONDER_MAX_PPS=2000 RESPONDER_MAX_CONNS=250000; do
    grep -q "^${setting%%=*}=" "${ENV_FILE}" || set_env "${setting%%=*}" "${setting#*=}"
done
RESPONDER_MODE=$(env_value RESPONDER_MODE)
if [[ ! "${RESPONDER_MODE}" =~ ^(off|dry-run|live)$ ]]; then
    err "RESPONDER_MODE in ${ENV_FILE} must be off, dry-run or live (is '${RESPONDER_MODE}')."
    exit 1
fi
for setting in RESPONDER_MAX_PPS RESPONDER_MAX_CONNS; do
    if [[ ! "$(env_value "${setting}")" =~ ^[1-9][0-9]*$ ]]; then
        err "${setting} in ${ENV_FILE} must be a positive number."
        exit 1
    fi
done
ok "Settings: RESPONDER_MODE=${RESPONDER_MODE}, at most $(env_value RESPONDER_MAX_PPS) packets/s, $(env_value RESPONDER_MAX_CONNS) connections"

RESPONDER_READY=0
if [[ "${RESPONDER_MODE}" == "off" ]]; then
    info "RESPONDER_MODE=off: not built."
elif build_responder; then
    RESPONDER_READY=1
fi

# --9. Keys--------------------------------------------------------------------
step "Keys" "SSH key for the PCAP transfer, WireGuard key for the tunnel to the processing node"
if [[ ! -f "${SSH_DIR}/id_ed25519" ]]; then
    quiet ssh-keygen -t ed25519 -f "${SSH_DIR}/id_ed25519" -N "" -C "nt-capture@$(hostname)"
    chown -R "${NT_USER}:${NT_GROUP}" "${SSH_DIR}"
    chmod 700 "${SSH_DIR}"
    chmod 600 "${SSH_DIR}/id_ed25519"
    chmod 644 "${SSH_DIR}/id_ed25519.pub"
    ok "SSH key generated: ${SSH_DIR}/id_ed25519.pub"
else
    ok "SSH key exists: ${SSH_DIR}/id_ed25519.pub"
fi

install -d -m 700 /etc/wireguard
if [[ ! -f "${WG_KEY}" ]]; then
    (umask 077 && wg genkey > "${WG_KEY}")
    ok "WireGuard key generated: ${WG_KEY}"
else
    ok "WireGuard key exists: ${WG_KEY}"
fi
WG_PUBKEY=$(wg pubkey < "${WG_KEY}")
mark ok "Keys: SSH (transfer) and WireGuard (tunnel)"

# --10. Services---------------------------------------------------------------
step "Services" "systemd units for the capture, the transfer, the metrics and the responder"

# node-exporter: only the collectors the telescope needs, on the management CPUs
PROM_OVERRIDE_DIR="/etc/systemd/system/prometheus-node-exporter.service.d"
mkdir -p "${PROM_OVERRIDE_DIR}"

cat > "${PROM_OVERRIDE_DIR}/nt-collectors.conf" <<EOF
[Service]
# Only enable collectors relevant to the telescope
ExecStart=
ExecStart=/usr/bin/prometheus-node-exporter \\
  --collector.disable-defaults \\
  --collector.cpu \\
  --collector.meminfo \\
  --collector.netdev \\
  --collector.softnet \\
  --collector.filesystem \\
  --collector.diskstats \\
  --collector.timex \\
  --collector.textfile \\
  --collector.textfile.directory=/run/nt-metrics \\
  --web.listen-address=":9100"

# Pin to management CPUs
CPUAffinity=${MGMT_CPUS}
EOF

quiet systemctl daemon-reload
quiet systemctl enable prometheus-node-exporter
systemctl restart prometheus-node-exporter
ok "prometheus-node-exporter configured (port 9100)"

UNIT_FILES=(
    capture/nt-capture.service
    transfer/nt-file-detector.service
    transfer/nt-sweep.service
    transfer/nt-sweep.timer
    monitoring/nt-metrics.service
    monitoring/nt-metrics.timer
    responder/nt-responder.service
)

chmod +x "${PROJECT_ROOT}/capture/capture.sh" "${PROJECT_ROOT}"/transfer/{file_detector,sweep}.sh "${PROJECT_ROOT}/monitoring/node_metrics.sh" "${SCRIPT_DIR}/start.sh" \
    "${PROJECT_ROOT}"/responder/{run,firewall}.sh

render_unit() {
    sed -e "s|@PROJECT_ROOT@|${PROJECT_ROOT}|g" \
        -e "s|^# CPUAffinity=2-7|CPUAffinity=${CAPTURE_CPUS}|" \
        -e "s|^# CPUAffinity=0-1|CPUAffinity=${MGMT_CPUS}|" "$1"
}
UPDATED=()
for unit_file in "${UNIT_FILES[@]}"; do
    dest="/etc/systemd/system/$(basename "${unit_file}")"
    if [[ "$(render_unit "${PROJECT_ROOT}/${unit_file}")" != "$(cat "${dest}" 2>/dev/null)" ]]; then
        render_unit "${PROJECT_ROOT}/${unit_file}" > "${dest}"
        UPDATED+=("$(basename "${unit_file}")")
    fi
done

quiet systemctl daemon-reload
quiet systemctl enable nt-capture nt-file-detector nt-sweep.timer nt-metrics.timer
systemctl try-restart nt-sweep.timer
systemctl restart nt-metrics.timer
if [[ ${#UPDATED[@]} -eq 0 ]]; then
    ok "All ${#UNIT_FILES[@]} units up to date and enabled."
else
    ok "Installed or updated ${#UPDATED[@]} of ${#UNIT_FILES[@]} units, all enabled: ${UPDATED[*]}"
fi

if [[ "${RESPONDER_MODE}" == "off" ]]; then
    systemctl disable --now nt-responder > /dev/null 2>&1 || true
    mark off "Responder off (RESPONDER_MODE=off): the answered addresses stay silent like the passive ones"
elif [[ -z "$(env_value R_IRREGULAR_ADDRS)$(env_value R_REGULAR_ADDRS)" ]]; then
    systemctl disable --now nt-responder > /dev/null 2>&1 || true
    mark off "Responder not enabled: no answered addresses (R_IRREGULAR_ADDRS / R_REGULAR_ADDRS are empty)"
elif [[ ${RESPONDER_READY} -eq 0 ]]; then
    systemctl disable --now nt-responder > /dev/null 2>&1 || true
    mark todo "Responder not enabled: its build failed"
    todo "Fix the responder build (compiler output in ${LOG}) and re-run setup.sh"
else
    quiet systemctl enable nt-responder
    if [[ "${RESPONDER_MODE}" == "dry-run" ]]; then
        mark ok "Responder enabled in dry-run: decides and logs, sends nothing (RESPONDER_MODE=live in ${ENV_FILE} to answer)"
    else
        mark ok "Responder enabled, LIVE: answers, at most $(env_value RESPONDER_MAX_PPS) packets/s"
    fi
fi

newest_file() {
    find "$@" \( -path "${RESPONDER_SRC}/build" -o -name .git \) -prune -o -type f ! -name '*.md' -printf '%T@\n' \
        | sort -n | tail -1 | cut -d. -f1
}
CODE_RESPONDER=$(newest_file "${RESPONDER_SRC}")
CODE_OTHERS=$(newest_file "${PROJECT_ROOT}" -path "${RESPONDER_SRC}" -prune -o)
STALE=()
for unit in nt-file-detector nt-capture nt-responder; do
    systemctl is-active --quiet "${unit}" || continue
    STARTED=$(date -d "$(systemctl show -p ActiveEnterTimestamp --value "${unit}")" +%s 2>/dev/null || echo 0)
    CODE=${CODE_OTHERS}
    [[ "${unit}" != nt-responder ]] || CODE=${CODE_RESPONDER}
    CHANGED=$(stat -c %Y "/etc/systemd/system/${unit}.service" "${ENV_FILE}" | sort -n | tail -1)
    (( CHANGED > CODE )) || CHANGED=${CODE}
    if (( CHANGED > STARTED )); then
        STALE+=("${unit}")
    fi
done
if [[ ${#STALE[@]} -gt 0 ]]; then
    info "Running on older files than the current ones: ${STALE[*]}"
    todo "Restart them, so they use the current files: sudo systemctl restart ${STALE[*]}"
fi

# --11. Registration and tunnel------------------------------------------------
step "Registration and tunnel" "Registers this node on the processing node and opens the WireGuard tunnel to it"
REMOTE_HOST=$(env_value REMOTE_HOST)
REMOTE_PORT=$(env_value REMOTE_PORT)
REMOTE_PORT="${REMOTE_PORT:-8500}"
KNOWN_HOSTS="${SSH_DIR}/known_hosts"
TUNNEL_LINE='^nt-tunnel addr=([0-9.]+) server=([0-9.]+) key=([A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=) port=([0-9]{1,5}) wrapper=(tcp|none)$'
WG_REMOTE_ADDR=""

if ! is_valid_ip "${REMOTE_HOST}"; then
    warn "REMOTE_HOST is not set in ${ENV_FILE}: registration and tunnel skipped."
    mark todo "Registration: REMOTE_HOST (the processing node) is not set"
    todo "Set REMOTE_HOST=<processing node IPv4> in ${ENV_FILE} and re-run setup.sh"
else
    NODE_IP=$(curl -4 -fsS --max-time 5 https://ifconfig.me 2>/dev/null || true)
    is_valid_ip "${NODE_IP}" || { warn "Could not detect this node's public IPv4: replace <NODE_IP> in the command below."; NODE_IP="<NODE_IP>"; }

    NETS=$(env_value DARKNET_NETS)
    [[ -n "${NETS}" ]] || warn "DARKNET_NETS is empty: replace <DARKNET_NETS> in the command below (comma separated)."
    REGISTER_CMD="sudo ./scripts/add-sensor.sh ${NODE_IP} \"${NETS:-<DARKNET_NETS>}\" \"$(cat "${SSH_DIR}/id_ed25519.pub")\" \"${WG_PUBKEY}\""

    if [[ -z "$(env_value WG_ADDR)" || -z "$(env_value WG_REMOTE_ADDR)" || -z "$(env_value WG_REMOTE_PUBKEY)" ]]; then
        action "Register this node on the PROCESSING node (${REMOTE_HOST}):" \
               "  1. There, in the repository of the processing node, run the command printed below the box." \
               "  2. It prints one line that starts with 'nt-tunnel'. Paste that line here." \
               "  Or type 's' to skip and re-run setup.sh later."
        echo ""
        echo "${REGISTER_CMD}"
        echo ""
        while true; do
            read -r -p "nt-tunnel line (or 's'): " LINE
            LINE=$(sed -e 's/\r//g' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' <<< "${LINE}")
            [[ "${LINE}" == "s" ]] && break
            if [[ "${LINE}" =~ ${TUNNEL_LINE} ]]; then
                T_ADDR="${BASH_REMATCH[1]}"; T_SERVER="${BASH_REMATCH[2]}"; T_KEY="${BASH_REMATCH[3]}"
                T_PORT="${BASH_REMATCH[4]}"; T_WRAPPER="${BASH_REMATCH[5]}"
                if is_valid_ip "${T_ADDR}" && is_valid_ip "${T_SERVER}"; then
                    set_env WG_ADDR "${T_ADDR}"
                    set_env WG_REMOTE_ADDR "${T_SERVER}"
                    set_env WG_REMOTE_PUBKEY "${T_KEY}"
                    set_env WG_PORT "${T_PORT}"
                    set_env WG_WRAPPER "${T_WRAPPER}"
                    ok "Tunnel settings written to ${ENV_FILE}"
                    break
                fi
            fi
            err "That is not the 'nt-tunnel addr=... server=... key=... port=... wrapper=...' line - try again."
        done
    else
        ok "Registered on the processing node (tunnel address $(env_value WG_ADDR))."
        info "Only if this node's public address or keys changed, run there again: ${REGISTER_CMD}"
    fi

    WG_ADDR=$(env_value WG_ADDR)
    WG_REMOTE_ADDR=$(env_value WG_REMOTE_ADDR)
    WG_REMOTE_PUBKEY=$(env_value WG_REMOTE_PUBKEY)
    WG_PORT=$(env_value WG_PORT)
    WG_WRAPPER=$(env_value WG_WRAPPER)
    if [[ -n "${WG_ADDR}" && -n "${WG_REMOTE_ADDR}" && -n "${WG_REMOTE_PUBKEY}" ]]; then
        if [[ ! "${WG_WRAPPER}" =~ ^(tcp|none)$ || ! "${WG_PORT}" =~ ^[0-9]+$ ]]; then
            err "WG_WRAPPER must be tcp or none and WG_PORT a port number (${ENV_FILE})."
            exit 1
        fi

        # The wrapper: WireGuard sends to the local wstunnel client, which carries it over TCP
        if [[ "${WG_WRAPPER}" == "tcp" ]]; then
            install_wstunnel
            install -m 644 "${PROJECT_ROOT}/transfer/nt-wstunnel.service" /etc/systemd/system/nt-wstunnel.service
            quiet systemctl daemon-reload
            quiet systemctl enable nt-wstunnel
            systemctl restart nt-wstunnel
            ENDPOINT="${WG_WRAPPER_LISTEN}"
            ok "wstunnel client up: WireGuard goes over TCP to ${REMOTE_HOST}:${WG_PORT}"
        else
            if [[ -f /etc/systemd/system/nt-wstunnel.service ]]; then
                systemctl disable --now nt-wstunnel > /dev/null 2>&1 || true
                rm -f /etc/systemd/system/nt-wstunnel.service
                quiet systemctl daemon-reload
            fi
            ENDPOINT="${REMOTE_HOST}:${WG_PORT}"
        fi

        (umask 077 && cat > "${WG_CONF}" <<EOF
# Written by setup.sh from the WG_* settings in ${ENV_FILE}: change those and re-run setup.sh
[Interface]
Address = ${WG_ADDR}/32
MTU = ${WG_MTU}
PostUp = wg set %i private-key ${WG_KEY}

[Peer]
PublicKey = ${WG_REMOTE_PUBKEY}
AllowedIPs = ${WG_REMOTE_ADDR}/32
Endpoint = ${ENDPOINT}
PersistentKeepalive = 25
EOF
        )
        quiet systemctl enable "wg-quick@${WG_IF}"
        systemctl restart "wg-quick@${WG_IF}"
        info "Waiting for the tunnel to the processing node (up to 30 s)..."
        HANDSHAKE=0
        for _ in $(seq 1 30); do
            HANDSHAKE=$(wg show "${WG_IF}" latest-handshakes 2>/dev/null | awk '{print $2; exit}') || true
            [[ "${HANDSHAKE:-0}" -gt 0 ]] && break
            sleep 1
        done
        if [[ "${HANDSHAKE:-0}" -gt 0 ]]; then
            ok "Tunnel up: ${WG_ADDR} <-> ${WG_REMOTE_ADDR} (wrapper: ${WG_WRAPPER})"
            mark ok "Registered; tunnel up: ${WG_ADDR} <-> ${WG_REMOTE_ADDR}"
        else
            warn "No answer through the tunnel yet."
            mark todo "Tunnel: no answer from the processing node"
            todo "Check that this node is registered there with this WireGuard key and that WG_WRAPPER matches the processing node's (journalctl -u nt-wstunnel; wg show ${WG_IF}), then re-run setup.sh"
        fi

        # Pin the processing node's host key, as seen through the tunnel
        if ssh-keygen -F "[${WG_REMOTE_ADDR}]:${REMOTE_PORT}" -f "${KNOWN_HOSTS}" &>/dev/null; then
            ok "Processing node's SSH host key already pinned."
            mark ok "Processing node's SSH host key pinned"
        else
            HOST_KEY=$(ssh-keyscan -T 10 -p "${REMOTE_PORT}" -t ed25519 "${WG_REMOTE_ADDR}" 2>/dev/null || true)
            if [[ -z "${HOST_KEY}" ]]; then
                warn "No answer from ${WG_REMOTE_ADDR}:${REMOTE_PORT} through the tunnel: host key not pinned."
                mark todo "Processing node's SSH host key: not pinned"
                todo "Re-run setup.sh once the tunnel is up, to pin the processing node's SSH host key"
            else
                action "Check the SSH host key the processing node offers, before this node trusts it:" \
                       "  offered here:  $(ssh-keygen -lf /dev/stdin <<< "${HOST_KEY}")" \
                       "  On the processing node run:  sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub" \
                       "  (its setup.sh also prints it at the end). The two SHA256:... values must be the same."
                read -r -p "Are they the same? [y/N] " ANSWER
                if [[ "${ANSWER}" =~ ^[Yy]$ ]]; then
                    echo "${HOST_KEY}" >> "${KNOWN_HOSTS}"
                    chown "${NT_USER}:${NT_GROUP}" "${KNOWN_HOSTS}"
                    chmod 644 "${KNOWN_HOSTS}"
                    ok "Host key pinned in ${KNOWN_HOSTS}"
                    mark ok "Processing node's SSH host key pinned"
                else
                    err "Host key NOT pinned - fingerprint differs."
                    mark todo "Processing node's SSH host key: NOT pinned (fingerprints differ)"
                    todo "Find out why the host key fingerprints differ, then re-run setup.sh"
                fi
            fi
        fi
    else
        warn "Registration skipped: the tunnel is not configured."
        mark todo "Registration: skipped"
        todo "Register this node: on the processing node, in its repository, run the command below; then re-run setup.sh and paste the 'nt-tunnel' line it prints:\n      ${REGISTER_CMD}"
    fi
fi

# --12. Firewall---------------------------------------------------------------
step "Firewall" "Incoming: only SSH on the management address, and the metrics only through the tunnel"
if ! is_valid_ip "${REMOTE_HOST}"; then
    warn "Skipped until REMOTE_HOST is set."
    mark todo "Firewall: not enabled yet (waits for REMOTE_HOST)"
elif [[ -z "${SSH_PORTS}" ]]; then
    warn "Could not find the port sshd listens on: not enabling the firewall."
    mark todo "Firewall: not enabled (sshd port not found)"
    todo "Check that sshd runs (ss -ltnp) and re-run setup.sh"
else
    ufw logging off > /dev/null   # scans of the darknet would flood the log
    ufw default deny incoming > /dev/null
    ufw default allow outgoing > /dev/null
    # No ping replies: passive addresses must not look alive (ufw lets pings through and has its own sysctl file)
    # TODO figure out whether this is what we really want (also if it wont damage our cause)
    sed -i '/^net\/ipv4\/icmp_echo_ignore_all=/d' /etc/ufw/sysctl.conf
    echo "net/ipv4/icmp_echo_ignore_all=1" >> /etc/ufw/sysctl.conf
    sysctl -q -w net.ipv4.icmp_echo_ignore_all=1
    for port in ${SSH_PORTS}; do
        if [[ -n "${MGMT_ADDR}" ]]; then
            ufw allow proto tcp to "${MGMT_ADDR}" port "${port}" comment "nt-ssh" > /dev/null
        else
            ufw allow "${port}/tcp" comment "nt-ssh" > /dev/null
        fi
    done
    if [[ -n "${WG_REMOTE_ADDR}" ]]; then
        # node-exporter: scraped by the processing node through the tunnel only
        ufw allow in on "${WG_IF}" proto tcp from "${WG_REMOTE_ADDR}" to any port 9100 comment "nt-prometheus" > /dev/null
    fi

    # Not "ufw status | grep -q": with pipefail, grep stopping early can make an active firewall look inactive
    if [[ "$(ufw status 2>/dev/null)" == "Status: active"* ]]; then
        ok "Firewall already active - rules updated."
        mark ok "Firewall active (ssh port(s): ${SSH_PORTS//$'\n'/ })"
    else
        systemd-run --quiet --unit=nt-ufw-rollback /bin/sh -c 'sleep 300; /usr/sbin/ufw disable'
        ufw --force enable > /dev/null
        action "The firewall is now ON (ssh port(s): ${SSH_PORTS//$'\n'/ }). It turns itself OFF again in 5 minutes unless you confirm." \
               "  1. Open a NEW ssh session to this node now. Keep this one open." \
               "  2. If you can log in, answer y. If not, answer n: the firewall goes off right away."
        read -r -p "Does the new session work? [y/N] " ANSWER
        systemctl stop nt-ufw-rollback 2>/dev/null || true
        if [[ "${ANSWER}" =~ ^[Yy]$ && "$(ufw status 2>/dev/null)" == "Status: active"* ]]; then
            ok "Firewall confirmed."
            mark ok "Firewall active (ssh port(s): ${SSH_PORTS//$'\n'/ })"
        elif [[ "${ANSWER}" =~ ^[Yy]$ ]]; then
            err "The 5 minutes had already passed and the firewall disabled itself."
            mark todo "Firewall: off (not confirmed in time)"
            todo "Re-run setup.sh and confirm the firewall within 5 minutes"
        else
            ufw disable > /dev/null
            err "Firewall disabled again."
            mark todo "Firewall: off (the new ssh session did not work)"
            todo "Check the ssh port and MGMT_ADDR in ${ENV_FILE}, then re-run setup.sh"
        fi
    fi
fi

# --Summary--------------------------------------------------------------------
echo ""
echo -e "\033[1m── Summary ──\033[0m"
for entry in "${DONE[@]}"; do
    case "${entry%%|*}" in
        ok)   echo -e "  \033[1;32m✓\033[0m ${entry#*|}" ;;
        todo) echo -e "  \033[1;31m✗\033[0m ${entry#*|}" ;;
        *)    echo -e "  \033[2m–\033[0m ${entry#*|}" ;;
    esac
done

if [[ ${ENV_CREATED} -eq 1 ]]; then
    AVAIL_GB=$(( $(df -k "${DATA_DIR}" | awk 'NR==2 {print $4}') / 1024 / 1024 ))
    todo "Optional: RING_BUFFER_SIZE in ${ENV_FILE} keeps at most $(env_value RING_BUFFER_SIZE) PCAPs (one per hour); if the transfer stops, the oldest are deleted untransferred. Raise it if the disk allows (${AVAIL_GB} GB free)."
fi
if [[ ${REBOOT_NEEDED} -eq 1 ]]; then
    todo "\033[1mReboot\033[0m: the kernel's CPU isolation changes only then (sudo reboot)"
fi
todo "Start and check everything: sudo ${SCRIPT_DIR}/start.sh"

echo ""
echo -e "\033[1m── Next steps ──\033[0m"
N=0
for line in "${NEXT[@]}"; do
    N=$(( N + 1 ))
    echo -e "  ${N}. ${line}"
done
echo ""
