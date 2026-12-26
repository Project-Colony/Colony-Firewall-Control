#!/usr/bin/env bash
# Armed end-to-end test: real NFQUEUE verdicts, not --dry-run.
#
# Everything filtered lives in a throwaway network namespace, so the host's
# own traffic (the CI runner's connection to GitHub, an SSH session) never
# meets the fail-closed table. Two namespaces joined by a veth pair:
#   FW   the shipped nftables files, colony-firewalld, curl, two HTTP servers
#   SRV  three HTTP servers and curl, no filtering
# Needs sudo (passwordless on GitHub runners). Never runs nft outside FW.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DAEMON="${ROOT}/target/debug/colony-firewalld"
CFC="${ROOT}/target/debug/cfc"
FW="cfc-e2e-fw-$$"
SRV="cfc-e2e-srv-$$"
SRV_IP=10.200.0.2
ALLOW_PORT=8080      # allow rule
DENY_PORT=8081       # deny rule
UNMATCHED_PORT=8082  # no rule: balanced profile, nobody subscribed -> Deny
LO_PORT=8083         # 127.0.0.1 inside FW, last step only
FW_IP=10.200.0.1
OPEN_PORT=8090       # served in FW, inbound allow rule that stays
CLOSED_PORT=8091     # served in FW, inbound allow rule that is removed
SSH_PORT=2222        # served in FW by a program called sshd, no rule
INBOUND_QUEUE=3324
STATE=/var/lib/colony-firewall
W="$(mktemp -d "${RUNNER_TEMP:-/tmp}/cfc-e2e.XXXXXX")"
SOCK="${W}/cfc.sock"

fail() { echo "FAIL: $*" >&2; exit 1; }
say() { printf '\n=== %s ===\n' "$*"; }
in_fw() { sudo ip netns exec "${FW}" "$@"; }
in_srv() { sudo ip netns exec "${SRV}" "$@"; }
cfc() { sudo "${CFC}" --socket "${SOCK}" "$@"; }
table_loaded() { in_fw nft list table inet colony_firewall >/dev/null; }
# Kernel truth, not a log line: is anything bound to NFQUEUE 0 in FW?
queue_bound() {
    in_fw awk '$1 == 0 { b = 1 } END { exit !b }' \
        /proc/net/netfilter/nfnetlink_queue 2>/dev/null
}
# The queues that a chain of the inbound table sends to: "[0]".
inbound_queues() {
    in_fw nft -j list chain inet colony_firewall_inbound "$1" 2>/dev/null \
        | jq -c '[.. | objects | .queue? // empty | .num] | unique'
}
# The TCP ports the kernel lets in by itself when nobody answers: "[8090]".
open_ports() {
    in_fw nft -j list set inet colony_firewall_inbound open \
        | jq -c '[.nftables[].set?.elem? // [] | .[].concat[1]] | sort'
}
# Waits until the chain sends to that queue alone and those ports are open.
expect_inbound() {
    local queues ports
    for _ in $(seq 1 50); do
        queues="$(inbound_queues "$1" || true)"
        ports="$(open_ports || true)"
        [[ "${queues}" == "[$2]" && "${ports}" == "$3" ]] && return 0
        sleep 0.2
    done
    fail "chain $1 queues to ${queues}, open ports ${ports}; expected [$2] and $3"
}
# curl from SRV into FW. Prints the HTTP code, or curl's exit status.
knock() {
    local code
    if code="$(in_srv curl -sS --noproxy '*' -o /dev/null -w '%{http_code}' \
        --connect-timeout 3 --max-time 6 "http://${FW_IP}:$1/" 2>/dev/null)"; then
        echo "${code}"
    else
        echo "$?"
    fi
}
expect_knock() {
    local got
    got="$(knock "$1")"
    [[ "${got}" == "$2" ]] || fail "port $1 from outside: got ${got}, expected $2"
}

# curl from inside FW as the unprivileged runner user. Prints the HTTP code
# and returns curl's exit status.
probe() {
    in_fw setpriv --reuid="$(id -u)" --regid="$(id -g)" --clear-groups \
        curl -sS --noproxy '*' -o /dev/null -w '%{http_code}' \
        --connect-timeout 3 --max-time 6 "http://${SRV_IP}:$1/"
}
expect_200() {
    local code
    code="$(probe "$1")" || fail "port $1: curl failed, expected HTTP 200"
    [[ "${code}" == 200 ]] || fail "port $1: got HTTP ${code}, expected 200"
}
# 28 = connect timeout: the SYN vanished. 7 (refused) would mean an RST came
# back, i.e. something answered instead of dropping.
expect_drop() {
    local rc=0
    probe "$1" >/dev/null 2>&1 || rc=$?
    [[ "${rc}" -eq 28 ]] || fail "port $1: curl exit ${rc}, expected 28 (silently dropped)"
}

start_daemon() {
    # The inner sh writes its own PID and then execs the daemon, so the file
    # names the daemon itself (pkill -x cannot: comm is cut to 15 characters).
    # Its state goes to ${W}: the mount is seen in this `ip netns exec` alone,
    # and the file for the next boot of the host is not the daemon's to write.
    # The mount also hides the file of a first installation. With it this daemon
    # would tell the systemd of the host to filter incoming connections, and cut
    # the runner off. It only does that when systemd has started it, besides.
    # shellcheck disable=SC2016 # $$, $0 and $@ belong to the inner sh
    in_fw sh -c 'mount --bind "$1" "$2" && shift 2 && echo $$ >"$0" && exec "$@"' \
        "${W}/daemon.pid" "${W}/state" "${STATE}" \
        "${DAEMON}" --debug --config "${W}/daemon.toml" --socket "${SOCK}" \
        >"${W}/$1.log" 2>&1 &
    DAEMON_JOB=$!
    for _ in $(seq 1 150); do
        queue_bound && cfc status >/dev/null 2>&1 && return 0
        sleep 0.2
    done
    fail "daemon did not bind NFQUEUE 0 and its socket within 30s"
}
stop_daemon() {
    local pid
    pid="$(sudo cat "${W}/daemon.pid")"
    sudo kill -"$1" "${pid}"
    for _ in $(seq 1 100); do
        sudo kill -0 "${pid}" 2>/dev/null || break
        sleep 0.2
    done
    if sudo kill -0 "${pid}" 2>/dev/null; then fail "daemon survived SIG$1 for 20s"; fi
    wait "${DAEMON_JOB}" 2>/dev/null || true
    sudo rm -f "${W}/daemon.pid"
}

cleanup() {
    local rc=$?
    if sudo test -s "${W}/daemon.pid"; then
        sudo kill -KILL "$(sudo cat "${W}/daemon.pid")" 2>/dev/null || true
    fi
    for ns in "${SRV}" "${FW}"; do
        sudo ip netns pids "${ns}" 2>/dev/null | xargs -r sudo kill 2>/dev/null || true
    done
    sudo ip netns del "${FW}" 2>/dev/null || true
    sudo ip netns del "${SRV}" 2>/dev/null || true
    [[ -z "${STATE_IS_OURS:-}" ]] || sudo rmdir "${STATE}" 2>/dev/null || true
    if [[ "${rc}" -ne 0 ]]; then
        for f in "${W}"/*.log; do
            [[ -e "${f}" ]] || continue
            echo "--- ${f} (last 200 lines)"
            tail -n 200 "${f}"
        done
    fi
    sudo rm -rf "${W}"
}
trap cleanup EXIT

sudo -v
command -v jq >/dev/null || fail "jq is required"

say "Building colony-firewalld (no eBPF) and cfc"
cargo build --locked -p cfc-daemon -p cfc --no-default-features

say "Namespaces, veth pair, HTTP servers"
sudo modprobe -a nfnetlink_queue nft_queue
sudo ip netns add "${FW}"
sudo ip netns add "${SRV}"
sudo ip link add fw0 netns "${FW}" type veth peer name srv0 netns "${SRV}"
in_fw ip addr add 10.200.0.1/24 dev fw0
in_fw ip link set fw0 up
in_srv ip addr add "${SRV_IP}/24" dev srv0
in_srv ip link set srv0 up
# FW's lo stays down on purpose while a daemon runs: no loopback flows (the
# daemon's own reverse DNS to a 127.0.0.53 stub fails fast instead of being
# queued). The last step brings it up, after the final daemon is gone.
mkdir "${W}/www" "${W}/state"
# Only somewhere to mount ${W}/state.
if [[ ! -d "${STATE}" ]]; then
    sudo mkdir "${STATE}"
    STATE_IS_OURS=1
fi
for p in "${ALLOW_PORT}" "${DENY_PORT}" "${UNMATCHED_PORT}"; do
    in_srv python3 -m http.server "${p}" --bind "${SRV_IP}" \
        --directory "${W}/www" >"${W}/http-${p}.log" 2>&1 &
done

say "Control: every port answers before the firewall exists"
for p in "${ALLOW_PORT}" "${DENY_PORT}" "${UNMATCHED_PORT}"; do
    for _ in $(seq 1 50); do
        [[ "$(probe "${p}" 2>/dev/null)" == 200 ]] && break
        sleep 0.2
    done
    expect_200 "${p}"
done

say "Load the shipped snippet in FW (as README: nft -f from a checkout)"
in_fw nft -f "${ROOT}/packaging/systemd/nftables-snippet.conf"
table_loaded || fail "table inet colony_firewall not loaded in ${FW}"
queue_bound && fail "something is already bound to NFQUEUE 0"

say "Fail-closed before the daemon ever started"
expect_drop "${ALLOW_PORT}"

say "IPv6 neighbour discovery passes the fail-closed chain"
in_fw ip -6 addr add fd00:200::1/64 dev fw0 nodad
in_srv ip -6 addr add fd00:200::2/64 dev srv0 nodad
# SRV's echo request is inbound to FW and FW's reply is established, so only
# FW's Neighbour Advertisement, which conntrack leaves untracked, meets the
# output chain's policy here.
in_srv ping -6 -c 1 -W 3 fd00:200::1 >/dev/null \
    || fail "IPv6 ping into FW failed; its neighbour advertisement was dropped"

cat >"${W}/daemon.toml" <<TOML
profile = "balanced"
[storage]
path = "${W}/rules.db"
TOML

say "Daemon up, rules in"
start_daemon daemon-1
cfc rules add --name e2e-allow --action allow --protocol tcp \
    --dst-net "${SRV_IP}/32" --dst-port "${ALLOW_PORT}"
DENY_ID="$(cfc --json rules add --name e2e-deny --action deny --protocol tcp \
    --dst-net "${SRV_IP}/32" --dst-port "${DENY_PORT}" | jq -r .id)"
[[ -n "${DENY_ID}" && "${DENY_ID}" != null ]] || fail "rules add --json returned no id"

say "Verdicts"
expect_200 "${ALLOW_PORT}"
expect_drop "${DENY_PORT}"
expect_drop "${UNMATCHED_PORT}"

say "Audit trail names the deciding rule"
DENIES="$(cfc --json log --action deny --limit 200)"
echo "${DENIES}" | jq -c --argjson p "${DENY_PORT}" '[.[] | select(.dst_port == $p)][:3][]'
echo "${DENIES}" | jq -e --arg id "${DENY_ID}" --argjson p "${DENY_PORT}" \
    'any(.[]; .dst_port == $p and .rule_id == $id)' >/dev/null \
    || fail "no deny event on port ${DENY_PORT} attributed to rule ${DENY_ID}"
echo "${DENIES}" | jq -e --argjson p "${UNMATCHED_PORT}" \
    'any(.[]; .dst_port == $p and .rule_id == null)' >/dev/null \
    || fail "no default-deny event on port ${UNMATCHED_PORT}"

say "SIGTERM: clean stop keeps the table, new flows drop"
stop_daemon TERM
table_loaded || fail "a clean daemon stop removed the table"
queue_bound && fail "NFQUEUE 0 still bound after the daemon exited"
expect_drop "${ALLOW_PORT}"

say "Restart: rules persisted"
start_daemon daemon-2
expect_200 "${ALLOW_PORT}"
expect_drop "${DENY_PORT}"

say "SIGKILL: crash keeps the table, new flows drop"
stop_daemon KILL
table_loaded || fail "table gone after SIGKILL"
queue_bound && fail "NFQUEUE 0 still bound after SIGKILL"
expect_drop "${ALLOW_PORT}"

say "Inbound: what the daemon writes over the shipped file"
for p in "${OPEN_PORT}" "${CLOSED_PORT}"; do
    in_fw python3 -m http.server "${p}" --bind "${FW_IP}" \
        --directory "${W}/www" >"${W}/http-${p}.log" 2>&1 &
done
for p in "${OPEN_PORT}" "${CLOSED_PORT}"; do
    for _ in $(seq 1 50); do
        [[ "$(knock "${p}")" == 200 ]] && break
        sleep 0.2
    done
    expect_knock "${p}" 200
done
in_fw nft -f "${ROOT}/packaging/systemd/nftables-inbound.conf"
expect_knock "${OPEN_PORT}" 28
start_daemon daemon-3
cfc rules add --name e2e-in-open --action allow --direction in --protocol tcp \
    --dst-port "${OPEN_PORT}"
CLOSED_ID="$(cfc --json rules add --name e2e-in-closed --action allow --direction in \
    --protocol tcp --dst-port "${CLOSED_PORT}" | jq -r .id)"
# The chain `ask` is in the long text only: a kernel or an nft that refuses it
# leaves the daemon with the short one.
expect_inbound judge "${INBOUND_QUEUE}" "[${OPEN_PORT},${CLOSED_PORT}]"
expect_inbound ask "${INBOUND_QUEUE}" "[${OPEN_PORT},${CLOSED_PORT}]"
expect_knock "${OPEN_PORT}" 200
expect_knock "${CLOSED_PORT}" 200

say "Inbound: a second text takes the port of a removed rule out"
cfc rules remove "${CLOSED_ID}"
expect_inbound ask "${INBOUND_QUEUE}" "[${OPEN_PORT}]"
expect_knock "${OPEN_PORT}" 200
expect_knock "${CLOSED_PORT}" 28

say "Inbound: a clean stop leaves the ports a rule opens by number"
stop_daemon TERM
expect_inbound judge 0 "[${OPEN_PORT}]"
expect_knock "${OPEN_PORT}" 200
expect_knock "${CLOSED_PORT}" 28

say "Inbound: so does the next boot, when the daemon does not start"
in_fw nft delete table inet colony_firewall_inbound
in_fw nft -f "${ROOT}/packaging/systemd/nftables-inbound.conf"
expect_knock "${OPEN_PORT}" 28
in_fw nft -f "${W}/state/inbound-open.nft"
expect_inbound judge 0 "[${OPEN_PORT}]"
expect_knock "${OPEN_PORT}" 200
expect_knock "${CLOSED_PORT}" 28

say "Inbound: the guard of the unit sees who is connected over SSH"
# Python under the name of an SSH server is one that nobody vouches for, and
# whoever is connected to it still counts. The script runs as shipped, with the
# daemon of this checkout.
sudo install -m 0755 "$(readlink -f "$(command -v python3)")" "${W}/sshd"
in_fw "${W}/sshd" -m http.server "${SSH_PORT}" --bind "${FW_IP}" \
    --directory "${W}/www" >"${W}/http-${SSH_PORT}.log" 2>&1 &
sed "s|/usr/bin/colony-firewalld|${DAEMON}|" "${ROOT}/scripts/inbound-lockout-guard.sh" \
    >"${W}/guard.sh"
# Prints the exit code of the script. What it says goes to a file.
guard() {
    local rc=0
    in_fw env CFC_CONFIG="${W}/daemon.toml" sh "${W}/guard.sh" 2>"${W}/guard.log" || rc=$?
    echo "${rc}"
}
in_fw nft delete table inet colony_firewall_inbound
[[ "$(guard)" == 0 ]] || fail "the guard refuses while nobody is connected"
[[ ! -s "${W}/guard.log" ]] || fail "the guard has something to say while nobody is connected"
in_srv python3 -c '
import socket, sys, time
while True:
    try:
        session = socket.create_connection((sys.argv[1], int(sys.argv[2])))
        break
    except OSError:
        time.sleep(0.2)
time.sleep(600)
' "${FW_IP}" "${SSH_PORT}" &
for _ in $(seq 1 50); do
    [[ -n "$(in_fw ss -Hnt state established "sport = :${SSH_PORT}")" ]] && break
    sleep 0.2
done
[[ "$(guard)" == 1 ]] || fail "the guard lets a table load that shuts an SSH session out"
grep -q "1 on port ${SSH_PORT}" "${W}/guard.log" || fail "the guard does not name the session"

say "No daemon: a new loopback flow still passes (bypass on lo only)"
in_fw ip link set lo up
in_fw python3 -m http.server "${LO_PORT}" --bind 127.0.0.1 \
    --directory "${W}/www" >"${W}/http-lo.log" 2>&1 &
for _ in $(seq 1 50); do
    [[ -n "$(in_fw ss -Hltn "sport = :${LO_PORT}")" ]] && break
    sleep 0.2
done
in_fw curl -sS --noproxy '*' -o /dev/null --connect-timeout 3 --max-time 6 \
    "http://127.0.0.1:${LO_PORT}/" \
    || fail "new loopback flow failed with no daemon; the lo bypass rule should accept it"

say "Armed e2e passed"
