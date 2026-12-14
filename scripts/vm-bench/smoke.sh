#!/bin/bash
# Armed regression run, inside the throwaway VM `run.sh` boots (PLAN=smoke).
#
# Checks what unit tests cannot: the eBPF object through the real verifier,
# real NFQUEUE verdicts, Reject over loopback, a forged IPv6 source that must
# not make the daemon emit off-box refusals, the in-kernel refusal with and
# without a daemon, and the pins a daemon with the layer off must remove.
# Prints one `CHECK <name> expected=<x> got=<y> PASS|FAIL` line per check.
set -uo pipefail
SOCK=/run/colony-firewall/cfc.sock
CFG=/etc/colony-firewall/daemon.toml
LOG=/var/log/colony-firewall/daemon.log
SNIPPET=/etc/colony-firewall/nftables-snippet.conf
PIN=/sys/fs/bpf/colony-firewall
PY="$(readlink -f "$(command -v python3)")"
DPID=""
say() { echo "== $*"; }
res() { echo "CHECK $1 expected=$2 got=$3 $([ "$2" = "$3" ] && echo PASS || echo FAIL)"; }

cat > /tmp/probe.py <<'EOF'
import errno, socket, sys, time
mode = sys.argv[1]
def code(e):
    return {errno.ECONNREFUSED: "refused", errno.EPERM: "eperm", errno.EACCES: "eacces",
            errno.ETIMEDOUT: "timeout"}.get(e.errno, "errno%d" % e.errno)
if mode == "tcp":
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(2.5)
    try:
        s.connect((sys.argv[2], int(sys.argv[3]))); print("ok")
    except socket.timeout: print("timeout")
    except OSError as e: print(code(e))
elif mode == "udp6":
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.settimeout(2.5)
    s.connect(("fd99::2", 9999))
    try:
        for _ in range(3):
            s.send(b"x"); time.sleep(0.3)
        s.recv(16); print("answered")
    except socket.timeout: print("timeout")
    except OSError as e: print(code(e))
elif mode == "forge":
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, 78, 1)  # IPV6_FREEBIND
    s.bind(("2001:db8:ffff::5", 4000))
    for _ in range(5):
        s.sendto(b"S" * 1200, ("fd99::2", 9999)); time.sleep(0.2)
    print("sent")
EOF

write_cfg() {  # $1 ebpf mode
    cat > "$CFG" <<EOF
[default_policy]
no_ui_action = "Deny"
timeout_action = "Deny"
prompt_timeout_secs = 2
[storage]
path = "/var/lib/colony-firewall/rules.db"
[ipc]
require_group = false
[provenance]
enabled = false
[ebpf]
enabled = "$1"
object_path = "/cfc-ebpf.o"
EOF
}
start_daemon() {
    : > "$LOG"
    RUST_LOG=info /usr/bin/colony-firewalld --config "$CFG" --socket "$SOCK" >> "$LOG" 2>&1 &
    DPID=$!
    for _ in $(seq 1 150); do [ -S "$SOCK" ] && return 0; sleep 0.1; done
    say "!! socket never appeared"; tail -30 "$LOG"; return 1
}
RUN=0
stop_daemon() { [ -n "$DPID" ] && { kill "$DPID" 2>/dev/null; wait "$DPID" 2>/dev/null; }; DPID=""; rm -f "$SOCK"; RUN=$((RUN+1)); cp "$LOG" "/tmp/daemon-run$RUN.log"; }

say "network"
ip netns add srv
ip link add v0 type veth peer name v1
ip link set v1 netns srv
ip addr add 10.99.0.1/24 dev v0; ip -6 addr add fd99::1/64 dev v0 nodad; ip link set v0 up
ip netns exec srv ip addr add 10.99.0.2/24 dev v1
ip netns exec srv ip -6 addr add fd99::2/64 dev v1 nodad
ip netns exec srv ip link set v1 up; ip netns exec srv ip link set lo up
ip -6 route add default via fd99::2
ip netns exec srv nft -f - <<'EOF'
table inet watch {
    chain pre {
        type filter hook prerouting priority -300;
        ip6 daddr 2001:db8:ffff::/48 counter
    }
}
EOF
ip netns exec srv python3 - <<'EOF' &
import socket, threading
def serve(port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("10.99.0.2", port)); s.listen(64)
    while True:
        c, _ = s.accept(); c.close()
for p in (8080, 8081, 8082):
    threading.Thread(target=serve, args=(p,), daemon=True).start()
threading.Event().wait()
EOF
sleep 1
cp "$PY" /usr/bin/pydenied
res net-precheck ok "$($PY /tmp/probe.py tcp 10.99.0.2 8080)"

cat > /tmp/rules.json <<EOF
[
 {"id":"11111111-1111-4111-8111-111111111111","name":"allow-8080","enabled":true,"action":"allow","duration":"always","scope":{"exe_path":"$PY","dst_port":8080,"protocol":"tcp"}},
 {"id":"22222222-2222-4222-8222-222222222222","name":"deny-8081","enabled":true,"action":"deny","duration":"always","scope":{"exe_path":"$PY","dst_port":8081,"protocol":"tcp"}},
 {"id":"33333333-3333-4333-8333-333333333333","name":"reject-8082","enabled":true,"action":"reject","duration":"always","scope":{"exe_path":"$PY","dst_port":8082,"protocol":"tcp"}},
 {"id":"44444444-4444-4444-8444-444444444444","name":"reject-udp-9999","enabled":true,"action":"reject","duration":"always","scope":{"dst_port":9999,"protocol":"udp"}},
 {"id":"55555555-5555-4555-8555-555555555555","name":"deny-pydenied","enabled":true,"action":"deny","duration":"always","scope":{"exe_path":"/usr/bin/pydenied"}}
]
EOF

say "armed, eBPF on"
write_cfg on
start_daemon || { echo "CFC_FAIL start"; exit 1; }
nft -f "$SNIPPET" || echo "CHECK nft-load expected=ok got=failed FAIL"
cfc --socket "$SOCK" rules import --replace /tmp/rules.json || echo "CHECK rules-import expected=ok got=failed FAIL"
sleep 3
grep -oE "(enforcement|degrade|exec_tracking|exit_tracking|dns_capture|ring0)=[A-Za-z_-]+" "$LOG" | sort -u | sed 's/^/LAYER /'
cfc --socket "$SOCK" status --json | python3 -c 'import json,sys; d=json.load(sys.stdin); print("LAYER status", {k: d[k] for k in d if k in ("enforcing","ebpf","kernel_enforcement","enforcement")})'
ls "$PIN" 2>/dev/null | sed 's/^/PIN /'

res allow-tcp ok "$($PY /tmp/probe.py tcp 10.99.0.2 8080)"
res deny-tcp timeout "$($PY /tmp/probe.py tcp 10.99.0.2 8081)"
t0=$(date +%s%N); r="$($PY /tmp/probe.py tcp 10.99.0.2 8082)"; t1=$(date +%s%N)
res reject-tcp refused "$r"; echo "INFO reject-tcp took $(( (t1-t0)/1000000 )) ms"
res reject-udp6-legit refused "$($PY /tmp/probe.py udp6)"
$PY /tmp/probe.py forge >/dev/null; sleep 1
forged="$(ip netns exec srv nft list chain inet watch pre | grep -oE 'packets [0-9]+' | awk '{print $2}')"
res forged-source-refusals-on-wire 0 "${forged:-?}"
res kernel-deny-procwide eperm "$(/usr/bin/pydenied /tmp/probe.py tcp 10.99.0.2 8080)"

say "daemon killed, pins stay by design"
stop_daemon
res kernel-deny-daemon-dead eperm "$(/usr/bin/pydenied /tmp/probe.py tcp 10.99.0.2 8080)"
res fail-closed-daemon-dead timeout "$($PY /tmp/probe.py tcp 10.99.0.2 8080)"

say "restart with eBPF off: old pins must go (#12)"
write_cfg off
start_daemon || echo "CFC_FAIL restart"
sleep 3
res pins-removed-when-layer-off absent "$( [ -e "$PIN" ] && [ -n "$(ls -A "$PIN" 2>/dev/null)" ] && echo present || echo absent)"
res no-stale-kernel-deny timeout "$(/usr/bin/pydenied /tmp/probe.py tcp 10.99.0.2 8080)"
res allow-tcp-ebpf-off ok "$($PY /tmp/probe.py tcp 10.99.0.2 8080)"
grep -E "pin|stale|unpin|removed" "$LOG" | head -5 | sed 's/^/LOG /'
stop_daemon

say "daemon log problems"
for f in /tmp/daemon-run*.log; do grep -aE "panicked|ERROR" "$f" | head -10 | sed "s|^|LOGERR $(basename $f) |"; done
for f in /tmp/daemon-run*.log; do grep -aE "WARN" "$f" | head -8 | sed "s|^|LOGWARN $(basename $f) |"; done
