#!/bin/sh
# Refuse to load the inbound chain if doing so would strand the session that
# enabled it.
#
# The failure this prevents is specific, and permanent when it lands. You
# enable inbound filtering over SSH; the chain loads; your session survives,
# because `ct state established accept` covers it. Then the daemon
# restarts, or the box reboots, and the next SSH connection is a NEW inbound
# flow with no rule to admit it. The machine is now unreachable and the fix
# needs the console you do not have.
#
# That deferral is the whole reason for a pre-flight check: "did I just lose my
# shell" cannot detect it.
#
# WHAT THIS CHECKS, AND WHAT IT DOES NOT
#
# Conservative and deliberately dumb: for every established inbound connection
# on a port this host listens on, is there an enabled inbound Allow rule that
# could plausibly admit it - one scoped to that port, or to no port at all?
# A rule that names a program or a user does not count: it opens that program,
# and nothing here says that the session belongs to it. The check does not
# evaluate precedence or source networks. A rule that exists but would not
# actually match still satisfies it.
#
# So it is a seatbelt, not a proof. It catches "you forgot entirely", which is
# the way people actually get locked out. It will not catch "your rule has the
# wrong source network".
#
# Exits non-zero (blocking ExecStartPre) when it finds nothing that could admit
# a live session. CFC_INBOUND_FORCE=1 overrides.
set -eu

if [ "${CFC_INBOUND_FORCE:-0}" = "1" ]; then
    echo "inbound-lockout-guard: CFC_INBOUND_FORCE=1 set, skipping the check" >&2
    exit 0
fi

# No ss, no check. Failing *open* here is deliberate: this guard is a safety
# net, not a security boundary, and a missing tool must not make the unit
# permanently unstartable on a machine that is sitting in front of its user.
command -v ss >/dev/null 2>&1 || {
    echo "inbound-lockout-guard: ss(8) not found; skipping the lockout check" >&2
    exit 0
}
command -v python3 >/dev/null 2>&1 || {
    echo "inbound-lockout-guard: python3 not found; skipping the lockout check" >&2
    exit 0
}

listening="$(ss -Hltn 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -un || true)"
[ -n "$listening" ] || exit 0

established="$(ss -Htn state established 2>/dev/null | awk '{print $3" "$4}' || true)"
[ -n "$established" ] || exit 0

LISTENING="$listening" ESTABLISHED="$established" python3 - <<'PY'
import json, os, sqlite3, sys
from pathlib import Path

def refuse():
    # A failed start does not undo `enable --now`, and at boot this check
    # passes because no session exists yet.
    print("", file=sys.stderr)
    print("A failed start does not undo `systemctl enable`. If this unit is enabled,", file=sys.stderr)
    print("the next boot loads the inbound table before any session exists for this", file=sys.stderr)
    print("check to see, and from then on only an inbound Allow rule admits a new", file=sys.stderr)
    print("connection.", file=sys.stderr)
    print("Restarting NetworkManager or systemd-networkd also runs this check again", file=sys.stderr)
    print("and fails with it. Until this check passes, disable the unit:", file=sys.stderr)
    print("  systemctl disable colony-firewall-nft-inbound", file=sys.stderr)
    sys.exit(1)

listening = {l.strip() for l in os.environ["LISTENING"].split() if l.strip()}
inbound = []
for line in os.environ["ESTABLISHED"].splitlines():
    parts = line.split()
    if len(parts) != 2:
        continue
    local, peer = parts
    port = local.rsplit(":", 1)[-1]
    ip = peer.rsplit(":", 1)[0].strip("[]")
    if port in listening and not (ip.startswith("127.") or ip == "::1"):
        inbound.append((ip, port))
if not inbound:
    sys.exit(0)

# Read only: a first boot must neither create a database nor wait for IPC.
# Custom storage paths come from the same config as the installed daemon.
try:
    database = os.environ.get("CFC_RULES_DB")
    if not database:
        config = Path(os.environ.get("CFC_CONFIG", "/etc/colony-firewall/daemon.toml"))
        settings = {}
        if config.exists():
            import tomllib
            with config.open("rb") as source:
                settings = tomllib.load(source)
        database = settings.get("storage", {}).get("path", "/var/lib/colony-firewall/rules.db")
    with sqlite3.connect(Path(database).resolve().as_uri() + "?mode=ro", uri=True) as connection:
        # Not the `enabled` column: the daemon writes 0 there for a rule that
        # 0.11 cannot apply. The rule itself says whether it is enabled.
        rules = [json.loads(row[0]) for row in connection.execute("SELECT data FROM rules")]
except (ImportError, OSError, ValueError, sqlite3.Error) as error:
    print(f"inbound-lockout-guard: cannot read saved inbound rules: {error}", file=sys.stderr)
    refuse()

# Ports an enabled inbound Allow rule could admit. `None` means the rule names
# no port, so it could admit any of them.
admitted, any_port = set(), False
for r in rules:
    if not r.get("enabled", True):
        continue
    if str(r.get("action", "")).lower() != "allow":
        continue
    # Only rules that survive a restart can vouch for a persistent unit.
    # A `once` or `until-restart` allow admits the port today and is gone
    # at the next boot, when the fail-closed inbound table comes back
    # without it - approving on its word is a delayed lockout. Unknown
    # values fail the same safe way: the rule is not counted, and the
    # guard refuses rather than gambles.
    if str(r.get("duration", "")).lower() != "always":
        continue
    scope = r.get("scope") or {}
    if str(scope.get("direction", "")).lower() not in ("in", "inbound"):
        continue
    if any(scope.get(owner) is not None for owner in ("exe_path", "exe_sha256", "uid")):
        continue
    port = scope.get("dst_port")
    if port is None:
        any_port = True
    else:
        admitted.add(str(port))

at_risk = []
for pip, lport in inbound:
    if any_port or lport in admitted:
        continue
    at_risk.append(f"  {pip} -> port {lport}")

if at_risk:
    print("inbound-lockout-guard: REFUSING to load the inbound chain.", file=sys.stderr)
    print("", file=sys.stderr)
    print("These connections are established right now, and no inbound Allow rule", file=sys.stderr)
    print("opens their port (one that names a program or a user does not count):", file=sys.stderr)
    print("\n".join(sorted(set(at_risk))), file=sys.stderr)
    print("", file=sys.stderr)
    print("They survive today only because the chain accepts established flows.", file=sys.stderr)
    print("They die at the next daemon restart or reboot, and on a remote machine", file=sys.stderr)
    print("you would not get back in.", file=sys.stderr)
    print("", file=sys.stderr)
    print("Authorise them first, for example:", file=sys.stderr)
    print("  cfc rules add --direction in --action allow --protocol tcp \\", file=sys.stderr)
    print("      --dst-port 22 --src-net 192.168.1.0/24 --name ssh-inbound", file=sys.stderr)
    print("", file=sys.stderr)
    print("Or, with console access and on purpose:", file=sys.stderr)
    print("  systemctl set-environment CFC_INBOUND_FORCE=1", file=sys.stderr)
    refuse()
PY
