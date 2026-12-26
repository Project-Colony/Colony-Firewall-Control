#!/bin/sh
# Refuse to load the inbound rules if somebody who is connected over SSH could
# not come back.
#
# The failure this prevents is permanent when it lands. You switch the inbound
# filtering on over SSH, and your session survives, because the rules accept
# what is established. The next connection is a new one, with no rule to admit
# it. The machine is then out of reach, and the fix needs the console you do
# not have. "Did I just lose my shell" cannot detect it.
#
# `colony-firewalld --check-inbound` looks for that with the rules and the
# matching of the daemon itself, which does not have to run. It finds the SSH
# ports and the sessions open on them, a VPN that carries one included.
#
# colony-firewall-nft-inbound.service runs this first. When it fails, the unit
# fails, and at boot the network managers that require the unit do not start.
# So only one answer refuses: exit code 3, something would be lost. Everything
# else, a missing or a broken daemon included, lets the rules load.
#
# Before that, the unit runs it with the word `state`, as its ExecCondition=. A
# failure there skips the start and fails nothing. It says whether the folder of
# the daemon exists. On a disk that is missing at boot, nobody knows which ports
# have to stay open, and the daemon does not start: the table would close SSH.
#
# CFC_INBOUND_FORCE=1 skips the check. CFC_CONFIG names another configuration
# file than /etc/colony-firewall/daemon.toml; the database is the one it names.
set -u

say() {
    echo "inbound-lockout-guard: $*" >&2
}

if [ "${CFC_INBOUND_FORCE:-0}" = 1 ]; then
    say "CFC_INBOUND_FORCE=1 set, skipping the check"
    exit 0
fi

state=/var/lib/colony-firewall
if [ "${1:-}" = state ]; then
    [ ! -d "$state" ] || exit 0
    say "$state does not exist, and what must stay open is saved there. The rules" \
        "are not loaded: incoming connections are NOT filtered until this unit is started again"
    exit 1
fi

# `cfc inbound on` and the app do this check themselves, against the rules they
# store, and ask about what would be lost. The daemon then leaves this file. It
# counts once, when root has written it within the last minute.
checked=/run/colony-firewall/inbound-checked
if [ -f "$checked" ] && [ ! -L "$checked" ]; then
    # Two words: the uid of the owner and the time.
    # shellcheck disable=SC2046
    set -- $(stat -c '%u %Y' "$checked")
    if [ "$#" = 2 ] && rm -f "$checked"; then
        age=$(($(date +%s) - $2))
        if [ "$1" = 0 ] && [ "$age" -ge 0 ] && [ "$age" -lt 60 ]; then
            say "checked by the daemon ${age}s ago"
            exit 0
        fi
    fi
fi

# With a limit here and none in the unit: a daemon that hangs would keep the
# network down for good, and a unit that runs out of time fails.
timeout -k 1 10 /usr/bin/colony-firewalld --check-inbound \
    --config "${CFC_CONFIG:-/etc/colony-firewall/daemon.toml}"
code=$?
[ "$code" = 3 ] && exit 1
[ "$code" = 0 ] || say "the check could not be made (exit code $code), loading the rules"
exit 0
