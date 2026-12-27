#!/usr/bin/env python3
"""Check startup dependencies without touching host services."""

import configparser
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
MANAGERS = ("NetworkManager.service", "systemd-networkd.service")


def unit(name):
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.read(ROOT / "packaging" / "systemd" / name)
    return parser


def lines(name, key):
    """Every value of `key`, in order. The parser keeps the last one only."""
    text = (ROOT / "packaging" / "systemd" / name).read_text()
    return [line.partition("=")[2] for line in text.splitlines() if line.startswith(key + "=")]


daemon = unit("colony-firewalld.service")
outbound = unit("colony-firewall-nft.service")
assert "colony-firewall-nft.service" in daemon["Unit"].get("Requires", "").split(), \
    "Daemon startup must require installed filtering"
assert "colony-firewall-nft.service" in daemon["Unit"].get("After", "").split()
assert "colony-firewalld.service" not in outbound["Unit"].get("After", "").split()
assert "colony-firewalld.service" not in outbound["Unit"].get("Requires", "").split()

# With the default KillMode, systemd signals the nft child as well, which
# writes the inbound rules that a stopped daemon leaves behind.
assert daemon["Service"].get("KillMode") == "mixed", "SIGTERM must go to the daemon alone"
assert daemon["Service"].get("ExecReload") == "/usr/bin/kill -HUP $MAINPID", \
    "A reload must reach the daemon alone, for the same reason"
# systemd passes a reload on as soon as the daemon is ready. Without a handler
# SIGHUP ends it, which systemd takes for a clean stop.
main = (ROOT / "crates/cfc-daemon/src/main.rs").read_text()
assert main.index("signal(SignalKind::hangup())") < main.index('"READY=1"'), \
    "The SIGHUP handler must be there before READY=1"
# The first start looks for sshd, which waits for the network, which waits for
# READY=1. And one that fails because the writer has gone has not failed.
assert main.index('"READY=1"') < main.index(".finish_installation()"), \
    "The first start must not hold up the network"
assert main.index(".daemon_stops()") < main.index("writer.stop()"), \
    "A first start must hear of the stop before it can fail of it"

# A missing path without "-" fails the daemon at 226/NAMESPACE, with the
# fail-closed table already loaded and nothing listening on its queue.
for line in (ROOT / "packaging/systemd/colony-firewalld.service").read_text().splitlines():
    key, _, paths = line.partition("=")
    if key in ("ReadWritePaths", "ReadOnlyPaths"):
        for path in paths.split():
            assert path.startswith("-"), f"{key} {path} must be optional ('-')"

# An older daemon still runs while an upgrade reloads the inbound file: it
# reads queue 0 only, and nothing in the file says which ports a rule opens.
inbound_rules = [line.strip() for line in
                 (ROOT / "packaging/systemd/nftables-inbound.conf").read_text().splitlines()
                 if line.strip() and not line.lstrip().startswith("#")]
assert [line for line in inbound_rules if "queue" in line] == ["queue num 0"], \
    "The shipped inbound file must queue to 0, without bypass, and nowhere else"

# The inbound unit. The network managers require it, so whatever fails it at
# boot leaves the machine without a network.
INBOUND = "colony-firewall-nft-inbound.service"
# nft has no path: Debian and RHEL have it in /usr/sbin only.
SHIPPED = "nft -f /usr/share/colony-firewall/nftables-inbound.conf"
# The ports that stay open when the daemon does not start. The file may be
# missing or broken, and a reload puts the shipped rules back without it.
FILE = "/var/lib/colony-firewall/inbound-open.nft"
OPEN = f"-/bin/sh -c 'test ! -e {FILE} || exec nft -f {FILE}'"
assert lines("colony-firewall-nft.service", "ExecStart") == \
    lines("colony-firewall-nft.service", "ExecReload") == \
    ["nft -f /usr/share/colony-firewall/nftables-snippet.conf"]
assert (lines(INBOUND, "ExecStart"), lines(INBOUND, "ExecStartPost")) == ([SHIPPED], [OPEN])
assert lines(INBOUND, "ExecReload") == [SHIPPED, OPEN], \
    "A reload must load the open ports after the shipped rules"
GUARD = "/usr/lib/colony-firewall/inbound-lockout-guard.sh"
assert lines(INBOUND, "ExecStartPre") == [GUARD]
assert lines(INBOUND, "ExecCondition") == [f"{GUARD} state"], \
    "Without its state folder the table must stay out, and the unit must not fail"
assert "var.mount var-lib.mount var-lib-colony\\x2dfirewall.mount" in lines(INBOUND, "After"), \
    "A slow disk is not a missing one"
assert lines(INBOUND, "StartLimitIntervalSec") == ["0"], "Switching often must not be refused"
assert not lines(INBOUND, "TimeoutStartSec"), \
    "A limit in the unit fails it; the guard script has its own"
assert not lines(INBOUND, "RequiresMountsFor"), \
    "A missing disk for /var/lib must not take the network with it"
assert "\ntimeout -k 1 10 /usr/bin/colony-firewalld --check-inbound " in \
    (ROOT / "scripts/inbound-lockout-guard.sh").read_text(), \
    "A daemon that hangs must not hold up the boot"
# A plain delete fails, and the unit with it, when the table is already gone.
for name, table in (("colony-firewall-nft.service", "colony_firewall"),
                    (INBOUND, "colony_firewall_inbound")):
    assert lines(name, "ExecStop") == [
        f'nft "add table inet {table}; delete table inet {table}"'], name

# An upgrade reenables the enabled units, and Also= would then switch inbound
# filtering on for a machine that never asked for it.
for path in (ROOT / "packaging/systemd").glob("*.service"):
    assert "colony-firewall-nft-inbound" not in unit(path.name)["Install"].get("Also", ""), \
        f"{path.name} must not enable inbound filtering through Also="

# With two of the units, the inbound one brings the daemon and the outbound
# table back at the next boot.
for path in (ROOT / "README.md", *(ROOT / "docs").rglob("*.md"), *(ROOT / "packaging").rglob("*.*")):
    # A shell command may go on after a backslash.
    text = path.read_text().replace(".service", "").replace("\\\n", " ")
    for line in text.splitlines():
        command = " ".join(line.partition("disable --now ")[2].split())
        if "colony-firewalld" in command:
            assert command.startswith(
                "colony-firewall-nft-inbound colony-firewall-nft colony-firewalld"), \
                f"{path}: the command that lifts filtering must name the three units: {line.strip()}"

# %systemd_preun stops with --no-reload, under the managers' loaded Requires=,
# which would stop NetworkManager on erase. A reload-first disable must run
# before it.
spec = (ROOT / "packaging/rpm/colony-firewall-control.spec").read_text()
preun = spec.split("\n%preun\n", 1)[1].split("\n%postun", 1)[0]
before_macro = preun.split("\n%systemd_preun", 1)[0]
disable = [line for line in before_macro.splitlines() if "systemctl disable --now" in line]
assert disable and "--no-reload" not in disable[0] and all(
    name in disable[0] for name in ("colony-firewall-nft.service", "colony-firewall-nft-inbound.service")), \
    "RPM erase must disable the nft units with a reload before %systemd_preun stops them"

with tempfile.TemporaryDirectory(prefix="cfc-startup-check-") as directory:
    stage = Path(directory)
    units = stage / "usr/lib/systemd/system"
    units.mkdir(parents=True)
    for source in (ROOT / "packaging" / "systemd").glob("*.service"):
        shutil.copyfile(source, units / source.name)
    for manager in MANAGERS:
        (units / manager).write_text("[Service]\nExecStart=/bin/true\n")
    subprocess.run(["systemctl", "--root", str(stage), "enable", "colony-firewalld.service"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for manager in MANAGERS:
        assert (stage / "etc/systemd/system" / (manager + ".requires") /
                "colony-firewall-nft.service").is_symlink()
        assert not (stage / "etc/systemd/system" / (manager + ".requires") /
                    "colony-firewall-nft-inbound.service").is_symlink()
    subprocess.run(["systemctl", "--root", str(stage), "disable", "colony-firewalld.service"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for name in ("colony-firewall-nft.service", "colony-firewall-nft-inbound.service"):
        definition = unit(name)
        before = definition["Unit"]["Before"].split()
        assert {"colony-firewalld.service", "network-pre.target", *MANAGERS} <= set(before)
        assert "nftables.service" in " ".join(lines(name, "After")).split()
        assert "is-active" not in definition["Service"].get("ExecStartPre", "")
        subprocess.run(["systemctl", "--root", str(stage), "enable", name], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for manager in MANAGERS:
            dependency = stage / "etc/systemd/system" / (manager + ".requires") / name
            assert dependency.is_symlink(), f"{manager} must require enabled {name}"
        subprocess.run(["systemctl", "--root", str(stage), "disable", name], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for manager in MANAGERS:
            assert not (stage / "etc/systemd/system" / (manager + ".requires") / name).is_symlink()

    # An upgrade must not re-enable an nft unit the admin disabled: reenabling
    # the daemon would bring it back through Also=.
    shim = stage / "shim"
    shim.mkdir()
    (shim / "systemctl").write_text(
        "#!/bin/sh\ncase \"$1\" in daemon-reload|try-reload-or-restart) exit 0 ;; esac\n"
        f"exec {shlex.quote(shutil.which('systemctl'))} --root {shlex.quote(str(stage))} \"$@\"\n")
    (shim / "systemctl").chmod(0o755)
    subprocess.run(["systemctl", "--root", str(stage), "enable", "colony-firewalld.service"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    subprocess.run(["systemctl", "--root", str(stage), "disable", "colony-firewall-nft.service"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    subprocess.run(["bash", "-c", '. "$1" && post_upgrade >/dev/null', "post_upgrade",
                    str(ROOT / "packaging/arch/colony-firewall-control.install")],
                   env=dict(os.environ, PATH=f"{shim}:{os.environ['PATH']}"), check=True)
    for manager in MANAGERS:
        assert not (stage / "etc/systemd/system" / (manager + ".requires") /
                    "colony-firewall-nft.service").is_symlink(), "upgrade re-enabled a disabled nft unit"
    loop = "for unit in colony-firewall-nft.service colony-firewall-nft-inbound.service; do"
    for recipe in ("packaging/arch/colony-firewall-control.install",
                   "packaging/rpm/colony-firewall-control.spec",
                   "packaging/tarball-manifest.json"):
        assert loop in (ROOT / recipe).read_text(), f"{recipe} must reenable only enabled nft units"
    subprocess.run(["systemctl", "--root", str(stage), "disable", "colony-firewalld.service"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

print("startup dependencies passed")
