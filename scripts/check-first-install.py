#!/usr/bin/env python3
"""Run the scripts of the packages in a scratch root, as an ordinary user.

A first installation leaves the file that has the daemon filter incoming
connections at its first start. An upgrade, or a package that comes back to a
computer that had it before, must not: a server there would stop answering.
The same holds for what a newer version has left behind when somebody went back
to an older one and upgrades again.
"""

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
STATE = "var/lib/colony-firewall"
MARKER, REASON = f"{STATE}/new-install", f"{STATE}/inbound-off-reason"
OPEN = f"{STATE}/inbound-open.nft"
UNIT = "usr/lib/systemd/system/colony-firewalld.service"
NFT_UNIT = "usr/lib/systemd/system/colony-firewall-nft-inbound.service"
SHIPPED_NFT_UNIT = (ROOT / "packaging/systemd/colony-firewall-nft-inbound.service").read_text()
WILL_FILTER = "only SSH and .local names get in"
HOW_TO_OPEN = "sudo cfc inbound on --keep NAME=anywhere"
NOT_FILTERED = "Incoming connections are not filtered. To filter them: sudo cfc inbound on"

RULES_STAY = "Your rules and the log of connections stay in"

assert os.geteuid() != 0, "root would reach any path that is not replaced below"


class Computer:
    """A folder in place of /, with commands that only write down their use."""

    def __init__(self, folder):
        self.root = Path(folder)
        for path in ("usr/bin", "usr/sbin", "usr/lib/systemd/system", "etc", "var/lib", "shims"):
            (self.root / path).mkdir(parents=True)
        self.log = self.root / "commands"
        # Also says what a reload of the inbound unit would find.
        self.command("shims/systemctl", f"""
case "$1" in
is-enabled) exit 1 ;;
try-reload-or-restart) [ ! -e "{self.root}/{OPEN}" ] || echo "opens ports" >>"{self.log}" ;;
esac""")
        for name in ("nft", "systemd-sysusers"):
            self.command(f"shims/{name}", "true")
        self.command("shims/vercmp", "echo 0")
        self.command("usr/sbin/restorecon", "true")

    def command(self, path, result):
        path = self.root / path
        path.write_text(f'#!/bin/sh\necho "{path.name} $*" >>"{self.log}"\n{result}\n')
        path.chmod(0o755)

    def run(self, script, *args, cwd=None):
        """Runs `script` with every absolute path in this root. Returns what it
        said, in one line, and the commands it used."""
        script = re.sub(r"(?<![\w./])/(usr|etc|var|sys|run)/", rf"{self.root}/\1/", script)
        self.log.write_text("")
        done = subprocess.run(
            ["sh", "-c", script, "script", *args], cwd=cwd, text=True, capture_output=True,
            env={"PATH": f"{self.root}/shims:/usr/bin:/bin", "LC_ALL": "C"})
        assert done.returncode == 0, f"{script}\n{done.stdout}{done.stderr}"
        return " ".join(done.stdout.split()), self.log.read_text()

    def has(self, path):
        return (self.root / path).exists()

    def mode(self, path):
        return (self.root / path).stat().st_mode & 0o777

    def write(self, path, text="x"):
        (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        (self.root / path).write_text(text)


# Each package can install, upgrade and remove, and returns what `Computer.run`
# does.
class Arch:
    text = (ROOT / "packaging/arch/colony-firewall-control.install").read_text()

    def __init__(self, computer, _):
        self.computer = computer

    def install(self):
        return self.computer.run(self.text + "\npost_install 1.0-1")

    def upgrade(self):
        steps = "pre_upgrade 1.1-1 1.0-1; post_upgrade 1.1-1 1.0-1"
        return self.computer.run(f"{self.text}\n{steps}")

    def remove(self):
        return self.computer.run(self.text + "\npre_remove 1.0-1")


class Rpm:
    text = (ROOT / "packaging/rpm/colony-firewall-control.spec").read_text()

    def __init__(self, computer, _):
        self.computer = computer

    def scriptlet(self, name, left):
        body = self.text.split(f"\n%{name}\n", 1)[1]
        body = re.split(r"\n%(?:pre|post|preun|postun|posttrans|files)\b", body)[0]
        # The macros of systemd-rpm-macros do nothing that matters here.
        lines = [line for line in body.splitlines() if not line.startswith("%")]
        assert "%{" not in "".join(lines), f"%{name} has a macro this check cannot expand"
        return self.computer.run("\n".join(lines), str(left))

    def install(self):
        return self.scriptlet("post", 1)

    def upgrade(self):
        self.scriptlet("pre", 2)
        return self.scriptlet("post", 2)

    def remove(self):
        (said, before), (also, after) = self.scriptlet("preun", 0), self.scriptlet("postun", 0)
        return said + also, before + after


class Tarball:
    manifest = json.loads((ROOT / "packaging/tarball-manifest.json").read_text())

    def __init__(self, computer, stage):
        self.computer, self.stage = computer, Path(stage)
        platform = self.manifest["platforms"]["linux-x86_64"]
        lines = "\n".join(platform["postInstall"])
        sources = re.findall(r"install (?:-D )?-m \d+ ([\w.-]+) /", lines)
        assert len(sources) > 10, sources
        for name in [*platform["binaries"], *sources]:
            (self.stage / name).write_text(name)
        subprocess.run([ROOT / "scripts/tarball-installers.sh", self.stage], check=True)

    def script(self, name):
        # It is not run as a file here, so it cannot find its folder.
        text = (self.stage / name).read_text().replace('cd "$(dirname "$0")"\n', "")
        return self.computer.run(text, cwd=self.stage)

    def install(self):
        return self.script("install.sh")

    # The same script, which tells the two apart by the unit that is there.
    upgrade = install

    def remove(self):
        return self.script("uninstall.sh")


def check(package, computer):
    def installed(is_first):
        said, commands = package.install()
        assert computer.has(MARKER) == is_first, said
        assert (WILL_FILTER in said, NOT_FILTERED in said) == (is_first, not is_first), said
        assert (HOW_TO_OPEN in said) == is_first, said
        assert " enable" not in commands, commands

    def removed():
        said, commands = package.remove()
        assert (RULES_STAY in said) == computer.has(STATE), said
        lifted = "disable --now colony-firewall-nft-inbound.service"
        table = "delete table inet colony_firewall_inbound"
        assert lifted in commands and table in commands, commands
        assert not computer.has(MARKER) and not computer.has(REASON)
        # pacman and rpm take the files of the package.
        (computer.root / UNIT).unlink(missing_ok=True)

    installed(True)
    assert (computer.mode(STATE), computer.mode(MARKER)) == (0o750, 0o600)
    assert (computer.root / MARKER).read_text() == ""
    # Removed before the daemon has ever run, and back again.
    removed()
    assert not computer.has(STATE), "the next installation would not be a first one"
    installed(True)

    # The daemon has run, and has left filtering off.
    (computer.root / MARKER).unlink()
    for path in (REASON, f"{STATE}/rules.db", UNIT):
        computer.write(path)
    said, commands = package.upgrade()
    assert not computer.has(MARKER) and WILL_FILTER not in said, said
    assert " enable" not in commands, commands
    assert computer.has(REASON), "an upgrade decides nothing"
    removed()
    assert computer.has(f"{STATE}/rules.db"), "the rules are the user's"
    installed(False)
    removed()

    # Installed and never started, then an older version for a while.
    (computer.root / STATE / "rules.db").unlink()
    (computer.root / STATE).rmdir()
    installed(True)
    computer.write(UNIT)
    package.upgrade()
    assert computer.has(MARKER), "nothing has run yet"
    computer.write(f"{STATE}/rules.db")
    said, _ = package.upgrade()
    assert not computer.has(MARKER), "its rules are there"
    assert NOT_FILTERED in said and WILL_FILTER not in said, said

    # The ports that a newer version left open for a boot without a daemon.
    for unit, stays in ((SHIPPED_NFT_UNIT, True), ("ExecStart=/usr/bin/nft\n", False)):
        computer.write(NFT_UNIT, unit)
        computer.write(OPEN)
        _, commands = package.upgrade()
        assert (computer.has(OPEN), "opens ports" in commands) == (stays, stays), commands
    removed()

    # An upgrade of a daemon that has never run.
    (computer.root / STATE / "rules.db").unlink()
    (computer.root / STATE).rmdir()
    computer.write(UNIT)
    package.upgrade()
    assert not computer.has(MARKER), "only a first installation leaves it"
    removed()

    # When the file cannot be written, the text must not promise anything.
    (computer.root / "var/lib").chmod(0o555)
    installed(False)
    (computer.root / "var/lib").chmod(0o755)


for kind in (Arch, Rpm, Tarball):
    with tempfile.TemporaryDirectory(prefix="cfc-first-install-") as folder, \
            tempfile.TemporaryDirectory(prefix="cfc-first-install-stage-") as stage:
        computer = Computer(folder)
        package = kind(computer, stage)
        check(package, computer)
        if kind is Rpm:
            _, commands = package.install()
            assert f"restorecon -R {folder}/{STATE}\n" in commands, commands
    print(f"{kind.__name__}: first installation, upgrade and removal passed")
