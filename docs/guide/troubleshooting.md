# Troubleshooting

The failure modes of a firewall that decides every new connection are unusually
punishing: when it breaks, *the network* breaks, and the tool you'd use to debug
it may be on the other side of the connection it just dropped. Read
[Testing over SSH](#testing-over-ssh-without-locking-yourself-out) before
enabling enforcement on any machine you reach over SSH.

## Daemon restarts and rule upgrades

Once loaded, both nft tables survive daemon stops and restarts. With no queue
listener, new tracked flows drop, connections a conntrack helper expects
included; established traffic, and ICMP errors about it, keep their
authorization. To intentionally remove filtering, disable the nft units and
the daemon with `--now`:

```sh
sudo systemctl disable --now colony-firewall-nft-inbound colony-firewall-nft colony-firewalld
```

`disable` removes the network managers' requirement on the unit and reloads
systemd before stopping it. A plain `systemctl stop` keeps that requirement
loaded, so an active NetworkManager or systemd-networkd stops with the unit,
and starting the manager again loads the table again. Disable the daemon too
if filtering should stay off: starting it loads the outbound table. With
inbound filtering enabled, disabling `colony-firewall-nft-inbound` is not
optional: while it is enabled, its `Wants=` starts the daemon at boot, and
the daemon's `Requires=` loads the outbound table even when both other units
are disabled. Uninstall removes both tables and Colony's pinned BPF directory.

With the eBPF layer up, programs a rule denies outright also fail `connect()`
with `EPERM` from the kernel, and those pinned denials outlive the daemon and
both tables. Once the daemon is stopped, lift them as root:

```sh
sudo rm -rf /sys/fs/bpf/colony-firewall
```

or reboot. A daemon started later with the layer on pins them again; one
started with `[ebpf] enabled = false` removes them itself.

Never `restart` an nft unit, including from configuration management: it
deletes the table before loading it again, which leaves new flows unfiltered
for a moment, and it restarts the daemon and the network managers that
require the unit. `reload` replaces the table in one transaction.

Package upgrades reload active nft units atomically. After a manual upgrade,
run `systemctl daemon-reload`, then `systemctl reenable colony-firewall-nft`
(and the inbound unit only if already enabled; never the daemon, whose
`Also=` would enable a disabled nft unit), and
`systemctl reload colony-firewall-nft` (and the inbound unit if active) before
relying on the new rules. Until the reload, the old ruleset drops the refusals
the daemon sends for outbound flows, so outbound Reject acts like Deny.
Reenable installs the native network-manager
requirements on existing deployments. The daemon and the eBPF object share an
ABI version (now 5, pinned under `/sys/fs/bpf/colony-firewall/v5`): an older
`cfc-ebpf.o` fails the check and the layer stays off, so upgrade both
together. The first start of a new version removes the pins of the previous
one. A startup error saying the
legacy fast_allow nftables set could not be flushed means a mark left by an
older release may still be accepted; resolve that error and inspect the loaded
table. The nft units load
before the daemon. Failed daemon initialization leaves filtering installed;
a failed nft load blocks the daemon and the enabled NetworkManager or
systemd-networkd requirements. This covers those managers' startup after
enforcement is enabled, not initramfs networking or already configured
interfaces.

`nft flush ruleset` removes both tables, and everything gets in and out from then on.
`nftables.service` of Fedora and Debian runs it when it is stopped, restarted or
reloaded. `cfc status` says so within a minute, and the journal of `colony-firewalld`
has a warning.
This brings them back, the second one only where incoming connections are filtered:

```sh
sudo systemctl reload colony-firewall-nft
sudo systemctl reload colony-firewall-nft-inbound
```

Each start of the inbound unit runs a guard first,
`colony-firewalld --check-inbound`, which reads the open SSH sessions and the
saved rules and needs no running daemon. It refuses the start in one case:
somebody is connected over SSH, and no rule would let them in again, or none
opens the port of the VPN they came through. When it cannot tell (the sessions or
the database cannot be read, there is an error in `daemon.toml`), it prints a
warning and lets the table load, because a refusal at boot leaves the computer
without a network. The variable `CFC_RULES_DB` of older versions has no effect
any more. `sudo systemctl set-environment CFC_INBOUND_FORCE=1` overrides the
guard, for whoever has the console.

A refusal by the guard stops only the current start. It does not undo
`systemctl enable`: after a refused `enable --now` the unit stays enabled, the
next boot has no remote session for the guard to see, and the inbound table
loads. Restarting NetworkManager or systemd-networkd runs the guard again and
fails with it, since both require the unit. Run
`sudo systemctl disable colony-firewall-nft-inbound` until a lasting rule opens
the port, or use `sudo cfc inbound on`, which stores the rule for SSH, enables
the unit only once the table is loaded, and puts back what was there when it
fails.

## Testing over SSH without locking yourself out

The outbound table cannot refuse a new inbound SSH session. It hooks
`output` and queues only new connections and those a conntrack helper
expects, and everything `sshd` sends your
client is a reply on a connection the client opened, so it is
`ct state established` and never queued. That holds while the daemon is
down too. Two things can still cut you off:

- **The inbound table** (`colony-firewall-nft-inbound`). Once it is loaded, a new
  SSH session needs a rule. `sshd` belongs to root, so nobody is asked about it.
  The session you switched it on from survives; the next one does not get in
  without the rule. A new install and `sudo cfc inbound on` store one for the
  ports SSH listens on, and the switch stops when it would close a way in that
  is in use. See [SSH](incoming.md#ssh) and [VPN](incoming.md#vpn). SSH enabled
  later or moved to another port has no rule until you add one.

  While the daemon is down, new inbound connections drop, except on the ports
  that a lasting rule opens by protocol and number (see [While the daemon is
  down](incoming.md#while-the-daemon-is-down)). The daemon writes those into the loaded
  table, and the kernel then accepts them by itself, without a record of who
  connected. So `systemctl stop colony-firewalld` does not close a port that
  `allow tcp/8080` opens: disable the rule first. The daemon also saves these
  ports in `/var/lib/colony-firewall/inbound-open.nft`, and the unit loads that
  file after the shipped one, so they answer after a boot in which the daemon
  does not start. If the file is missing or damaged, every new inbound
  connection drops then, SSH included.
- **Outbound lookups your login makes.** `sshd` and its PAM and NSS stack
  can open new outbound flows while you log in: reverse DNS with
  `UseDNS yes`, an LDAP, Kerberos, SSSD or RADIUS server. They are root
  processes, so with no root prompt subscriber they get `no_ui_action` at
  once (a denial under every profile), and while the daemon is down they
  drop. Accounts that resolve locally are unaffected. Find these flows with
  `sudo cfc prompts`, `sudo cfc blocked` or `cfc log --action deny` and allow
  each one scoped to its program and server, for example
  `sudo cfc rules add --exe <program> --dst-net <server> --dst-port <port> --protocol tcp --name login-ldap`.

Do not exempt port 22 in the outbound chain. It does nothing for reaching
the box, and `tcp dport 22 accept` lets every process on the host, attributed
or not, reach any address on that port without a verdict or a log line.

Use both of these the first time:

**1. Arm a dead-man's switch BEFORE applying the rules.** In a detached
shell that survives your SSH session:

```sh
sudo setsid sh -c 'sleep 300; nft delete table inet colony_firewall_inbound; nft delete table inet colony_firewall' &
```

Then enable enforcement. If you still have connectivity after testing,
cancel the timer (`sudo pkill -f '[n]ft delete table'`; the brackets keep
the pattern from matching the `sudo` running it), or, after it fired,
`sudo systemctl reload colony-firewall-nft` (and
`colony-firewall-nft-inbound` if it is enabled) to load the tables again.
If you locked yourself out, wait out the five minutes and both tables
delete themselves. Deleting the inbound table fails harmlessly when it was
never loaded. When only incoming connections are the problem and you still have a
session, `sudo cfc inbound off` lifts that half.

**2. Know the console recovery.** From a local console, serial console, or
your VPS provider's emergency shell:

```sh
nft delete table inet colony_firewall_inbound   # admit inbound again
nft delete table inet colony_firewall           # stop enqueueing outbound
# or
systemctl start colony-firewalld                # give the queue a consumer again
```

Deleting the tables disables the nftables side of enforcement; starting the
daemon resumes it, and with it any inbound Allow rule you wrote. Programs a
rule denies outright stay refused by the eBPF layer's pinned denials until
`rm -rf /sys/fs/bpf/colony-firewall` (with the daemon stopped) or a reboot;
see [Daemon restarts and rule upgrades](#daemon-restarts-and-rule-upgrades).
Inbound SSH is not affected by them: they refuse `connect()` only.
Deleting a table lasts until the unit is loaded again, at the next boot for one.
`sudo cfc inbound off` switches the inbound half off for good.

## No network after enabling

Work down this list:

**Is the daemon actually running?**

```sh
systemctl status colony-firewalld
cfc status
```

If `systemctl` shows the unit dead while the nftables rule is loaded, you
are in the fail-closed state (see the
[matrix](#fail-open-vs-fail-closed-matrix)): new non-loopback flows are
queued to NFQUEUE 0 and nobody answers. Start the daemon or delete the table.

**Is the nftables table actually loaded?**

```sh
sudo nft list table inet colony_firewall
```

If this errors with "No such file or directory", nothing is being
enqueued - the daemon runs but enforces *nothing*, silently. This is the
usual state after a reboot if you only ever applied the snippet manually
with `nft -f`: nftables rules do not persist across reboots on their own.
Enable the companion unit (`colony-firewall-nft.service`) so the rule comes
back at boot.

**Do the queue numbers match?** The snippet says `queue num 0`; the daemon
binds the queue from `[nfqueue] queue_num` in `daemon.toml` (default 0).
If they differ, packets queue to a number nobody consumes - same lockout
as a dead daemon. The inbound file says `queue num 0` too. The daemon reads
incoming connections from a second queue, `queue_num` + 3324, and writes that
number into the loaded table itself.

**The fail-open alternative.** If you would rather lose filtering than
lose the network when the daemon is down, add the `bypass` keyword to the
two final queue rules of a local copy of the snippet (see
[Changing the shipped ruleset](#changing-the-shipped-ruleset)):

```
ct state related ct status expected queue num 0 bypass
ct state new queue num 0 bypass
```

With `bypass`, the kernel accepts packets whenever no program is attached
to the queue. The tradeoff is exactly that: kill the daemon (or crash it)
and every outbound connection is silently allowed. Fail-closed is the
safer posture; `bypass` is the pragmatic one for remote machines you can't
reach a console for.

## The daemon exits immediately

A failed NFQUEUE bind now exits non-zero. It used to exit 0, which meant
systemd showed a happy unit while the fail-closed nftables rule quietly
blackholed the machine - so if the unit is `failed`, that is the
improvement working, and the reason is in the journal:

```sh
journalctl -u colony-firewalld -b --no-pager | tail -40
```

The daemon prints hint lines next to the failure. Four causes:

**Missing capability.** `failed to open NFQUEUE socket: ...` followed by
a `CAP_NET_ADMIN` hint. Run it via the bundled unit rather than by hand;
if you are running it by hand for development, use `--dry-run`, which
skips the bind entirely and still serves the gRPC/UI surface.

**Missing kernel module.**

```sh
lsmod | grep nfnetlink_queue
sudo modprobe nfnetlink_queue
```

**Queue number already taken.** `failed to bind NFQUEUE 0: ...` plus
`hint: another process may already own this queue number.` Something else
(a second copy of the daemon, opensnitch, a stray `nfqws`) owns it:

```sh
ss -f netlink | grep nfqueue
```

Either stop the other consumer, or move this daemon to a free number in
`[nfqueue] queue_num` **and** change the matching `queue num N` in your
nftables rule. The two must agree or you get the same lockout as a dead
daemon.

**The rule database cannot be opened.** Startup opens
`/var/lib/colony-firewall/rules.db` (`[storage] path`) before anything
else, so these fail on every start:

```sh
journalctl -u colony-firewalld -b -g 'opening rule store|durable storage requires|newer than this daemon supports'
```

- `durable storage requires WAL` or `synchronous=FULL`: the path is on a
  filesystem that cannot hold a WAL journal (a network share, for one), or
  outside the directories the unit can write. Keep `[storage] path` on local disk
  under `/var/lib/colony-firewall`.
- `newer than this daemon supports`: the package was downgraded. Reinstall
  the newer one, or restore a backup of `rules.db` that the older version
  wrote.
- `database is locked`: another daemon runs with the same database, or a program
  is writing to it.
- Any other error under `opening rule store` or `purging transient rules`:
  usually a full `/var`. Free space and start the daemon again.

Once it starts cleanly the unit reports ready only after both the queue
and the control socket are bound, so `systemctl is-active` genuinely
means "filtering".

## Permission denied on the socket

The GUI will not connect, or `cfc` prints:

```
permission denied on /run/colony-firewall/cfc.sock - add your user to the
colony-firewall group (sudo usermod -aG colony-firewall $USER) then log
out and back in, or run as root. The group gives read access and lets the
Colony Firewall app and tray connect; firewall changes come from the app,
the tray or sudo cfc
```

The control socket is `root:colony-firewall` mode 0660, so the kernel
refuses the connection before the daemon ever sees it. Do exactly what
the message says:

```sh
sudo usermod -aG colony-firewall $USER
```

then **log out and back in**. A new terminal is not enough - group
membership is fixed at login, so your existing session still has the old
group set. `id -nG` tells you whether it took; `newgrp colony-firewall`
gets you a single shell with the group applied if you cannot log out
right now.

If it still fails, check the socket actually has the group:

```sh
ls -l /run/colony-firewall/cfc.sock
# expected: srw-rw---- 1 root colony-firewall ...
```

`srw-------` and root ownership means the group did not exist when the
daemon started. It warns about this at startup rather than refusing to
run:

```sh
journalctl -u colony-firewalld -g 'does not exist'
```

Create the group and restart the daemon:

```sh
sudo systemd-sysusers          # if the shipped sysusers fragment is installed
# or
sudo groupadd -r colony-firewall
sudo systemctl restart colony-firewalld
```

Two neighbouring errors that are *not* this one, and say so:

- `socket ... does not exist - is colony-firewalld running?` - nothing has
  ever bound it. Start the daemon, or you are pointing `--socket` at the
  wrong path.
- `stale socket at ... - the daemon crashed or was killed` - the file is
  there but nobody is listening. Restart the daemon.

Every one of these exits 4 ("daemon unreachable"), so scripts can tell
them apart from a bad argument (2) or a missing rule (3).

## A change is refused: "read-only access"

Since 0.8.0 only root and the installed Colony Firewall app and tray can
change the firewall. Everything else of yours, `cfc` without sudo included,
is read-only, and the daemon says why (exit 1):

```
read-only access: <reason>. Firewall changes are accepted only from the
installed Colony Firewall app and tray, or from root (sudo cfc ...).
```

- **From `cfc`**: run it with `sudo`. A non-root `cfc prompts` still shows
  prompts and the answer keys, because the daemon decides whether to take an
  answer only when one arrives. The daemon refuses the first one with this
  message, `cfc` prints it and only watches from then on. It never counts as
  a connected UI, so `no_ui_action` keeps applying.
- **"this colony-firewall is not the installed /usr/bin/colony-firewall
  (restart it after an upgrade)"** or **"the caller did not seal itself at
  startup"**: the app or tray was upgraded under you, or is a 0.7 build.
  Quit and start it again (the tray from your session's autostart or by
  hand, `colony-firewall-tray &`). The tray tells you once in a
  notification when its binary was replaced, and shows the reason when an
  answer is refused. Until it restarts, the first prompt after the upgrade
  waits out `prompt_timeout_secs` and later ones take `no_ui_action`, unless
  the app is open and current.
- **"the caller loaded /home/…/something.so"**: a library from outside the
  root-owned system directories is mapped into the app, usually a global
  `LD_PRELOAD` (MangoHud, gamemode) or a user-installed Vulkan layer or
  GTK/input-method module. A library from a disk image or FUSE tree you
  mounted counts too, even under a system-looking path: the daemon judges
  each mapped file by device and inode against pid 1's mount table, and a
  mount the host shows as `nosuid` never counts as sealed. Start the app
  without it. The daemon refuses to trust a process that runs code it cannot
  vouch for.
- **"the caller loaded /memfd:/.glXXXXXX (deleted)"**: NVIDIA's driver, in
  0.11 and older. The driver runs its code from memory it shares with itself,
  and those versions took it for a foreign library, so every answer in the app
  or the tray was refused. Update to 0.12.
- **"the caller is being traced"**: a debugger or `strace` is attached.
- **"the caller runs in a private mnt (or user) namespace"**: the app was
  started inside a sandbox or container wrapper. Start it directly.
- **"the connection's client end is unknown (unix_diag: …)"**: the kernel
  has no `unix_diag` support (module not loaded). `sudo modprobe unix_diag`;
  until then the app and tray are read-only and `sudo cfc` works.
- **"firewall changes require root, or the installed Colony Firewall app or
  tray run by a member of group 'colony-firewall'"**: you started the app
  from a session that predates joining the group. Log out and back in.

The journal names the caller and the reason for every refusal:

```sh
journalctl -u colony-firewalld -g 'refusing a firewall change'
```

## Pause, resume or an Allow rule asks for a password, or fails

Pause and resume change the whole firewall at once, and an Allow rule that
names no program lets every program through, so the app and tray need an
administrator password for them, every time (polkit). So do the switch for
incoming connections and an Allow that lets other machines reach more than a
program of your own: a port, a system service, another person's program. Neither
imports rules; use `sudo cfc rules import`. Root (`sudo cfc`) is never asked. An
Allow for a program of yours, and Deny rules, never ask. What the refusals mean:

- **"authorization dialog dismissed"**: you cancelled it.
- **"no polkit authentication agent answered in your session"**: nothing in
  your session shows polkit dialogs. Start one (`hyprpolkitagent`,
  `polkit-gnome-authentication-agent-1`, `lxqt-policykit-agent`; most full
  desktops already run one) or use `sudo cfc pause`.
- **"polkit is not installed or not running"** or **"the system D-Bus is
  unreachable"**: install polkit, or use `sudo cfc`.
- **"not authorized by polkit policy"**: a local polkit rule denies
  `org.projectcolony.firewall.pause`, `org.projectcolony.firewall.import-rules`,
  `org.projectcolony.firewall.allow-every-program` or
  `org.projectcolony.firewall.inbound` for you. `pkaction --verbose --action-id
  org.projectcolony.firewall.pause` shows the defaults; a missing action means
  the policy file is not installed in `/usr/share/polkit-1/actions/`.
- **"authorization timed out after 120 s"**: the dialog was left open; the
  daemon closed it.

## The daemon warns about `kernel.yama.ptrace_scope`

`kernel.yama.ptrace_scope is 1: a program of the desktop user can start the
installed app or tray under ptrace ...` is logged once at startup. It is not
an error: with that setting any program of yours can start the app under a
debugger, change its code before it seals itself and make changes as it,
and the daemon cannot tell afterwards. Setting
`kernel.yama.ptrace_scope = 2` closes that route; the commands are in
[hardening](hardening.md#the-control-socket-and-who-can-talk-to-it).
Debugging your own programs then needs root.

## Another machine cannot reach a program here

Work down this list:

1. `cfc inbound`. When it says `NOT filtered`, this firewall refuses nothing and
   the cause is elsewhere. When it names another firewall, `firewalld` for one,
   that firewall refuses the connection after this one has let it in: open the
   port there too.
2. The table of the same command shows whether the program listens for other
   machines at all. One that listens on `127.0.0.1` only is not in it.
3. `cfc blocked` lists what was refused without a rule, with the address and the
   port. `outside its rule` means that a rule lets some machines in and this one
   was not among them: a phone on a VPN is not on the local network, for example.
   `never asked` is a system service or a port whose program was not found.
   Allow it with `sudo cfc blocked allow <id> --from local`.
4. Nothing listed and nothing asked: an app or tray from before the upgrade does
   not receive these questions, so start both again. "Not now" lasts until the
   program restarts. Nobody is asked during a pause, or while another question
   about an incoming connection is open for the same user. A program that other
   machines look for with a message to the whole network, such as a game or KDE
   Connect, is not asked about until one of them connects to it. Choose "Local
   network" for it under "Allow more..." in the app, or add its rule:

   ```sh
   sudo cfc rules add --name game --direction in --exe PATH --uid UID --src-net local
   ```

5. A name in `.local` that does not resolve, or a printer that is not found:
   allow UDP port 5353 from the local network. New installs have that rule:

   ```sh
   sudo cfc rules add --name mdns --direction in --protocol udp --dst-port 5353 --src-net local
   ```

   avahi-daemon needs a rule for what it sends as well, or other machines do not
   find this one. `sudo cfc rules bootstrap-defaults` adds it.

6. `cfc inbound` says that the daemon asks about no incoming connection, with the
   reason, for instance that another program has taken the second queue (see
   [the queue numbers](#no-network-after-enabling)). Only rules about a port let
   anybody in then.

Ping has no program and no port, so it is listed nowhere: see
[Ping](incoming.md#ping).

## Incoming connections are not filtered

`cfc status` says why when the first start of a new install left them that way,
or when they are switched on and the kernel has no rules loaded. `sudo cfc
inbound on` tries again and prints the reason when it fails. After a failure it
restores what was there before: a filter that was on stays on, and one that was
set for the next boot stays set (see [Switching it on and
off](incoming.md#switching-it-on-and-off)).

`SSH is in use and its port was not found` means that the service of SSH is
enabled and nothing listens for other machines, or that a server runs which the
daemon cannot tell from any program called `sshd`. Start the service, then use
`sudo cfc inbound on`. When it listens on 127.0.0.1 only, nothing of it can close:
`sudo cfc inbound on --accept-loss ssh-unknown`. In the second case, name the port:
`sudo cfc inbound on --keep 2222=anywhere`.

`this daemon is older than cfc and has no switch for incoming connections` means
that the daemon was not restarted after the upgrade:
`sudo systemctl restart colony-firewalld`. `this daemon says nothing about
incoming connections` can mean the same, and what was filtered before the upgrade
still is. Or the daemon runs with `--dry-run`: it then filters nothing, and a
restart with the same option changes nothing.

## Loopback and the local resolver

The snippet's `output` hook matches loopback traffic too. On systems using
systemd-resolved, every DNS query goes to the stub resolver at
`127.0.0.53:53` - over loopback. The shipped ruleset queues new loopback
flows, and loopback connections a conntrack helper expects, with their own
rules, just above the final queue rules:

```
oifname "lo" ct state related ct status expected queue num 0 bypass
oifname "lo" ct state new queue num 0 bypass
ct state related ct status expected queue num 0
ct state new queue num 0
```

While the daemon runs, it judges them like any other flow: explicit rules
apply, and unmatched local IPC (the stub resolver, CUPS, a local dev
server) is allowed without prompting. While nothing listens on the queue,
`bypass` makes the kernel accept them, so local IPC keeps working when the
daemon is down. That includes the stub resolver's socket, but only for names
it can answer from its cache or local records: its queries to the upstream
servers are new non-loopback flows, so resolving anything else still needs
the daemon. Every non-loopback new flow still meets the fail-closed rule.

`bypass` only covers a daemon that is not listening. A daemon that listens
but whose single worker is stuck (an executable on a hung mount being
hashed, for instance) leaves new loopback flows, local DNS included,
waiting in the same queue; once it fills they drop until the watchdog
restarts the daemon, which takes up to about 90 seconds.

If you load a local copy of the snippet, compare it with the shipped one
after every upgrade: a copy without the loopback rule drops every new
loopback flow whenever the daemon is down, and one with an explicit
`oifname lo accept` skips the daemon for loopback entirely, so loopback
rules never apply.

With `[dns] reverse_lookups = true`, the daemon exempts its *own*
reverse-DNS lookups internally (they would otherwise deadlock the queue); the
loopback rule is about everyone else's DNS.

## Traffic that never reaches the daemon

The `output` chain (and the inbound one) queues `ct state new` and the
connections a conntrack helper expects. Established traffic and ICMP errors
about it are accepted. Two other kinds of packet are settled in the kernel
instead:

- **Link control is accepted.** IPv6 neighbour discovery and MLD, which
  conntrack itself marks untracked, and IGMP membership traffic. Only the
  hop limits (and, for MLD, the sources) the RFCs require match, so these
  stay on the link. Without them IPv6 neighbour resolution and multicast group
  membership stop working; ND and MLD never reach the queue, so no rule
  could restore them.
- **Other INVALID and UNTRACKED packets drop**, including flows an
  explicit `notrack` rule touched (a busy DNS or NTP server's tuning, for
  instance). An `accept` in another table does not override this chain's
  `policy drop`. To keep such flows, load a local copy of the snippet with
  an accept for them above the queue rules (see
  [Changing the shipped ruleset](#changing-the-shipped-ruleset)).

## FTP data, SIP media or TFTP stopped working

A conntrack helper turns what one connection carried (an FTP `PORT` or
`PASV` reply, a SIP offer) into an expected connection. Colony queues the
first packets of such a connection and judges them like a new flow, in both
tables; it does not accept them as related traffic. Helpers come from other
tables: firewalld's `ftp`, `sip` and `tftp` services, an administrator's
`ct helper set`, or `net.netfilter.nf_conntrack_helper=1` on kernels before
6.0. With a helper attached, FTP data and SIP media connections need a rule
or a prompt answer: outbound, a prompt or a rule that covers the program and
the data port; inbound, with the inbound table on, an inbound rule. While
the daemon is down they drop, except outbound loopback ones and inbound ones
to a port that a lasting rule opens by protocol and number.

## Changing the shipped ruleset

`colony-firewall-nft.service` loads
`/usr/share/colony-firewall/nftables-snippet.conf`, and that file starts by
emptying any `table inet colony_firewall` already loaded. The rules of a table
of that name from `/etc/nftables.conf` or a manual `nft -f` are therefore
replaced at boot, whenever the daemon starts (it requires the unit) and on
every package upgrade (which reloads the unit). Carry changes as a local copy
that the unit loads instead:

```sh
sudo install -Dm644 /usr/share/colony-firewall/nftables-snippet.conf \
     /etc/colony-firewall/nftables-snippet.conf
sudoedit /etc/colony-firewall/nftables-snippet.conf
sudo systemctl edit colony-firewall-nft
```

and in the drop-in, override both commands (upgrades reload, so
`ExecReload=` matters as much as `ExecStart=`):

```
[Service]
ExecStart=
ExecStart=nft -f /etc/colony-firewall/nftables-snippet.conf
ExecReload=
ExecReload=nft -f /etc/colony-firewall/nftables-snippet.conf
```

Then `sudo systemctl reload colony-firewall-nft`. Keep the first `table` block
and the `flush table` line at the top of the copy: with them a reload replaces
the rules in one transaction. A copy from 0.11 or earlier starts with
`add table` and `delete table` instead. It still loads, but each reload then
drops the packets that wait for an answer. Upgrades do not touch the copy, so
compare it with the shipped file after each one. The inbound unit takes the
same drop-in with `nftables-inbound.conf`, and one more line, because the empty
`ExecReload=` also clears the command that loads the ports kept open without the
daemon: `ExecReload=-nft -f /var/lib/colony-firewall/inbound-open.nft`.
An inbound copy needs the chain `judge`, which the daemon rewrites; without
it, everything stays on the first queue. With another `[nfqueue] queue_num` than
0, put that number in the chain `judge` of the copy: `cfc inbound on` refuses a
file that queues to another one.

A copy made from 0.9.3 or earlier lacks the output chain's first rule,
`meta mark 0xcfc00002 oifname != "lo" drop`, the three
`oifname "lo" meta skuid 0 meta mark 0xcfc00002 ...` accept lines, the split
of related traffic into the ICMP accept and the expected-connection queue
rules, and the removal of `set fast_allow`. Merge all of them. Without the
accept lines, outbound Reject acts like Deny and the journal shows one WARN,
`sending reject response failed`. Without the drop line, only the daemon's own
address check keeps an outbound refusal that matches a known flow from leaving
the host. Also merge `ct state related tcp flags & (fin | syn | rst) == rst
accept`, which came after 0.11: the kernel's own refusal of an inbound
connection leaves by it. An inbound copy needs the same related/expected
split. The shipped
inbound table also stopped admitting UDP 547 from link-local peers: it admits
only UDP 546 from `fe80::/10`, the DHCPv6 client port.

## Fail-open vs fail-closed matrix

What happens to a **new outbound connection** in each state:

| State                              | Without `bypass` on the final rule (shipped) | With `bypass`        |
|------------------------------------|--------------------------------|--------------------------------|
| Daemon up, nft rule loaded         | Filtered: rules, then prompts, then profile fallback | Same |
| Daemon down, nft rule loaded       | **Dropped. Outbound lockout** (new loopback flows still allowed) | Allowed, unfiltered (silent) |
| Daemon up, nft rule *not* loaded   | Allowed, unfiltered (silent - daemon sees nothing) | Same |
| Daemon paused (`cfc pause`)        | Rules still enforced; only *unmatched* flows pass instead of prompting. Auto-resumes | Same |

With the eBPF layer up, one thing holds in every row: a program a rule
denies outright gets `EPERM` from `connect()`, from pinned kernel state that
outlives the daemon and both tables (see
[Daemon restarts and rule upgrades](#daemon-restarts-and-rule-upgrades)).

Pause has a deadline: it auto-resumes after `[pause] default_secs`
(default 10 minutes) or whatever `cfc pause --for` asked for (at least 1s;
`--for 0` is a usage error), clamped to 24 hours. `cfc status` shows the
resume time, and the pause ends then even if the machine was suspended in
between; if the wall clock was set back, it ends after the granted awake
time. Pause does not widen a tree started with `cfc applications run`.

A new incoming connection, once the inbound table is loaded:

| State | What happens |
|---|---|
| Daemon up | rules, then a question about a program of a person, then `inbound_action` |
| Daemon down or killed | dropped, except on a port that a lasting rule opens by protocol and number, which the kernel accepts without a record |
| Daemon up but stuck | dropped on every port until systemd restarts it, 90 seconds at most |
| Daemon paused | rules still apply, nobody is asked, and the rest gets `inbound_action` |

The two "silent" rows of the first table are the ones that bite: everything
looks healthy (`cfc status` answers, the GUI connects) but no packet is being
judged. `sudo nft list table inet colony_firewall` is the ground truth for
whether the nftables side is on; `cfc status` reports the in-kernel layer
separately.

## Prompt timeouts per profile

When a connection matches no rule, the daemon asks the UI about the program
and waits. Two settings in `daemon.toml` govern what happens when nobody
answers:

- `no_ui_action` - the verdict when **no UI is connected at all** (no
  prompt is even shown).
- `timeout_action` - the verdict when a prompt was shown but **expired
  unanswered** after `prompt_timeout_secs`.

Both are about outgoing connections. One that comes in and gets no answer is
refused, whatever they say.

The named profiles are presets for these three values (and for
`inbound_action`, which is for [incoming connections](incoming.md)):

| Profile  | `no_ui_action` | `timeout_action` | `prompt_timeout_secs` |
|----------|----------------|------------------|-----------------------|
| relaxed  | Deny           | Deny             | 60                    |
| balanced | Deny           | Deny             | 30 (default)          |
| strict   | Deny           | Deny             | 15                    |

No profile permits anything on its own: the presets differ only in how
long a prompt waits and in whether an incoming connection that no rule allows is
rejected or dropped. Only a stored rule, or a person
answering, allows a connection. You can still override either field
explicitly under `[default_policy]`; the point is that nothing does it
for you.

`timeout_action` is `Deny` in every profile on purpose: a prompt you
were shown and did not answer must not become an allow, or connecting
while nobody is at the keyboard is the easiest way through. If you truly
want the old allow-on-timeout behaviour, set it explicitly:
`timeout_action = "Allow"` under `[default_policy]`.

The daemon's timer stops while the machine sleeps. After a suspend, a prompt
can stand at 0 s in the app or in `cfc prompts`; it still takes an answer until
the daemon ends it.

Under `strict`, "the UI wasn't running" means "everything was denied" -
which is the point, but is also why strict on a headless box with no
pre-seeded rules looks exactly like a dead network. See "Prompts never
appear on a headless server" below.

Uncommenting a `[default_policy]` field overrides *that one field* and leaves
the rest of the profile alone - so `profile = "strict"` plus
`prompt_timeout_secs = 30` is strict with a longer window, not balanced. The
profile and every `[default_policy]` field (`no_ui_action`, `timeout_action`,
`prompt_timeout_secs`, `inbound_action`) hot-reload on `SIGHUP`, as do
`[prompts] quiet_secs` and `[provenance] enabled`; every other section needs a
restart. If `daemon.toml` is missing or fails to parse when `SIGHUP` arrives,
the running policy stays and the daemon logs an error. Action values are read
in any case (`deny`, `Deny`, `DENY`); a word that names no action reads as
Deny, with a warning.

## A program is refused without a prompt

Symptom: a program has no network, no rule names it, and no prompt appears.
It is probably in a quiet period. The daemon refuses a program without asking:

- for 10 minutes after "Block for now" (`b` in `sudo cfc prompts`, "Not now"
  in the prompt window or on a notification);
- for 60 seconds after a prompt nobody answered in time, and for 10 minutes
  when the program's next prompt goes unanswered too. Any answer starts that
  count again.

The 10 minutes are `[prompts] quiet_secs` in `daemon.toml`. A value under 60
also shortens the 60 seconds, 86400 (one day) is the most it takes, and 0
switches quiet periods off while it is set. A period that has not ended applies
again if you raise the value before then. `cfc status` shows the value as
`block for now`. With `timeout_action = "Allow"`, an unanswered prompt starts no
quiet period.

List the programs refused without a rule, then settle one:

```sh
cfc blocked                          # your own programs; sudo lists everyone's
sudo cfc blocked allow 1f0a5c7e      # a lasting Allow for the program
sudo cfc blocked block 1f0a --for 2h # any unique start of the id will do
```

`--duration until-restart` is the other choice, and `--for` takes up to 30
days. The app's Blocked programs tab shows the same list with Allow and Block
buttons. Both store a rule about the whole program and end its quiet period. A
prompt that is open about the program ends too, and the rules decide what
waited behind it.

For a program on a path someone other than root can change, the Allow is bound
to the digest of the file that was refused. If the daemon can read the path
and finds other content there now, it stores nothing and says so: run the
program again and answer its prompt.

A rule that covers the program takes effect at once, quiet period or not,
because the daemon reads the rules first. Restarting the daemon ends every
quiet period. An answer that arrives after a prompt timed out ends the quiet
period that timeout started: it allows nothing, but the program is asked about
again at its next connection. "Block for now" ends when its time is up or when
you allow or block the program from the list, and choosing it again starts its
time over.

`cfc pause` lets the program through while it lasts, as it does any connection
no rule decides. A quiet period does not apply to your programs while
`cfc prompts --auto-allow` or `--auto-deny` runs as root, since no person is
being asked.

The reason column of `cfc blocked` reads `blocked for now`, `not answered`, or
`nobody to ask` when no app, tray or `sudo cfc prompts` could show the prompt.
Entries with `in` in the second column are about other machines; their two other
reasons are explained [above](#another-machine-cannot-reach-a-program-here).
`nobody to ask` starts no quiet period: the program is asked about at its next
connection once something is there to show it. The `refused` column counts
refusals, so a connection that the program retries counts each time.

The list is empty after a daemon restart and holds 256 programs, 64 per user,
and 64 entries more about other machines that were refused.
A user with 64 loses the one refused longest ago when another is added. When
all 256 places are taken, the user who lists the most loses theirs. The list
leaves out processes the daemon could not identify and programs started with
`cfc applications run`; `cfc log --action deny` has their refusals.

A program marked `block only` cannot be allowed from the list, because the
content of its file could not be identified (over 64 MiB on a path its user can
write, for one). Allow its connections one at a time when it asks, or see
[hardening](hardening.md#rule-design-principles).

## The prompt window does not appear

The tray is what asks, so look at it first: start it with
`colony-firewall-tray`, or check its autostart entry. While there is no tray, an
open app comes forward by itself. Then look at Preferences > Notifications: the
tray may have been told to ask in another way. It reads the choice when it
starts.

When a notification appears in place of the window, the desktop cannot show it
(GNOME on Wayland), or the window failed. Ask it directly, from a terminal of
that desktop:

```sh
colony-firewall --prompts; echo "exit $?"
```

3 means that the desktop cannot show it, and the line above says why. If it can,
the command waits for prompts and leaves after 30 seconds without one; Ctrl+C
ends it before.

The tray logs the reason too. Quit it from its menu, run `colony-firewall-tray`
in a terminal and wait for a prompt: `the prompt window cannot be shown here` is
the first case above, `the prompt window failed` the second, and the lines of the
window itself are beside them. After three failures in a row, as with the only
screen unplugged, the tray waits a minute before it tries the window again. It
starts the `colony-firewall` that lies in its own directory, whatever `$PATH`
says.

## Prompts never appear on a headless server

There is no GUI to pop them, so the daemon applies `no_ui_action` to
every unmatched flow without asking anyone: a denial under every
profile, which looks exactly like a dead network. This is the intended
behaviour: on a headless box "nobody is connected" is the permanent
state, and allowing would mean the machine has no outbound firewall at
all.

Confirm what you are in:

```sh
cfc status
# prompt policy    30s timeout -> deny, no UI -> deny
```

Inbound SSH is unaffected: the outbound ruleset never queues a session's
replies, and the inbound table judges by your inbound rules and
`inbound_action`, not `no_ui_action`. A login that needs the network (LDAP,
Kerberos, reverse DNS) is the exception; see
[Testing over SSH](#testing-over-ssh-without-locking-yourself-out).

Then pick one of three fixes:

**1. Answer prompts from the terminal.** This is what `sudo cfc prompts`
is for - it subscribes just like the GUI does, so the daemon starts asking
(without sudo the daemon refuses its answers and keeps applying
`no_ui_action`):

```sh
sudo cfc prompts
```

Keys are `a` allow, `d` deny, `r` reject, `b` block for now, `s` skip (let it
time out), `q` quit. After `a`, `d` or `r` comes a duration and, for persistent
answers, a scope. When another machine connects to a program here, `a` is
followed by who may connect (`1` this connection only, `2` the local network,
`3` anywhere) and `d` or `r` by `1` once or `3` always. It works over SSH, and
falls back to line-at-a-time input when stdin is a pipe. A session with a pipe or
a file for its input or its output is not asked about incoming connections. On a
terminal, keys are
ignored during the first second of a prompt that follows a `b`, or a prompt that
ended before you answered it, because they may have been meant for the one
before.

Each prompt is about one program. Connections it opens while the prompt waits
join it, and a line such as `waiting  +12 other connections, 3 processes`
follows each change. An answer that stores a rule settles all the connections
the rule covers. `once` covers the connection shown, and the others come back
as the next prompt.

Run it for a while, answer the traffic you expect, and you have a rule set. For
a bounded unattended window - during a package install, say - `--auto-allow` or
`--auto-deny` answer everything without asking, and `--count N` exits after N
prompts. They answer connection by connection and store no rule. They are never
asked about incoming connections, which are refused when nobody else is there to
ask. A prompt that was already open when the command started is left to whoever
is looking at it, until the program opens another connection; from then on the
command answers that prompt too.

When another UI answers a prompt first, `cfc prompts` closes it with
`closed: answered elsewhere or expired`. A prompt that reaches its deadline
prints `expired (daemon applied deny)`. The program is then in a quiet period,
also when you had pressed `s` (see
[A program is refused without a prompt](#a-program-is-refused-without-a-prompt)).
If your answer arrives after the prompt ended, it prints
`not applied: the prompt was already resolved (answered elsewhere or expired); no rule was saved`
(JSON: `accepted` false). Either way it goes on with later prompts. An answer
that cannot reach the daemon, during a restart for instance, is reported on
stderr as `answer not delivered: ...` and the session goes on. With `--json`,
`--auto-allow` and `--auto-deny` also print
`{"event":"not_delivered","prompt_id":...,"error":...}` for it, and that
prompt does not count toward `--count`. An authorization refusal or any other
error the daemon returns ends an `--auto-*` run with exit 1.

`--json` without `--auto-*` only watches, and is not sent the questions about
incoming connections, which would wait for it. It prints one line per prompt, plus
lines that carry an `event` field: `"event":"updated"` repeats a prompt that
more connections joined, at most once a second, and
`{"event":"resolved","prompt_id":...}` says that it is over.

**2. Pre-seed rules and accept the fallback.** `sudo cfc rules
bundle add system` (also spelled `sudo cfc rules bootstrap-defaults`) covers
the usual system services. `cfc rules bundle list` shows the others:
`web` for installed browsers, `dev` for git/cargo/docker, `updates` for
apt/dnf/flatpak, each scoped to a specific executable, never to a bare
port. Entries whose program is not installed here are skipped and
reported. Add your own with
`sudo cfc rules add`. Anything you did not anticipate still hits
`no_ui_action`.

**3. Change the fallback, deliberately.** `no_ui_action = "Allow"` in
`[default_policy]` makes an unattended box fail open. No profile does
this for you any more, and you should think before writing it: it means
the firewall enforces only what you explicitly wrote down, and every
unanticipated connection, including a payload phoning home, goes out
unasked. Prefer (1) or (2). If you do set it, send `SIGHUP` and it takes
effect without a restart.

Note that `sudo cfc prompts` and the GUI can both be connected at once, and
both see the prompts addressed to you. Delivery is scoped by the uid
that owns the connecting process: you receive prompts for your own
processes, and root receives everything, including traffic with no socket
owner (an in-kernel client such as the WireGuard or VXLAN underlay,
NFS/SUNRPC, CIFS or Ceph). With no
root UI connected, that traffic takes `no_ui_action` at once; run
`sudo cfc prompts`, or write a rule, to decide it. Only a subscriber that
actually received a prompt can answer it, so a verdict from another
user's session is refused with "this prompt was not delivered to you".

One consequence worth knowing on a desktop: prompts for root-owned
processes are only delivered to a root subscriber. With none connected,
they resolve immediately with `no_ui_action` rather than waiting out the
timeout, or 2 seconds after the last change of the program's file if that is
later. If you want to answer those interactively, run `sudo cfc
prompts`. See [hardening](hardening.md) for the full delivery table.

## Reject behaves like Deny

Symptom: a `Reject` answer or rule makes the application hang until its
own timeout instead of failing immediately.

**Check for the capability warning first.** Reject injects a real TCP RST
or ICMP port-unreachable, which needs `CAP_NET_RAW`. The daemon reports a
missing capability exactly once, at startup:

```sh
journalctl -u colony-firewalld -b -g 'raw socket setup failed'
```

```
raw socket setup failed (...); Reject rules will behave like Deny for
those families. CAP_NET_RAW is required - the bundled
colony-firewalld.service grants it.
```

This is non-fatal by design - the packet is still dropped, so the
security outcome is unchanged and only the user experience degrades. If
you see it, you are almost certainly running the daemon outside the
bundled unit, or with an edited unit that dropped `CAP_NET_RAW` from
`AmbientCapabilities` / `CapabilityBoundingSet`.

Reject also falls back to a plain drop in these cases:

- protocols other than TCP and UDP (there is no meaningful refusal to send
  for ICMP), and a packet too short to quote in an ICMP error;
- an outbound refusal while the loaded ruleset predates the
  `oifname "lo" ... meta mark 0xcfc00002` accept lines: after an upgrade,
  `sudo systemctl reload colony-firewall-nft`, and merge those lines into a
  local copy (see [Changing the shipped ruleset](#changing-the-shipped-ruleset)).
  The journal shows one WARN, `sending reject response failed`;
- the flow's address on this host is not one the host holds (read at most
  once a second, so an address added less than a second ago counts as not
  held), including addresses served only by a local route (AnyIP);
- an outbound refusal on a host with VRF devices, where local delivery goes
  through the VRF device and not `lo`, so the snippet drops the `0xcfc00002`
  refusal;
- an inbound refusal to a link-local peer that addressed one of the host's
  global addresses, or a link-local address held on two interfaces;
- `127.0.0.1` reached from off the host with `route_localnet`;
- a datagram sent to a subnet-directed broadcast such as `192.168.1.255`.

[Hardening](hardening.md#deny-or-reject) explains why.

## systemd keeps restarting the daemon

The unit sets `WatchdogSec=30`, and the daemon only sends heartbeats
while its packet worker is making progress. A restart with

```
Watchdog timeout (limit 30s)!
```

in the journal means the worker stopped responding, not that the machine
was idle - an idle worker still wakes every few milliseconds to check
for work, and that counts as progress, so an idle system is never killed. Look
for the daemon's own complaint just before the restart:

```sh
journalctl -u colony-firewalld -g 'NFQUEUE worker unresponsive'
```

Detection is bounded at roughly 90 seconds (a 10s heartbeat interval, a
60s stall threshold, a 30s watchdog). If this recurs, capture
`journalctl -u colony-firewalld -b -1` from before the restart and file
it - a wedged worker is a bug, not a tuning problem. As a stopgap you can
raise `WatchdogSec` with a drop-in
(`systemctl edit colony-firewalld`), but that trades a restarting daemon
for a stalled one, and under the fail-closed nftables rule a stalled
daemon is a dead network.

Restarts *without* a watchdog message are ordinary failures -
`Restart=on-failure` retrying a start that keeps failing, such as a queue
bind or the rule database. See "The daemon exits immediately" above. A
full disk at runtime does not restart the daemon: it costs event-log rows,
which the journal reports as `event log write failed`.

If manual restarts pile on top of the automatic ones, systemd can give up
with `start request repeated too quickly`. Fix the cause, then:

```sh
sudo systemctl reset-failed colony-firewalld && sudo systemctl start colony-firewalld
```

## Some rules are not being enforced

`cfc status` warns on stderr when rules on disk could not be loaded:

```
warning: 2 rule(s) on disk could not be loaded and are NOT being enforced
```

This means the JSON for those rows failed to parse - usually after
downgrading to an older daemon than the one that wrote them. The rows are
**preserved on disk**, never deleted, so upgrading again recovers them.
The ids are named in the journal:

```sh
journalctl -u colony-firewalld -g 'failed to deserialize'
```

0.11.1 and older versions also set aside the rules about incoming connections
that name a program or a user, refusals included: a program you had blocked is
reachable again where another rule opens its port. See [Going back to
0.11.1](incoming.md#going-back-to-0111).

If you need the rule back now and cannot upgrade, delete the offending
row with `sudo cfc rules remove <id>`, giving the full id from the journal,
and re-create it with `sudo cfc rules add`.

The same warning counts **quarantined** rows: rules an older version accepted
that the daemon now refuses. They are not applied, not listed, and preserved on
disk. Whatever their action, these are quarantined: rules that constrain
nothing; rules with a parent executable that name no program; placeholder,
relative or over-long executable paths; inbound rules scoped to a destination
network, inbound rules that name a program or a digest without a uid, and
inbound Allow rules that name a program without saying who may connect; and
`exe_sha256` values of the wrong length or with non-hex characters. Two more are
quarantined only when they are Allow rules: the legacy `other` protocol, and
fields this version does not know (written by a newer version, after a
downgrade), since without them the rule could admit more than it says. The
journal names each one and why:

```sh
journalctl -u colony-firewalld -g 'fails the API boundary'
journalctl -u colony-firewalld -g 'fields this build does not know'
```

When a row was corrected at load and then still quarantined, the reason
starts with `after load-time corrections (...)`. Remove it with
`sudo cfc rules remove <id>` (the full id) and re-create it in a form the
daemon accepts. `sudo cfc rules import --replace` also deletes such rows.

Some rows are corrected in memory instead, and applied: a stored Deny or
Reject that names a program (`--exe` or `--sha256`) and carries a parent
executable loads without it (it was never evaluated); a refusal with the
`other` protocol loads without it; upper-case or space-padded digests from
0.2.x databases are lowercased, so an Allow pinned to such a digest starts
matching. Each correction is logged once per rule (`corrected in memory at
load`), and saving the rule again writes it to disk. A Deny or Reject with
fields this version does not know loads without them. `skipped_rules` in
`cfc status` counts quarantined rows only.

## An Allow rule no longer lets a program through

Since 0.8.0 a Deny or Reject rule scoped to a program (`--exe` or
`--sha256`) wins over every Allow rule that names no program, however many
predicates that Allow has. A broad `allow --protocol tcp --dst-port 443`
therefore no longer admits a program that `deny --exe` refuses, and the
connect hooks may refuse that program outright. To let it through on some
destinations, add an Allow scoped to the same program and those
destinations (`--exe X --dst-port 443`): among program rules the more
specific one still wins. A `/0` network no longer counts when rules are
ranked either, so a rule that relied on `--dst-net 0.0.0.0/0` to outrank
another may now lose the tie to a Deny. `cfc rules list` shows the rules
involved; the hit counters show which one answers.

## A rule is refused, or its lifetime changes

A new enabled Allow whose only scope is a `/0` network (for example `--direction
in --src-net 0.0.0.0/0`) is refused: it would admit a whole address family to or
from every program and port. Add a port, a protocol or a narrower network, or
name a uid or a program. An inbound rule that names a program needs `--uid` too,
and to allow, `--src-net`. Deny, Reject and disabled rules are still accepted,
and stored rules keep loading.

A timed rule (one that lasts a number of seconds) leaves the kernel's table
and the store at its deadline, within one maintenance pass; after a suspend,
within 30 seconds of resume. An edit that makes an existing rule timed, or
changes its number of seconds, starts the new lifetime at the time of the
edit. An edit that keeps the same duration keeps the original start, so
toggling or renaming a timed rule does not extend it. Turning a timed rule
into an always rule in place is still refused. `cfc rules import` of an id
the daemon already has ignores the exported expiry: the same duration keeps
the stored start, and a changed number of seconds runs from the import.

## A prompt says the program could not be identified

Since 0.8.0 a flow whose program is only partly known (no socket owner found,
a binary too large to hash, a process that exited first) is asked about when a
rule naming a program may apply to it, instead of being refused in silence.
The prompt names that rule and says the program could not be fully identified.
An answer without a rule covers the connection shown. When the program's path
is known, a lasting Block can still be stored, and it covers the whole program.
When no process was found, nobody is asked: the flow takes `no_ui_action` (deny by
default), as it does with no app, tray or `sudo cfc prompts` connected, and the
event log shows it with that rule's id and source `default`. A process whose file
the daemon may not read, a ping and a socket of the kernel itself (WireGuard, NFS)
have no name either and are still asked about. Such a prompt stands for one
destination, "Block for now" covers that destination, and `cfc blocked` does not
list it.

The usual rule named is a program Deny or Reject (`deny --exe X`, often one
an earlier "Block this program" answer created): since 0.8.0 it beats every
generic Allow, so a flow from an unknown program no longer passes a generic
Allow it matches while that Deny might be about it. Unattributed UDP under
`allow --uid 1000 --protocol udp --dst-port 53` is the common case. No Allow
rule can settle this. Either scope the named Deny to destinations
(`--dst-port`, `--dst-net`) so it cannot apply to these flows, or make
attribution succeed (below). A `--sha256` Deny without `--exe` does the same
to every image over 64 MiB (Chromium, Electron, VS Code), since any of them
could be the denied one: re-create it with `--exe` as well.

Neither a pause nor the loopback allowance lifts a flow of a known program that
a rule may be about. For an unknown program only a Deny or Reject that may be
about it counts there. If unknown programs are frequent, load the eBPF object,
or find out why attribution fails. Run the daemon with `--debug` (`systemctl edit colony-firewalld`,
then repeat `ExecStart=` with `--debug` appended) and look for:

```sh
journalctl -u colony-firewalld -g 'udp attribution ambiguous|attribution budget expired|table unreadable|identity is incomplete'
```

"udp attribution ambiguous" means sockets of two processes of the same uid
share the flow's local port (typically `SO_REUSEPORT`). Every UDP socket of
the packet's uid on that port counts, whatever its bound address or peer,
because a connected socket can still `sendto()` anywhere and `IP_PKTINFO`
sets any local source address. One program with separate IPv4 and IPv6
sockets on a port (avahi, systemd-resolved on 5353) is attributed. Scope a
rule on the port instead of the program for that traffic.

"attribution budget expired" is about a computer with very many processes or
open files. When the eBPF object is loaded, the kernel tells the daemon which
program opened a connection. Without it (see the line `in-kernel` of
`cfc status`) the daemon looks through the open files of every process, for 50 ms
at most before it lets other connections pass. Up to 0.11 a program that it had not
reached by then stayed unknown, and with several hundred processes that could be
an old service such as systemd-resolved, so no name could be resolved. Since 0.12
the search goes on when the packet comes again, a second later for TCP, and the
journal says once a minute how many connections started late:

```sh
journalctl -u colony-firewalld -g 'started late'
```

The first connection of a program can take a few seconds this way, and the next
ones are quick. A program with more than 6000 open files is the exception: it is
looked at after all the others each time. From about 100,000 open files on, the
search can still end without an answer. The release tarball and, since
0.12.1, the Arch package install the eBPF object, which has neither wait.
Without it, write the rule about the port or the user instead of the program.

Since 0.12 the daemon also asks nothing about a TCP connection whose program has
closed the socket before it was found. Browsers do that with the slower of two
addresses. The packet is dropped, and only the debug log has a line about it.

## Journal lines that look worse than they are

- `verdict for a packet the kernel no longer held (a ruleset reload or a
  device going down flushed it)`, at info level, after
  `systemctl reload colony-firewall-nft`, a firewalld reload or a VPN
  interface going down. The kernel had already dropped those packets. The
  line is written for the first such answer and every 256th after it.
- `process exits are not tracked, so no in-kernel denial is written; the
  packet path enforces every rule`, in the eBPF startup notes. The kernel has
  neither the exit consumer nor an exit tracepoint with `group_dead`, so a
  denial written for a pid could outlive its process. Every rule is still
  enforced, by the packet path.

## "could not remove stale BPF pins" and other pins left refusing

Two journal errors mean a previous daemon's connect programs are still
attached and refusing by rules no daemon updates:

- `could not remove stale BPF pins at /sys/fs/bpf/colony-firewall/v<N>`: a
  daemon that runs the eBPF layer found pins from another eBPF ABI version.
  That version's programs stay attached beside the new ones. `cfc status`
  still shows the running daemon's own in-kernel level, not those pins.
- `could not remove the in-kernel enforcement a previous daemon pinned: ...;
  it keeps refusing by that daemon's rules`: this daemon does not run the
  layer (it is off, the object is missing, or it failed to load) and could
  not remove the pins. `cfc status` shows `in-kernel yes (a previous
  daemon's pins, not steered by this one)`, as it does under `--dry-run`,
  which leaves the pins in place.

Detaching the programs by link id would need `CAP_SYS_ADMIN`, which the
daemon lacks. Stop the daemon, remove `/sys/fs/bpf/colony-firewall` as root,
and start it again, or reboot.

## Where things live

| Thing                   | Path                                        |
|-------------------------|---------------------------------------------|
| Control socket (gRPC)   | `/run/colony-firewall/cfc.sock`             |
| Daemon config           | `/etc/colony-firewall/daemon.toml`          |
| Rules database (SQLite) | `/var/lib/colony-firewall/rules.db`         |
| Ports kept open without the daemon | `/var/lib/colony-firewall/inbound-open.nft` |
| systemd units           | `/usr/lib/systemd/system/colony-firewalld.service`, `colony-firewall-nft.service`, `colony-firewall-nft-inbound.service` |
| nftables rulesets       | `/usr/share/colony-firewall/nftables-snippet.conf`, `nftables-inbound.conf` |
| nftables tables         | `table inet colony_firewall` (chain `output`), `table inet colony_firewall_inbound` (chains `input` and `judge`, loaded while incoming connections are filtered) |
| polkit actions          | `/usr/share/polkit-1/actions/org.projectcolony.firewall.policy` |
| eBPF object (optional)  | `/usr/lib/colony-firewall/cfc-ebpf.o` (`[ebpf] object_path`) |

`cfc` takes `--socket <path>`, and the GUI and tray read the `CFC_SOCKET`
environment variable (an empty value counts as unset), to point at a
non-default socket (useful with `--dry-run` daemons during development).
