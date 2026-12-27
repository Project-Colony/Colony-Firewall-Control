# Hardening guide

This page is for users who already have Colony Firewall Control running
and want to move from "ask me about everything" toward an actual security
posture. It is opinionated and reflects what works in practice on a Linux
desktop, not what's theoretically pure.

## TL;DR

1. Start in `profile = "balanced"`, leave the UI running.
2. Click through prompts for a week. Save persistent rules as you go.
3. Run `sudo cfc rules bootstrap-defaults` to install common system rules.
4. Once the prompt rate drops to maybe 1-2 a day, switch to
   `profile = "strict"` if you prefer a shorter prompt timeout.
5. Audit `cfc rules list` monthly. Remove rules for apps you no longer
   use, and check `cfc log --since 30d` for destinations you did not
   expect.

On a headless machine, substitute `sudo cfc prompts` for "leave the UI
running" throughout - it subscribes the same way the GUI does. Without sudo
the daemon refuses its first answer and it only watches from then on (see
[the control socket](#the-control-socket-and-who-can-talk-to-it)).

## Choosing a profile

| Profile  | No UI    | Timeout  | Window | Use when                                      |
|----------|----------|----------|--------|------------------------------------------------|
| relaxed  | Deny     | Deny     | 60s    | Longer time to answer prompts                  |
| balanced | Deny     | Deny     | 30s    | Daily-driver workstations (default)            |
| strict   | Deny     | Deny     | 15s    | Shorter time to answer prompts                 |

**No profile ever permits a remote connection by itself.** Not on timeout, not
when nothing is subscribed. The presets differ only in how long a prompt
waits for an answer and in whether an [incoming connection](incoming.md) that no
rule allows is rejected (relaxed) or dropped (balanced, strict). Under these
presets, a stored rule or a prompt answer permits remote traffic. Unmatched local
IPC is allowed without prompting.

A timeout means the question *was* put to you and went unanswered; if
that granted access, the cheapest attack would be to connect while
nobody is at the keyboard.

`no_ui_action` is the other half of the same principle, and it used to
break it. Relaxed and balanced answered *allow* when nothing was
subscribed, reasoning that a desktop booting before its session starts
should keep working. That reasoning does not survive contact with a
machine where a session never starts at all: on a headless server, a VM,
anything administered over SSH, `colony-firewall` and the tray never run,
so "nobody is subscribed" is not a window during boot: it is the
permanent condition. Those hosts had no outbound firewall whatsoever.

`no_ui_action` and `timeout_action` remain genuinely different questions.
"Nobody is subscribed" is a property of the machine's state; "you were
asked and did not answer" is a decision you made by not making one. Both
now answer *deny*, for different reasons.

You can still set either to `"Allow"` explicitly under `[default_policy]`
(see below). The change is that nothing does it on your behalf. Neither setting
lets another machine in: an incoming connection that no rule allows and nobody
answers for gets `inbound_action`, which cannot be `Allow`.

The danger in every profile is bootstrap: the units are ordered
before the daemon and `network-pre.target`. Enabled enforcement is required
by NetworkManager and systemd-networkd, so an nft load failure blocks their
startup. Initial daemon failure leaves the table loaded and drops new flows.
This does not cover initramfs networking, already configured interfaces, or
other network managers. Once loaded, every profile denies an unmatched remote
flow that no subscriber is there to answer, and at boot none is, so DHCP, DNS
and NTP need standing rules or the machine cannot even get a lease.
Network managers retrying DNS will look like total network failure.
**Have rules for every always-on system service before you enable
enforcement**, whatever the profile.

`bootstrap-defaults` is intended to bridge exactly that gap: it seeds
the DHCP clients (dhcpcd / NetworkManager / systemd-networkd), the
resolved stub, NTP, package managers, ssh and the answers of avahi-daemon.

## What to allow first

System services that *must* always work:

- `/usr/lib/systemd/systemd-resolved` to port 53 (DNS stub)
- `/usr/lib/systemd/systemd-timesyncd` or `/usr/bin/chronyd` to port 123 (NTP)
- `/usr/lib/systemd/systemd-networkd`, NetworkManager or dhcpcd (DHCP to UDP
  67, DHCPv6 to UDP 547)
- Your VPN client if any. Kernel WireGuard sends its encrypted UDP from a
  socket with no owning process, so that traffic reaches the queue with no
  uid: only a root UI is asked about it, and with none connected it takes
  `no_ui_action`. Add a rule for the peer's address and UDP port
  (`--dst-net <peer>/32 --dst-port <port> --protocol udp`), or answer it with
  `sudo cfc prompts`. Split-DNS resolvers need their own rules too.

User-side conveniences that hit the network constantly:

- Package manager: `/usr/bin/pacman`, `/usr/bin/paru` -> :443 (`makepkg` is a
  script: the connections come from the `curl` or `git` it runs)
- Web browser: `/usr/lib/firefox/firefox`, `/opt/google/chrome/chrome` -> :443, :80
- IDE / editor: depends, but many phone home for telemetry - decide per app

You can install the system service rules with one command:

```sh
sudo cfc rules bootstrap-defaults
```

This is idempotent: it skips the rules it installed earlier and identical
same-named rules seeded before 0.7.0. A different rule with one of its names
stops it before anything changes.

Other machines need less. On a desktop, `.local` names (UDP port 5353 from the
local network), and SSH if you use it: both are proposed when you switch on the
filter for [incoming connections](incoming.md). Prefer "local network" to
"anywhere" for everything else.

## What to *deny* first

Start with executable rules for unwanted telemetry or resolver clients, and
numeric `dst_net` scopes for endpoints whose addresses you manage. An IP scope
matches addresses, not a website: shared hosting and address changes require
an explicit policy review.

### DNS names are diagnostic only

New rules and imports cannot use `dst_host`. Neither observed DNS answers nor
forward-confirmed PTR records establish the hostname an application intended
to contact, or enumerate all names associated with an address.

Legacy hostname rules keep their scope and priority. When their other known
predicates are compatible, their uncertainty refuses the flow before a lower
Allow, pause or prompt can admit it. Replace these rules explicitly with
executable or numeric scopes; a legacy hostname Allow no longer grants access.
The editor requires the old hostname to be removed before saving a replacement.
Such a rule cannot be disabled either, since a toggle sends the hostname back
and the daemon refuses it: edit or delete it (`sudo cfc rules remove <id>`). Its
refusals are logged as the default policy, so the daemon names every enabled
legacy hostname rule in a warning at startup.

CLI and GUI destination presets use the observed numeric endpoint, as `/32`
for IPv4 or `/128` for IPv6, and label it as an IP. They do not turn a domain
into a permanent IP rule.

Host names only label flows in prompts, the live feed and the log. They come
from two places:

- **Reverse lookups, off by default.** With `[dns] reverse_lookups = true`
  in `daemon.toml` (restart to apply), the daemon looks up the PTR name of a
  newly allowed destination and keeps it only when a forward lookup of that
  name returns the same address. Each lookup is two or three queries the
  daemon sends to the system resolver in clear text, even when the program
  itself used encrypted DNS. Refused flows start no lookup, an address that
  already has a fresh observed name (below) is not looked up, and at most
  eight lookups run at once. A confirmed name wins over an observed one.
- **Observed answers**, with the eBPF layer up (next section).

#### Observed answers, with the eBPF layer up

The ingress hook copies DNS-shaped UDP responses received from source port 53.
It does not validate a resolver transaction, sender or question, so any host
that answers from port 53 can plant a name. When no confirmed PTR name exists,
an observed name labels the flow, sent with `dst_host_verified = false`, and
it never decides a rule. The GUI marks it "(unverified name)" in prompts, the
live feed and the Stats tab; `cfc prompts` and the tray's bubbles say
"unverified hostname"; `cfc live` shows the address in its table, and its
`--json` output carries `dst_host` and `dst_host_verified`. The event log
(`cfc log`, `ListEvents`) stores confirmed names only. Observed entries keep
the record's TTL, clamped to 60s..1h. A name with anything but ASCII letters,
digits, `-`, `_` and `.` is dropped, so a crafted answer cannot print text
that looks like the address or trust label shown beside it.

## Deny or Reject?

Both stop the connection; they differ in what the application sees.

| Action   | Kernel verdict | Application sees                          |
|----------|----------------|-------------------------------------------|
| `Deny`   | DROP           | Nothing. It hangs until its own timeout.  |
| `Reject` | DROP + refusal | Connection refused / port unreachable, immediately. |

`Reject` injects a TCP RST for TCP flows and an ICMP (or ICMPv6)
port-unreachable for UDP. Prefer it for anything interactive: a browser
that gets an instant refusal shows an error, while a dropped connection
spins for 30 seconds and users blame the network. Prefer `Deny` when you
would rather not tell the other end anything at all - though for
*outbound* filtering the "other end" is a local process you already
control, so this matters less than it does on an inbound firewall.

Two caveats, both real:

- **`Reject` needs `CAP_NET_RAW`** to open the raw sockets it injects
  through. The bundled unit grants it. Without it the daemon logs one
  warning at startup and every Reject silently behaves like a Deny:

  ```
  raw socket setup failed (...); Reject rules will behave like Deny for
  those families. CAP_NET_RAW is required - the bundled
  colony-firewalld.service grants it.
  ```

- **Reject applies wherever the action comes from** - a saved rule, a
  prompt you answered, or `no_ui_action`/`timeout_action = "reject"` in
  `daemon.toml`. The verdict carries the action verbatim to the
  datapath, so a stored Reject rule refuses exactly like an interactive
  one.

**Where a refusal may go.** The refusal packets carry a socket mark that the
snippet accepts only from root's raw sockets. A refusal for an inbound flow
carries `0xcfc00001` and goes back to the remote peer. A refusal for an
outbound flow goes to a local program and carries `0xcfc00002`: the first
rule of the output chain drops that mark on any interface but `lo`, before
any conntrack accept, and the later accept rules take it only with
`oifname "lo"`. On top of that, the daemon sends a refusal only when the
flow's address on this host is one the host holds (read with `getifaddrs` at
most once a second; loopback always counts); otherwise the packet is dropped
as with Deny. Without both, an unprivileged IPv6 program could bind a source
address the host does not hold (`IPV6_FREEBIND`) and have the daemon send the
refusal, with up to 1232 bytes of its datagram quoted, to that address.

Reject therefore acts like Deny in these cases:

- an outbound refusal on a host with VRF devices, where local delivery goes
  through the VRF device and not `lo`;
- addresses served only by a local route (AnyIP);
- an address added less than a second ago;
- an inbound refusal to a link-local peer that addressed one of the host's
  global addresses, or a link-local address held on two interfaces (an IPv6
  link-local refusal leaves through the interface that holds the host's own
  link-local address, and is dropped when that cannot be told);
- `127.0.0.1` reached from off the host with `route_localnet` set;
- a datagram addressed to a subnet-directed broadcast such as
  `192.168.1.255:137`, which gets no refusal at all.

## Rule design principles

**Prefer narrow scopes.** A rule that only matches `exe + dst_port +
protocol` is much safer than `exe` alone - if a process is later
compromised, the attacker still can't pivot to arbitrary destinations.

**A program Deny beats a generic Allow.** A Deny or Reject rule scoped to
a program (`--exe` or `--sha256`) wins over every Allow rule that names no
program, however many other predicates that Allow carries: `deny --exe
/opt/agent` holds even next to `allow --protocol tcp --dst-port 443`. Among
rules that name a program the more specific one still wins, so an
`allow --exe X --dst-port 443` carves an exception out of `deny --exe X`.
A `/0` network (`--dst-net 0.0.0.0/0`) does not count as a predicate when
rules are ranked, and a new enabled Allow scoped only by one (`--direction in
--src-net 0.0.0.0/0`) is refused: add a port, a protocol or a narrower
network, or name a uid or a program.

With the eBPF layer up, a program Deny is also enforced in the kernel, where
`connect()` fails with `EPERM` (see the [architecture](../internals/architecture.md#the-ebpf-layer)).
A Deny or Reject that names a destination, ranked above it, does not switch
that off: every flow of the program is refused either way. An Allow that
names the program and is ranked above the Deny does keep the program out of
the kernel's table. That covers one that names a destination (the
`allow --exe X --dst-port 443` exception above), since only the packet path
can tell which flows it opens. It also covers one pinned to a digest
(`allow --exe X --sha256 H`), because the kernel side has no digest to
compare. While the daemon runs, the packet path still applies the Deny to
every flow the Allow does not cover.

**A rule about incoming connections names a program or a port.** One that names a
program (`--direction in --exe X --uid U --src-net local`) covers all its ports,
and no other program that takes one of them over. It follows the path: a new file
there inherits it, unless `--pin-hash` ties the rule to the content of the file.
The Allow buttons do that for a file that its user can change. The daemon applies
such a rule, so it lets nobody in while the daemon is down. One that names a protocol and a port,
and no program, opens the port to whatever listens there, and the kernel keeps it
open while the daemon is down. Use the second kind for SSH and for services, the
first for programs of your own. Neither `local` nor `any` counts as a predicate
when rules are ranked. Beside a refusal of the same port, an Allow with `local`
lets nobody in; name the network there. A refusal that names a program or a user
does not stop ping, nor announcements sent to everybody by multicast.

**A rule's uid is the filesystem uid.** The packet path matches `--uid`
against the uid the kernel reports with each queued packet: the filesystem
uid of the process that created the socket, taken when it was created.
The in-kernel verdicts read the process's filesystem uid too (the fourth
field of the `Uid:` line in `/proc/<pid>/status`), so a setuid-root program
a user runs, such as `mount.nfs` or `sudo`, counts as uid 0 on both paths.
A privilege drop still separates them. The kernel's verdict for a process
is written at exec and on each rule change, from the uid the process has at
that moment, while a socket keeps the uid of its creator. A daemon that
opens a socket as root and then calls `setresuid()` sends from it as uid 0
on the packet path, but after the next rule change the in-kernel verdict
uses its new uid. A Deny that names the new uid can then make that socket's
`connect()` fail in the kernel, although the packet path, which sees uid 0,
does not apply that Deny.

**Watch the hit counter.** `cfc rules list` shows `hits` per rule. A rule
with zero hits after weeks of use is probably obsolete or wrong.

**Stable paths matter.** Symlinks like `/usr/bin/python` may point to a
different binary after an interpreter upgrade. When in doubt, target the
real path under `/usr/lib/...` or pin by SHA-256 (`scope.exe_sha256`).
Rules name the file `/proc/<pid>/exe` reports, and nothing re-resolves a
stored rule: `/usr/bin/python -> python3.13` has to be written as
`python3.13`, and that rule stops applying when the link moves to the next
interpreter, which costs more for a Deny than for an Allow. A rule saved
before alias validation existed, or whose target a package update later
turned into a symlink, stays inert until it is edited to name the target.

**Prompts bind an Allow to the binary where its path cannot be trusted.**
A lasting Allow is saved by path only when the daemon confirmed that the path
names the running image (see [Mount namespaces](#in-detail) below) and the
file is root-sealed on a host mount without `nosuid`. Any other Allow is saved
with the SHA-256 of the image the prompt showed, so replacing the file does
not inherit the rule. That includes a program on a path a non-root user can
write, one that runs in a mount namespace of its own (Flatpak, a container),
and every program under `/opt` or `/usr/local` on layouts that mount them
`nosuid`. The prompt says which, and the answer says what was stored. Two
boundaries are drawn on purpose. Denies never bind to a hash: a hash-bound
Deny is one file swap away
from covering nothing, while a path-bound one covers whatever sits there
next. And `cfc rules add` does not bind on its own: an explicit command
stores what it says, and `--pin-hash` asks for the binding, since a package
update invalidates a hash-bound rule.

**An icon names an installed application, and its absence proves nothing.** The
app and the tray show one only when the path is root-sealed and confirmed as
above, and an entry in `/usr/share/applications` or
`/usr/local/share/applications` starts that file, or starts a wrapper of the
same file name that no other entry shares and that lies in a command directory
such as `/usr/bin` or beside the program. The entry, the icon file, and every
link and directory on the way from the entry to the program have to be
root-sealed too: whoever can move a link could lend Firefox's icon to
`/usr/bin/curl`. A copy of Firefox in a home directory, or in an `/opt/firefox`
that its user owns, gets the icon of Colony Firewall, and so does a packaged
application whose icon exists only as SVG or outside the hicolor theme and
`/usr/share/pixmaps`. That icon beside a program says nothing about it, neither
that it belongs to Colony Firewall nor that it is safe.

**Executables over 64 MiB have no digest.** The daemon does not hash an
image larger than 64 MiB, and Chromium, Electron apps and VS Code are
usually past it. For such a program:

- `cfc rules add --pin-hash` refuses the file. A digest supplied another way
  (`--sha256`, an import) is stored but can never be compared, so a rule
  carrying one, Allow or Deny, cannot be decided for the program. Wherever
  its other fields match and the rules below it would answer differently,
  the program's flows are prompted, naming that rule, and take
  `no_ui_action` when no UI is connected. A `--sha256` Deny without
  `--exe` therefore holds every such image open under every generic Allow
  (any of them could be the denied one); give it `--exe` too, so other
  programs are decided by path.
- On a root-sealed path (root-owned, with root-owned ancestors, as a package
  installs it, on a host mount without `nosuid`), confirmed to name the
  running image, nothing else changes: a lasting Allow is saved as a path-only
  rule.
- Anywhere else (under a home directory, a user-writable `/opt` tree, a
  `nosuid` mount, a path the daemon could not confirm), an Allow cannot be
  bound to the image, so no lasting Allow is saved. The app and the tray say
  why and offer an Allow for the connection shown instead. Each process of the
  program gets a prompt of its own, which holds the connections that process
  opens in the meantime. An Allow there covers that process and the
  destination shown, and its other destinations are asked about next. A
  lasting Block can still be saved. On a path the daemon confirmed,
  a hand-written path-only rule (`sudo cfc rules add --exe <path>`) works,
  but whoever can write that file inherits it. Installing the program
  root-owned is the better fix.
- On a path the daemon could not confirm (a Flatpak `/app` path, for
  one), neither of those works: a path-only Allow is never applied to an
  unconfirmed path, and the image has no digest to pin. The only Allow that
  applies is one that names no program, scoped by destination and port
  (`sudo cfc rules add --action allow --dst-net <server>/32 --dst-port 443 --protocol tcp`,
  or the app's rule editor after polkit authorization). It opens that
  destination to every program, or to every program of one user with
  `--uid`. A program run in the host's mount namespace, from one of its
  mounts, has a path the daemon can confirm.

**Incomplete identity is asked, not refused.** A flow whose executable,
uid or digest is unknown (unattributed UDP, an expired attribution budget,
a process that exited first) cannot be checked against a program rule. When
such a rule and the rest of the rule set disagree, the flow is prompted
with the identity shown as unknown; with no UI connected it takes
`no_ui_action`. That is Deny on every shipped profile. If you set
`no_ui_action = "Allow"`, a `deny --exe` rule no longer holds on a machine
nobody is watching: a program can make its own UDP attribution ambiguous
(binding a port another of its user's sockets shares) or exit before
`/proc` is read, and its flow then gets the permissive fallback. Keep
`no_ui_action` at Deny where program denies matter.

A flow the daemon traces to a
[confined application tree](first-run.md#explicit-application-confinement)
is never prompted. When its program cannot be identified, a rule that could
refuse it (a program-scoped Deny or Reject that may match) refuses the flow,
even to a peer the tree's manifest approves. An Allow that cannot be decided
because the identity is incomplete changes nothing there: the manifest
decides. A legacy hostname rule that cannot be decided still refuses, Allow
or not. The program is the executable of the process holding the socket:
the command, or a program it runs, a script's interpreter included. When
that executable's path names a different file on the host (the runtime's
`/usr/bin/python3` while the host has its own), the program is unidentified.
Keep the tree's executables, interpreters included, at paths that do not
exist on the host, such as `/app/program`.

## What this firewall does *not* protect against

Normal mode follows the desktop application firewall model of OpenSnitch and
Windows Firewall Control. It filters new tracked IP flows using socket
attribution. [Explicit application confinement](first-run.md#explicit-application-confinement)
is a separate launch mode. It is a detection and consent layer, not a
containment boundary.

### Limits, not bugs

These are properties of the design, not defects waiting for a fix. They are
stated here before anyone relies on the product, because the failure mode of
*not* saying them is someone believing they are protected when they are not.

**CFC is a detection and consent layer. It is not a containment boundary.**
SELinux is a containment boundary. The two are not substitutes.

CFC decides new tracked outbound flows when its table is loaded, including
connections a conntrack helper expects (see below). This scope excludes
established traffic and ICMP errors about it, local relays, inherited or
passed sockets, and packet-layer traffic. It is application consent, not
domain or process containment.

What defeats it completely:

| Limit | What it means |
|---|---|
| **Root** | Narrower than it was, and still open. `nft delete table` no longer lifts the denials the eBPF layer holds in the kernel (programs denied outright): those need `rm -rf /sys/fs/bpf/colony-firewall` as well. Rules that name a destination, port or protocol, and anything not yet decided, still fall through to a ruleset root can flush. CFC *is* root; it cannot confine root. |
| **Code inside an allowed process** | A browser extension, a script under an allowed interpreter, `ptrace`/`LD_PRELOAD` injection. Structural to every application firewall. Making Allow persistent (`72964b5`) improved usability and widened this. |
| **Loopback** | `oifname "lo" ct state new queue num 0 bypass`: the daemon judges new loopback flows while it runs (unmatched local IPC is allowed without prompting), and they are allowed unfiltered while no daemon listens, so local IPC survives a dead daemon (the systemd-resolved stub answers from its cache; its upstream queries are not loopback). In that window explicit loopback Deny rules are not enforced, nothing is logged, and a loopback connection opened then keeps its authorization once the daemon is back. Anything that can reach a local service which egresses is attributed to that service. |
| **DNS tunnelling** | The resolver must be allowed for anything to work. CFC *observes* answers and shows them as unverified names, which never satisfy a rule; it does not inspect or block queries. |
| **Inherited or passed socket descriptors** | Existing connection authorization is not rechecked for each sending executable; socket attribution is ambiguous when ownership is shared. |
| **A reused UDP or ICMP tuple** | Conntrack keys on addresses and ports, not on the socket. Within the conntrack timeout (30 s for UDP, 120 s once it is a stream) any process of any user can bind the source port an allowed program just closed and send to the same peer: its packets are established traffic and never reach the daemon. The peer is still one an allowed program contacted; the program and user are not checked. |
| **CAP_NET_RAW packet sockets** | Packet-layer egress can bypass the IP OUTPUT hook. Layer-2 confinement is outside the shipped rules. Docker grants `CAP_NET_RAW` to containers by default. |
| **Code inside the official app or tray** | The daemon accepts changes only from root and the installed, sealed app and tray, checking the running process. Code already running inside them is the app: a self-unmapping `LD_PRELOAD` payload living in anonymous memory, synthetic input clicking the GUI (X11, XWayland, and Wayland compositors that offer virtual-keyboard to every client), a same-user program that takes over the notification server and answers the prompts the tray shows there, a connection handed back into the app over D-Bus (a race, repeatable), and code patched in by a parent tracing it from exec before it seals itself (deterministic under the default Yama `ptrace_scope = 1`; scope 2 closes it, the daemon warns at startup). Setgid binaries trusted by connect-time gid would close the preloaded payload, the handed-back socket and the tracing route; not done. See [what this still trusts](#the-control-socket-and-who-can-talk-to-it). |
| **Prompt fatigue** | Reduced, still open. A program raises one prompt whatever the number of its destinations, and "Block for now" keeps it from raising another for 10 minutes. A malicious installer can start thirty programs, or thirty copies of itself, and each one gets a prompt; that trains the user to click Allow. |

And one tradeoff worth stating plainly: the ruleset is **fail-closed for
everything except new loopback flows, which are allowed while no daemon
listens** (the final `ct state new queue num 0` has no `bypass`). Killing the
daemon drops all new non-loopback outbound traffic. That is the right choice
for confidentiality and the wrong one for availability: anything that can
crash the daemon takes the machine's network with it. See
[fail-open or fail-closed](#fail-open-or-fail-closed).

Since `c281edb` that cuts both ways in the daemon's favour: with the eBPF
layer up, the pinned `cgroup/connect4|6` programs keep refusing denied
programs while the daemon is down, so a crash no longer converts a deny into a
maybe. It converts everything else into a drop, which is the same tradeoff as
before.

The kernel only recognizes a denied program started after the daemon died by
the exact path string passed to `execve()`, which has to be the canonical path
the rule names. Another spelling of the same file starts it without a refusal:
`/bin/curl` on a merged-`/usr` host, `/usr//bin/curl`, `../bin/curl`, a
symlink, `./curl` or `fexecve()`. With the nftables table still loaded, such a
process can reach only loopback services (the `lo` rule's `bypass`); with the
table deleted as well, it reaches anything. While the daemon runs it judges
every process by the image `/proc` shows, so no spelling gets past it.

### In detail

Each limit above in more detail, and the ones the table does not list:

- **Anything from root**: `/usr/bin/colony-firewalld` itself is trusted,
  and so is any other root process. Use this firewall alongside, not
  instead of, traditional access controls. Denials the eBPF layer holds in
  the kernel (programs denied outright) survive `nft delete table` and a
  killed daemon; removing them also takes `rm -rf /sys/fs/bpf/colony-firewall`
  with the daemon stopped (a daemon that starts with the layer on pins them
  again, and one that starts with `[ebpf] enabled = false` removes them).
  Rules that name a destination, port or protocol live only in the nftables
  path, so flushing the ruleset lifts them.
- **Code inside an allowed process**: a browser extension, a script under an
  allowed interpreter, or code injected with `ptrace` or `LD_PRELOAD` speaks
  with the program's identity and gets its rules. Every application firewall
  shares this, and a lasting Allow widens it.
- **Prompt fatigue**: prompt after prompt trains whoever answers them to
  click Allow. When the daemon asked per destination, ten Firefox prompts in a
  row, all denied, were seen to cost the browser its network. It now asks once
  per program and user, and "Block for now" refuses the program without a
  prompt for 10 minutes. A program is told apart by its path and digest, so
  one that writes copies of itself and starts them still raises a prompt for
  each, up to 128 open at once per user. Write rules for the
  programs you know in advance (a [profile](profiles.md), `cfc rules add`).
- **eBPF / unprivileged user namespaces**: a sufficiently privileged user
  can bypass NFQUEUE entirely with `unshare -rn` and a custom net namespace.
- **Local relays and DNS**: while the daemon runs, explicit rules apply to
  new direct loopback flows and unmatched local IPC is allowed without
  prompting. While no daemon listens on the queue, new loopback flows are
  allowed unfiltered (`bypass` on the `lo` rule only): an explicit loopback
  Deny or Reject rule is not enforced in that window, nothing records those
  flows, and a loopback connection opened then keeps its authorization once
  the daemon is back. An authorized local
  resolver or proxy can relay remote traffic, which is attributed to that
  service. CFC cannot establish the originating application's identity from
  remote flows delegated through AF_UNIX or D-Bus brokers. Existing local
  connections retain their authorization. Hostname rules and observed answers
  do not isolate DNS queries.
- **Inbound-initiated connections**: while incoming connections are not filtered
  (`cfc inbound` says so), one that a remote peer opens is never queued: its
  replies are established traffic. A program that outbound rules deny still
  answers on any port it listens on. Switch the filter on to decide those flows.
- **Inherited or passed sockets**: established traffic, and ICMP errors
  about a judged flow, keep that flow's authorization. An inherited or passed
  descriptor is not reauthorized for each sending executable. Current
  descriptor ownership and validated eBPF hints reduce false attribution;
  neither proves which process sent a packet. For UDP, every socket of the
  packet's uid on the flow's source port is a candidate sender, whatever its
  bound address or peer (a connected socket can still `sendto()` anywhere,
  and `IP_PKTINFO` sets any local source address), and one process must hold all
  of them. A program that sends a datagram and closes its socket before the
  daemon reads the socket tables can still be attributed to another process
  of its user that holds the same port: the closed socket has already left
  `/proc/net/udp` and `udp_diag`.
- **A reused UDP or ICMP tuple**: conntrack keys a UDP flow on its addresses
  and ports, and an echo on its addresses and id, not on the socket. After an
  allowed program closes its socket, the entry stays established for 30 s by
  default (`nf_conntrack_udp_timeout`), or 120 s once it counts as a stream.
  A process of any user that binds the freed port (1024 or above needs no
  privilege) and sends to the same peer in that window matches the entry:
  no attribution, no rule, no prompt and no event row, and its traffic keeps
  the entry alive. It cannot reach a peer no allowed program just talked to.
  ICMP echo should behave the same, for a ping socket that binds a chosen
  echo id where `net.ipv4.ping_group_range` admits its group; that variant
  has not been tested.
- **Connections a conntrack helper expects**: the first packets of an FTP data
  connection, SIP media, TFTP or PPTP GRE that a helper set up are queued and
  judged like a new flow, in both tables. Helpers come from other tables
  (firewalld's `ftp`, `sip` and `tftp` services, an administrator's `ct helper
  set`, or `net.netfilter.nf_conntrack_helper=1` on kernels before 6.0). With
  one attached, those connections need a rule or a prompt answer: outbound, one
  that covers the program and the data port; inbound, while incoming connections
  are filtered, an inbound rule or an answer. While the daemon is down they
  drop, except outbound loopback ones and inbound ones to a port that a lasting
  rule opens by protocol and number.
- **Mount namespaces and same-user code**: a process reports its executable
  path as its own mount namespace sees it. When that path names a different
  file in the daemon's view (a container's or `unshare -rm` user's
  `/usr/bin/curl`), the executable is reported as unknown, so path rules for
  the host's file do not match it on the packet path, and the daemon writes
  no in-kernel deny for it. The kernel's connect hooks can still refuse it.
  With the eBPF layer up, the exec program judges a new process by the path
  string passed to `execve()`, with no namespace check, and refuses it when
  the kernel's table holds a host Deny for that path. While the daemon runs,
  it clears that refusal when it reads the exec record, so only a
  `connect()` made before then fails. If the record is lost (the exec ring
  overflowed), the refusal stays until the process exits or a rule changes.
  While no daemon runs, it lasts as long as the process. A path the daemon
  cannot stat (a Flatpak `/app` path, a path that exists only in a
  container, a path a user mounted
  in a namespace of their own, or a path under `/home`, `/root`, `/run/user`
  or `/tmp` hidden by the daemon's `ProtectHome` and `PrivateTmp`) counts as
  confirmed only when the process shares pid 1's mount namespace and its image
  sits on a mount of that namespace. Otherwise the path is shown, and Deny
  rules and hash-pinned rules still match it, but a path-only Allow does not:
  the flow is prompted. An Allow answered at that prompt is bound to the
  image's digest, so it is asked again after each update of the program. To
  allow such a program without prompts, pin its hash. An image over 64 MiB
  has no digest to bind or pin, so only an Allow that names no program
  applies to it (see the 64 MiB limit under
  [rule design principles](#rule-design-principles)). Code already running as
  a user can also borrow an allowed program's identity by running it with
  chosen arguments or with `LD_PRELOAD`, which a hash pin does not prevent.
  An image deleted while it runs is matched by the path it had (an upgraded
  program keeps its rules), which the daemon cannot check against anything.
  Only a process in the daemon's own user namespace, running an image from a
  mount of its own mount namespace, gets that path. One in another user
  namespace (`unshare -U`, a rootless container), or one running an image
  through another namespace's mount (`/proc/<pid>/root`, a passed
  descriptor), keeps the `" (deleted)"` suffix, so its rules stop matching
  until it restarts. A setuid mount helper such as setuid `bwrap` lets a
  user present a path that way too. Path-only Allows keep matching a deleted
  image only for a process in pid 1's mount namespace. A systemd service with
  a mount namespace of its own (`ProtectSystem`, `PrivateTmp`, `ProtectHome`;
  on Arch this includes systemd-resolved, systemd-timesyncd, NetworkManager
  and avahi-daemon) that keeps running its old image after an upgrade keeps
  its path, but the path is unconfirmed until the service restarts: its
  path-only Allows stop deciding, and its flows are prompted or take
  `no_ui_action`. Deny and hash-pinned rules still apply. Restart the service
  after the upgrade, or pin its hash. Digests and the root-sealed test trust
  what the filesystem reports: on a FUSE filesystem the daemon can read
  (`user_allow_other` in `/etc/fuse.conf`), the user who mounted it controls
  both. An image the daemon cannot open at all, such as
  an AppImage or anything on a FUSE mount without `allow_other`, has no
  executable identity, so an Allow scoped to its path never applies to it.
- **Raw and packet sockets**: applications with `CAP_NET_RAW` can use AF_PACKET
  outside the shipped `inet OUTPUT` hook. Raw IP packets can coincide with
  another socket's tuple even when TCP matching is strict. Tuple and inode
  checks do not prove raw packet provenance or provide layer-2 containment.
  Docker grants `CAP_NET_RAW` to containers by default, so a
  `--network=host` container can send frames on the host's interfaces this
  way; run workloads CFC should govern with `--cap-drop NET_RAW`.
- **DNS-over-HTTPS embedded in browsers**: the firewall sees the outer HTTPS
  flow. Domain isolation requires an application-aware proxy or separate containment.
- **Container traffic**: Docker / Podman / LXC route through their own
  bridges. You need to enqueue their veth interfaces explicitly in nftables.

### Incoming connections

What the filter described in [Incoming connections](incoming.md) does not do:

- **It does not prove who connects.** The address on a card and in the log is the
  one in the packet. For UDP any machine can write another one there; for TCP the
  question comes before the handshake that would prove it.
- **A program can lend its socket.** A program of yours can hand a listening
  socket to another program of yours that is allowed, and be reached under its
  name. Several programs that hold the same socket all have to be allowed. The daemon
  looks for new holders every 10 seconds, so for up to that long after a socket was
  handed over, the rule of the first program lets callers reach the second. For a
  connection that waited behind a question it looks again at once. A program that
  hides its copy (in a message between processes, in an `io_uring` table, or in a
  descriptor table that one thread has for itself) leaves only the other holder
  visible.
- **A listener kept only in `io_uring` has no name.** `/proc` does not show who
  holds it, so nobody is asked and no rule about the program matches. A rule
  about the port opens it, unless a refusal could be about its program.
- **UDP is judged at the first datagram.** Once the program has answered, the
  exchange is established traffic. Another program that takes the port in the
  meantime receives the rest, until conntrack forgets the exchange. Blocking the
  program does not end it either.
- **Announcements reach every listener.** The kernel gives a multicast or
  broadcast datagram to each program on the port. When a rule allows one of
  them, a blocked program on the same port hears it too.
- **A device this computer has just asked can answer.** For 6 seconds the port
  that sent a multicast question takes answers from any private address, a
  refused device included. A program that serves on a port above 32767 and
  announces itself to another port opens its own port that way.
- **A flood closes what only a program rule opens.** Above
  [the limits](incoming.md#floods), such a port is closed to everybody. On a port
  that a rule opens by protocol and number, what exceeds them gets in without a
  record. A flood that fills the kernel's connection table (`nf_conntrack_max`) stops new
  connections of every kind.
- **A Block reaches the kernel's own list with a delay.** When a program you have
  blocked starts to listen on a port that another rule opens by protocol and
  number, up to a minute passes before that port stops being kept open without
  the daemon. If the daemon is already down, a blocked program that takes the port of a stopped
  service of root is reachable there.
- **Nothing counts what gets in while the daemon is down.**
- **Without its state folder there is no filter.** At a boot in which
  `/var/lib/colony-firewall` does not exist, for example because its disk is missing,
  the unit leaves the table out and every incoming connection gets in, see [While the
  daemon is down](incoming.md#while-the-daemon-is-down). Whoever can detach that disk
  can open the computer that way. Without `nofail` on its line in `/etc/fstab`, the
  computer does not finish a boot without the disk.

### Next to other tools

None of these substitutes for another:

- **SELinux / AppArmor** are mandatory access control in the kernel, covering
  the whole syscall surface and confining root. They are strictly stronger as
  enforcement. CFC answers a question they do not: which program, to which
  destination, decided interactively.
- **A hypervisor firewall such as Proxmox `pve-firewall`** evaluates in the
  kernel with no userspace round trip; the NFQUEUE model is the wrong shape for
  a hypervisor's connection rate, and it has no idea which process opened
  anything.
- **UTM appliances** cover the network perimeter: IDS/IPS, content filtering,
  VPN, captive portal, and devices that cannot run an agent. A C2 channel over
  443 to a reputable CDN passes a content filter and is what CFC catches;
  the traffic of an IoT device is what they catch and CFC cannot.

## The control socket and who can talk to it

The daemon runs as root and drives the packet filter, so its control
socket (`/run/colony-firewall/cfc.sock`) is the entire attack surface.
Two layers guard it.

**Layer 1 - the socket file.** After bind, the daemon chowns the socket
to `root:colony-firewall` and then chmods it 0660, in that order, so it
is never briefly readable by the wrong group. The kernel refuses
`connect(2)` to anyone outside the group. To run the GUI or `cfc` as your
regular user:

```sh
sudo usermod -aG colony-firewall $USER
```

then log out and back in for the group to take effect.

If the group does not exist the daemon does **not** fail to start. It
warns, leaves the socket root-only (0600), and only a root `cfc` can
connect - the UI will report a permission error. Create the group with
the shipped `sysusers.d` fragment or by hand
(`groupadd -r colony-firewall`), then add yourself and restart.

**Layer 2 - who the caller is.** Every connection carries `SO_PEERCRED`,
and the daemon checks the caller per RPC:

| RPC | root (`sudo cfc`) | installed app or tray | any other program |
|-----|-------------------|-----------------------|-------------------|
| `ListRules`, `GetStatus`, `ListEvents`, `StreamConnections` | yes | yes | yes |
| `ListBlockedPrograms` | yes, every user's programs | its own user's programs, and system services that other machines were refused | the same |
| `ListInbound` | yes, in full | its own user's programs in full, system services by name, and of another person's programs the uid and the ports | the same |
| `StreamPrompts` | yes, counts as a UI | yes, counts as a UI | sees its prompts, does **not** count as a UI |
| `SubmitVerdict`, `DecideBlockedProgram`, `UpsertRule`, `DeleteRule` | yes | yes, no password (an Allow that names no program, or lets other machines reach more than the user's own program: after polkit authorization) | refused |
| `SetPaused` (pause **and** resume), `SetInbound` (the switch for incoming connections), `ApplyRules` (import, replace, bundles) | yes, no password | after polkit authorization | refused |

There is no RPC that changes `[default_policy]`: that is root editing
`daemon.toml` and sending `SIGHUP`.

In `StreamConnections` and `ListEvents` a non-root peer sees its own uid's
flows in full. For other flows (other users, root, kernel sockets) it sees the
addresses, ports, protocol, verdict and owner uid; the process shows as
`<unknown>` with pid 0 and no command line, working directory, sha256 or
package, and the host name and rule id are empty. A non-root
`cfc log --exe X` searches only the caller's own rows. Root (`sudo cfc live`,
`sudo cfc log`) sees everything. `ListRules` is not scoped: every peer gets
every rule, with the program paths, digests and destinations that other
users' prompt answers stored. After the user with uid 1000 stores an Allow
for a program under their home directory, any other member of
`colony-firewall` can read that path with `cfc rules list`. Hit counts also rise when another
user's flow matches a rule.

A non-root uid may hold 32 control connections, 16 `StreamPrompts` or
`StreamConnections` subscriptions, 2 `ListEvents` calls and 1 `ListInbound` call
in flight; all non-root uids together may hold 256 connections, 256
subscriptions, 32 `ListEvents` and 32 `ListInbound` calls. Past a limit, a
subscription or such a call gets `RESOURCE_EXHAUSTED` and an extra connection is
closed at accept. One connection carries at most 32 concurrent HTTP/2 streams, and a connection that
sends no HTTP/2 preface within 10 s is closed. Root and the daemon's own uid
take no share, so `sudo cfc` always gets in. A program running as the desktop
user can still use up that user's share and lock its own app and tray out,
and someone who controls several uids (rootless containers whose subuids keep
the socket group) can use up the totals and lock out every other non-root
user.

**Group membership no longer grants control.** It lets your session connect
and read, and lets the installed app and tray connect. Everything else of
yours, a non-root `cfc` included, is read-only: a change is refused with the
reason, a read-only `cfc prompts` does not stop `no_ui_action` from applying,
and it never enters a prompt's audience, so it cannot answer even a prompt
about its own process. Any process running as the daemon's own uid is treated
like root; in production that *is* root.

**How the app and tray are recognised.** Each request from a non-root peer
that wants to change something is checked against the calling process, all
of it between two reads of that process's start time (so a reused pid fails):

- it runs in the host's mount and user namespaces;
- it is not traced, runs under no seccomp filter (a filter installed before
  `exec` survives it and can make the prologue's descriptor closing report
  success without closing anything), and its effective uid is the
  connection's;
- it ran the app's sealing prologue at startup: every inherited descriptor
  closed and the process made non-dumpable, which the kernel shows by giving
  its `/proc` files to root;
- its running image is, by device and inode, one of `[ipc] official_clients`
  (default `/usr/bin/colony-firewall` and `/usr/bin/colony-firewall-tray`),
  and that file is root-owned, unwritable by group and other, in root-owned
  directories nobody else can write, on a mount the host does not mount
  `nosuid` (every mount a non-root user can make is). Re-checked every time,
  so after an upgrade a process still running the replaced binary is
  read-only until it
  is restarted. Its prompt subscription is checked again before each prompt
  and ends at the first one after the upgrade (which still waits out the
  timeout), so it stops counting as a UI and later prompts take
  `no_ui_action`; the tray says it must be restarted;
- it holds the client end of this very connection itself, on a descriptor
  above stderr (found through sock_diag's `UNIX_DIAG`);
- every executable file it mapped is, by device and inode, a root-owned file
  in such sealed directories on a host mount without `nosuid` (judged from
  `/proc/1/mountinfo`, not the unit's own namespace). An `LD_PRELOAD` or
  `LD_AUDIT` library from your home directory, from a disk image or FUSE tree
  you mounted, or from such a mount detached since, makes it read-only, with
  the library named. A file without a name that is mapped shared (a memfd, or a
  deleted file in `/tmp`) is not judged, like anonymous memory: NVIDIA's driver
  runs its code from there, and a preloaded library is never mapped that way. On
  an overlayfs root (a live ISO, composefs) the device is not compared. A
  deleted library is judged by its directory and device only, so one deleted
  from a same-filesystem bind mount in a private namespace is not caught.

The prologue and the descriptor check are what stop the obvious trick:
connect, write a whole request into the socket, then `exec` the installed app
with the socket inherited. Non-dumpable stops same-user `ptrace`,
`/proc/<pid>/mem` and `pidfd_getfd` on the app from the moment the prologue
runs. It does nothing about a tracer that was there before (see below).

`require_group = true` (the default) also requires the app or tray to be run
by a proved group member. `require_group = false` waives that for the app
and tray only; it never makes anything else writable.

**polkit for whole-firewall changes.** Pause, resume and rule import change
everything at once, and an Allow rule that names no program (no `exe_path` or
`exe_sha256`: `allow --protocol tcp`, `allow --dst-port 443`) lets every program
through wherever it matches, which is a pause for that traffic. The switch for
incoming connections, and an Allow that lets other machines reach a port, a
system service or another person's program, concern everybody who uses the
computer. So even the app and tray need an administrator password for them. The
daemon asks polkit and your session's polkit agent shows the dialog:

| action | for | default |
|--------|-----|---------|
| `org.projectcolony.firewall.pause` | `SetPaused`, pause and resume | `auth_admin`, a password every time |
| `org.projectcolony.firewall.import-rules` | `ApplyRules` (import, replace, bundles) | `auth_admin_keep`, one password covers a few minutes |
| `org.projectcolony.firewall.allow-every-program` | `UpsertRule` storing an enabled outbound Allow that names no program, or a prompt answer customized into one | `auth_admin`, a password every time |
| `org.projectcolony.firewall.inbound` | `SetInbound`, and an enabled inbound Allow that names no program or is not limited to the caller's own uid, from `UpsertRule`, a prompt answer or `DecideBlockedProgram` | `auth_admin`, a password every time |

Pause is never kept because the tray's menu is a D-Bus object any program of
yours can click (`com.canonical.dbusmenu` `Event`): polkit, not the tray,
stands between such a click and a pause, and a kept authorization would let
it through for five minutes after your last pause or resume. Such a click
still raises a genuine password dialog you did not ask for; cancel it. An
Allow for every program is not kept either: it is a pause for the traffic it
matches, and a kept authorization would let synthetic input into the GUI
(below) save another one without a dialog for minutes after a legitimate
one. Only rule import keeps the authorization; the app and tray never send
`ApplyRules` themselves.

Without an agent (start one, e.g. `hyprpolkitagent` or `polkit-gnome`) or
without polkit, the request is refused with that reason and `sudo cfc` still
works. The daemon waits 120 s for an answer, then cancels the dialog. Answering
a prompt and editing a rule that names a program of the caller's own, or a Deny,
never ask. A customized prompt answer about an outgoing connection that polkit
refuses still applies once; only its standing rule is not saved. The connection
shown gets the answer before the dialog opens. An incoming connection waits for
the password instead, and is refused when it does not come. The program's other
connections wait for the password at most `prompt_timeout_secs`, then are
refused. Save in a prompt's rule editor answers the waiting connection only when
the saved rule covers it (same program, address inside the destination network,
same port, protocol and direction). Otherwise the app sends no verdict: the
editor turns into a plain new rule, a second Save stores it, and the connection
waits on its card for an explicit answer or the timeout.

**What this still trusts.** The check is about the *process*, so code that
runs inside the installed app is the app:

- a preloaded payload that copies itself into anonymous executable memory and
  unmaps its file is not seen (anonymous executable mappings cannot be
  refused: GPU drivers JIT into them);
- code written into the app before it sealed itself. Under Yama's
  `kernel.yama.ptrace_scope = 1` (the default on most distributions) a
  program may trace its own child, so it can start the installed app or tray
  with `PTRACE_TRACEME` or under a debugger, patch its code at the `exec`
  stop and detach. The patched process then runs the real prologue and every
  check passes: nothing the daemon reads later shows a past trace. Setting
  `kernel.yama.ptrace_scope = 2` (only root may trace, `PTRACE_TRACEME`
  included) closes this, at the cost of debugging your own programs without
  root; the daemon warns at startup while it is lower:

  ```sh
  echo 'kernel.yama.ptrace_scope = 2' | sudo tee /etc/sysctl.d/60-ptrace-scope.conf
  sudo sysctl --system
  ```
- the session's notification server, when it does the asking: because you chose
  notifications, or because the prompt window could not be shown. The window
  answers over its own connection to the daemon, which checks it like the app,
  and nothing else is in between. A same-user program can still end the window,
  and the prompt then goes to a notification. Choose "Only in this app" under
  Preferences > Notifications to keep the notification server out of it. In a
  notification, the tray takes an answer only from the connection that owns
  `org.freedesktop.Notifications` (a button signal any other program emits
  is ignored), but a same-user program that stops the notification daemon
  and takes that name answers for you, Allow included. Any
  same-user client can also call `Notify` with the tray's bubble id as
  `replaces_id` and put its own buttons under the tray's text. dunst and
  current GNOME Shell send the click on such a relabelled bubble only to the
  client that called `Notify` last, so the tray gets nothing and the prompt
  times out into `timeout_action`. Servers that broadcast clicks (mako, by a
  reading of its source; xfce4-notifyd, swaync and KDE Plasma are not
  checked) let the relabelled click reach the tray. When a click was
  broadcast rather than addressed to the tray's own connection, the tray
  answers only "Not now", which refuses. Any other button opens the Colony
  Firewall window and sends no answer, so a relabelled click can block a
  program for the quiet period but not allow it;
- synthetic input into the GUI can click its buttons: under X11 or
  XWayland, and on Wayland compositors that offer the virtual-keyboard
  protocol to every client (Hyprland and sway do; `wtype` uses it). The same
  goes for the prompt window where a client may move and click the pointer
  (`wlrctl` does). It never has the keyboard, but on those compositors, and
  under X11, another client can also draw over it. Synthetic input
  reaches every rule a program-scoped edit can make, not the polkit-guarded
  ones above: from the app, pause, resume, an Allow for every program and the
  switch for incoming connections ask for a password every time, and the app
  never imports rules. An Allow that lets other machines reach a program of yours
  is not guarded by a password.
  The always-rule keys (Shift+A, Shift+D) must be pressed twice on the same
  card and work only on a prompt that arrived while the window had focus, and
  the verdict keys stay disarmed for a second after the window takes focus or
  after any other key press, so text typed for another window does not answer
  prompts;
- a socket handed back into the app: a same-user program that started the
  app itself (connect first, then exec the installed binary, keeping a copy
  of the connection in a child) can pass that copy into the sealed app as a
  D-Bus message attachment while the child writes a request on it. The
  daemon then sees the app holding the connection and accepts the request.
  This is a race, but a repeatable one;
- the lock on `$XDG_RUNTIME_DIR/cfc-tray/asking`, by which an open app knows
  that the tray asks. A same-user program that locks this file while no tray
  runs keeps the app from coming forward for a prompt, which then waits, counted
  in the sidebar, until `timeout_action` applies. It answers nothing;
- a user-installed Vulkan layer, GTK or input-method module, or a global
  `LD_PRELOAD` (MangoHud, gamemode) loaded from your home directory makes the
  app read-only rather than trusted. The refusal names the library.

The kernel-enforced next step would be making the two binaries setgid to a
dedicated empty group and trusting the connect-time `SO_PEERCRED` gid: glibc
then ignores `LD_PRELOAD`/`LD_AUDIT` (secure execution), the process is
non-dumpable from `exec`, and a connection made before that `exec` carries
the wrong gid, which also closes the handed-back socket above. An
unprivileged tracer, or a seccomp filter (which needs `no_new_privs`), makes
`exec` drop the setgid, so it would close the pre-seal tracing route too,
whatever `ptrace_scope` says. That costs packaging work in every channel and
is not done yet.

Side effects of the sealing prologue: the app and tray write no core dumps,
attaching a debugger to them needs root, and a developer build run from
`target/` is never official (its directory is not root-sealed). Run the
daemon as your own user to test writes from a development build.

**Prompt ownership.** A prompt is about a process, and that process has an
owner uid. Delivery is scoped to it: a `StreamPrompts` subscription is handed
a prompt only when the subscriber's peer uid matches the owner, and
`SubmitVerdict` refuses a caller the prompt was not handed to. So another
logged-in user's session is neither shown the prompt nor able to answer it -
it never even learns the prompt id. Two users running the same program get
separate prompts, quiet periods and entries among the blocked programs.

Exactly what that does and does not promise (for callers that may answer at
all, see above):

| Prompt is about a process owned by | Delivered to           | Answerable by          |
|------------------------------------|------------------------|------------------------|
| uid 1000                           | uid 1000, root         | uid 1000's app or tray, root |
| uid 0 (a system daemon)            | root only              | root only              |
| nobody - a kernel socket           | root only              | root only              |

Two deliberate consequences:

- **Root is exempt on both counts** - it sees and may answer everything,
  because uid 0 already controls the machine and the root CLI is the
  recovery path when no session is up. The flip side is that a prompt for a
  *root-owned* process is not shown to an ordinary user's UI. With no root
  subscriber connected there is no audience for it, so the daemon answers
  it immediately with `no_ui_action` rather than stalling the packet until
  `prompt_timeout_secs` expires (a program whose file changed less than 2
  seconds ago, once those are over). Run `sudo cfc prompts` if you want to be
  asked about system daemons.
- **Flows with no socket owner go to root only.** The kernel reports the
  socket owner's uid with each queued packet, even when the process exited
  before `/proc` was read. A flow with no owner uid comes from an in-kernel
  client: the WireGuard or VXLAN underlay, NFS/SUNRPC, CIFS or Ceph. Like a
  system daemon's, it is offered to root subscribers only, and with no root
  UI connected it takes `no_ui_action` at once. Run `sudo cfc prompts`, or
  write a rule, to decide such traffic. The daemon searches for an owner of
  such a socket once (an MPTCP subflow is attributed to the process holding
  the MPTCP socket); when it finds none, the same 5-tuple is not searched
  again for 60 seconds.

A UI that subscribes while prompts are pending, such as the prompt window the
tray starts for one, is sent those prompts with their original deadline and
may answer them. A UI that fell behind is sent the prompts it missed again.
The app, the tray and `cfc prompts` are also told when a prompt they were
shown is over, whoever answered it.

This is prompt-level isolation between sessions, not a privilege boundary:
any group member's app can still write rules that affect the whole host.

**Prompts about incoming connections** follow the same table: the owner is the
user whose program the other machine reaches. They go only to a UI that asks for
them, which an app, a tray or a `cfc prompts` from before 0.12 does not, nor one
with `--auto-allow` or `--auto-deny`. Nobody is asked about a system service, not
even root, or about an application started with `cfc applications run`.

## What hot-reloads and what needs a restart

`sudo systemctl reload colony-firewalld` sends `SIGHUP` to the daemon. Do not
use `systemctl kill -s HUP`: it signals every process of the unit, and would end
an `nft` child in the middle of a write. A reload never drops a packet.
A config file that fails to parse, or is missing when the signal arrives
(moved aside, or replaced by unlink-then-write), is rejected with the running
policy left in place and an error in the journal.

| Setting                                            | On SIGHUP |
|----------------------------------------------------|-----------|
| `profile`                                          | Live      |
| `[default_policy] no_ui_action` / `timeout_action` / `inbound_action` | Live |
| `[default_policy] prompt_timeout_secs`             | Live (next prompt) |
| `[prompts] quiet_secs`                             | Live (a period already running keeps its end; 0 switches quiet periods off while it is set, and one that has not ended applies again if you raise the value before then) |
| `[provenance] enabled`                             | Live      |
| `[nfqueue] queue_num` / `queue_max_len` / `fail_open` | Restart |
| `[storage] path`                                   | Restart   |
| `[events] max_rows`                                | Restart   |
| `[pause] default_secs`                             | Restart   |
| `[ipc] group` / `require_group` / `official_clients` | Restart |
| `[ebpf] enabled` / `object_path`                   | Restart   |
| `[dns] reverse_lookups`                            | Restart   |

Rules are not read from the config file at all - they live in the
database and every change takes effect immediately.

## The audit trail

Three places record what the firewall did:

**1. journald, for anything that changed state.** Every mutating RPC is
logged with the calling uid and pid, the target, and the outcome:

```sh
journalctl -u colony-firewalld -g 'rule upserted|rules applied|rule delete|verdict submitted|prompt rule|paused|SetInbound|incoming connections are'
```

so "who deleted the rule blocking that telemetry endpoint" is answerable after
the fact. When a prompt answer reaches a waiting connection, the daemon writes
`verdict submitted` at once (prompt id, action, outcome, whether a standing
rule was asked for). A standing rule from that answer then writes
`prompt rule stored` with the rule id, or `prompt rule not stored` with the
reason. A rule stored from the blocked programs writes `prompt rule stored`
too, with `rpc="DecideBlockedProgram"` and the entry's id. `DeleteRule` writes
`rule delete` together with the store write. The switch for incoming connections
writes `authorized` with `rpc="SetInbound"` and the caller, then what became of
it. These lines are written even when the client hangs up during a polkit dialog
or a write.

**2. journald, for parsed NFQUEUE refusals.** Deny and Reject verdicts
log the action, its source, the executable, pid, uid and destination, or for an
incoming connection the address it came from:

```sh
journalctl -u colony-firewalld -g 'connection blocked'
```

At most 20 such lines are written per second. Past that, refusals are logged
at debug level only, and one info line per second gives the count:
`connection blocked: N more refused packets were counted but not logged one
by one (journal budget); ...`. The pattern above matches both kinds of line.
The packet's row is queued for the event log first, then the line is
written.

A refusal during a quiet period is recorded like any other: here, and in the
events table with source `user` after "Block for now" or `default` after an
unanswered prompt. Two kinds of dropped packet are recorded nowhere, because
their prompt is still open: the older copy of a packet that a waiting
connection sent again, and a connection that finds no room behind the prompt
(64 connections per prompt, 512 parked packets per user, 2048 in all). The
prompt counts the second kind among its connections. The same two are dropped
without a record while a program whose file has just changed waits to be
identified, for 2 seconds at most. A connection you refuse without a rule has one
line, for the first packet: the copies the system sends in the next 75 seconds
are refused without another line or another prompt. So is whatever else the same
process sends in that time over UDP from the same port to the same address, since
nothing tells it from a copy. A ping has no port: its next packet asks again.

**3. The events table.** Every verdict is written by an asynchronous writer
that commits in batches; no packet waits for it. Query with `cfc log`:

```sh
cfc log --since 24h --action deny
cfc log --exe firefox --limit 200
cfc log --json --since 1h | jq -r '.[] | .dst_host // .dst_ip' | sort | uniq -c
```

WAL and synchronous=FULL are required at startup. Rows are lost, never
waited for, when the writer's queue is full or a batch commit fails (a full
disk, an I/O error); the loss is counted and logged:

```sh
journalctl -u colony-firewalld -g 'events were not persisted|event log write failed'
```

Of incoming connections, at most 20 refusals and 200 that were let in are
recorded each second, and counted beyond that. The two limits are separate, so
somebody who floods the computer with refused connections cannot hide who got in.
Rows about incoming connections take at most a quarter of the table. A connection
to a closed port has no row at all, and neither has one that the kernel lets in
by itself, during a flood or while the daemon is down; for a flood, one row gives
the number of packets.

Up to about a second of rows still waiting for their batch is lost on a crash,
a power cut or a stop. Malformed packets, nftables drops, in-kernel refusals
and the packets dropped behind an open prompt (above) are not recorded at all.

Both journal sources share journald's per-unit rate limit (by default 10000
messages per 30 seconds). Refusal lines top out at about 21 a second, about
630 per 30 seconds, so a refusal flood alone cannot push the mutating-RPC
lines above past the limit. Other sources still count against the same
limit; raise `LogRateLimitIntervalSec=`/`LogRateLimitBurst=` in a drop-in
for the unit if that trail matters more than journal volume. A refusal
flood can still fill the event writer's 4096-row queue: the rows it drops are counted in the
`events were not persisted` warning. What reaches the events table is evicted
oldest first by the row cap below.

Retention is a row cap, not a time window:
`[events] max_rows` (default 100000), pruned every 60 seconds. Raise it
if you want a longer history, and remember the table lives in
`/var/lib/colony-firewall/rules.db` - back it up or ship it off the host
if the log matters for forensics, because an attacker with root can
rewrite it. While the daemon runs, `sqlite3` answers `database is locked`: stop
the daemon before you open or copy the file, or page through `sudo cfc log --json`.

Verdicts that were *not* blocks are also recorded, so the log answers
"what did this app contact?", not just "what did we stop?".

## Daemon sandboxing

The bundled unit is not a bare `ExecStart`. The daemon parses
attacker-controlled packets as root, so the point of these directives is
to shrink what a code-execution bug could reach:

| Directive                          | Why                             |
|------------------------------------|---------------------------------|
| `CapabilityBoundingSet`, `AmbientCapabilities` | Seven capabilities, not full root: `CAP_NET_ADMIN` for NFQUEUE, the nftables table probe, the inbound chain and the one-shot flush of the legacy Fast Allow set, `CAP_NET_RAW` for Reject injection, `CAP_SYS_PTRACE` for reading other processes' `/proc`, `CAP_BPF` + `CAP_PERFMON` for the eBPF layer, `CAP_CHOWN` for the control socket's group, and `CAP_DAC_READ_SEARCH` for the `/proc/*/fd` walk attribution falls back to. The count and the list have to agree: this said seven and named five, and the two it left out are exactly the pair the SELinux policy was once missing - with the fail-closed ruleset, a daemon that cannot read `/proc` attributes nothing and the machine loses outbound traffic |
| `NoNewPrivileges`                  | No regaining privileges via setuid binaries |
| `SystemCallFilter=@system-service` | seccomp; the biggest blast-radius reduction available |
| `SystemCallFilter=bpf perf_event_open` | The two syscalls the eBPF layer needs, named individually |
| `SystemCallArchitectures=native`   | Closes the 32-bit-syscall bypass of that filter |
| `MemoryDenyWriteExecute`           | Nothing here JITs; no W+X memory |
| `ProtectSystem=strict`, `ProtectHome`, `ReadWritePaths` | Read-only filesystem apart from the state and runtime directories and the bpffs pin directory |
| `PrivateDevices`                   | Private `/dev` with only pseudo devices: uid 0 cannot open the block devices and write underneath `ProtectSystem` |
| `RestrictAddressFamilies`          | AF_UNIX, AF_INET, AF_INET6, AF_NETLINK only; no packet sockets |
| `RestrictNamespaces`, `LockPersonality`, `RestrictRealtime`, `RestrictSUIDSGID` | Namespace and personality lockdown |
| `ProtectKernelLogs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname` | No writing kernel state |
| `ReadOnlyPaths` (in place of `ProtectKernelTunables`) | The `/proc` and `/sys` entries `ProtectKernelTunables` makes read-only, listed by hand so `/sys/fs/bpf` stays writable for the pinned links. An entry missing from the list stays writable: a `/sys/fs` filesystem or `/proc` entry it does not name, or a new top-level `/sys` directory. `/proc/kallsyms` and `/proc/kcore` stay visible, which `ProtectKernelTunables` would hide; without `CAP_SYS_RAWIO` the daemon cannot open `/proc/kcore`, and without `CAP_SYSLOG` it sees kernel addresses in `/proc/kallsyms` only when every process does |
| `UMask=0077`                       | Closes the window between `bind` and the explicit chmod of the control socket |
| `PrivateTmp`                       | No shared `/tmp`                |

**`ProtectProc=invisible` is deliberately absent.** It would hide other
processes' `/proc` entries from the daemon, and that is precisely how
process attribution works: `/proc/net/{tcp,udp}` gives a socket inode,
and a current descriptor holder is found by walking `/proc/*/fd` for a
matching `socket:[inode]` link. Turning it on makes every connection resolve to an
unknown process, which defeats the entire tool. Same reason
`CAP_SYS_PTRACE` is in the bounding set. If you are hand-editing the
unit, do not "harden" either of these.

### `CAP_BPF`, `CAP_PERFMON` and the seccomp filter

These are granted unconditionally, because the eBPF layer comes up by
default wherever it can (`[ebpf] enabled` defaults to `"auto"`). Only the
release tarball ships the object (`cfc-ebpf.o`): the AUR and RPM packages do
not, so on those installs the layer reports the object missing, nothing is
attached, and there are no in-kernel denials to outlive the daemon. Setting
it to `false` is the one switch between a stock install and a ring-0
attach: keeping that switch in one place beats making operators edit a unit
file, and a capability nothing exercises is not an attack surface.

`SystemCallFilter=bpf perf_event_open` is **required** and is not
implied by `@system-service`. Checked with
`systemd-analyze syscall-filter`: `bpf` lives in `@privileged`,
`perf_event_open` in `@debug`, and neither set is part of the service
baseline. There is no `@bpf` set. Without that line every `bpf(2)` call
returns `EPERM` and the daemon silently falls back to `sock_diag` +
`/proc` - the startup log line names which sources are live, and is the
place to check.

The two syscalls are named individually rather than pulling in
`@privileged` or `@debug` wholesale, which would also restore `mount`,
`chroot`, the setuid family, `ptrace` and `process_vm_readv`.
`perf_event_open` is needed because that is how a tracepoint program is
attached; the `cgroup_skb` program goes through `bpf(BPF_LINK_CREATE)`
alone.

**`MemoryDenyWriteExecute` stays on with eBPF enabled.** It restricts
this process's own mappings, and the BPF JIT does not run in this
process: `bpf(2)` hands the kernel an instruction array, and the
verifier and JIT run kernel-side, emitting into kernel memory that a
per-process address-space policy has no bearing on. `LockPersonality`
is likewise untouched by any of this. Both were verified empirically by
running the loader under the full directive set with `systemd-run`.

`ProtectControlGroups=true` also stays: attaching `cgroup_skb` needs a
read-only fd on the cgroup v2 root as an attach target, not write access
to `cgroupfs`.

## Fail-open or fail-closed

The other half of the security posture is the nftables side, not the
daemon: whether the kernel drops or accepts new connections when nobody
is answering the queue. The shipped snippet is fail-closed for everything
except new loopback flows, which are allowed while no daemon listens. That
is the safer default, and also the one that cuts a box off from everything
it reaches out to, including any network lookup an SSH login needs. The
inbound table drops new connections as well while the daemon is down, except on
the ports that a lasting rule opens by protocol and number. The daemon writes
those into the loaded table, and without the daemon the kernel accepts them and
nothing records who connected. The full matrix - daemon up or down, table loaded or not, with and
without `bypass` - is in
[troubleshooting](troubleshooting.md#fail-open-vs-fail-closed-matrix).
Read it before enabling enforcement on a machine you only reach over SSH.

`[nfqueue] fail_open` must be `false`; `true` is rejected. Queue overflow
must drop traffic instead of bypassing policy and refusal auditing.
The nftables `bypass` keyword governs missing listeners; the shipped snippet
uses it only on the two loopback queue rules (`oifname "lo"`), and the daemon on
the incoming ports that a rule opens by protocol and number.

## When something stops working

Order of operations:

1. `sudo cfc pause --for 15m` (or Pause in the app, which asks for an
   administrator password): unmatched outbound flows pass instead of being
   denied while you debug, explicit rules still apply, and it resumes on its
   own. Every profile denies unmatched flows, so switching profile changes
   nothing.
2. `cfc live` and reproduce the failure - the deny verdict will show in
   real time.
3. `cfc rules list | grep <app>` - is the rule too narrow?
4. `cfc blocked`: a program listed there with a time under "quiet until" is
   refused without a prompt until then. Allow it from the list, or wait.
5. Allow the connection its next prompt shows, without a rule (`a` in the app,
   `a` then `1` in `sudo cfc prompts`).
6. After it works, narrow the rule back down.

## Backups

Before any large rule cleanup:

```sh
cfc rules export --out ~/cfc-rules-$(date +%F).json
```

Restore with:

```sh
sudo cfc rules import --replace ~/cfc-rules-2026-05-25.json
```

`--replace` makes the daemon's rule set match the file: every rule in the file
is written first, and only then are the rules *absent* from it removed. Nothing
is applied at all unless every rule in the file reads cleanly, so a typo cannot
leave you with a partial rule set, and against a fail-closed ruleset, a partial
rule set is a machine with no outbound network. Without `--replace`, import is
additive and removes nothing.

`--replace` with an empty file is refused rather than obeyed: deleting every
rule is not something a restore command should do by accident.
