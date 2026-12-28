# Architecture

## Process model

Two long-running processes, plus an optional third:

1. **`colony-firewalld`** (root, systemd) - owns the NFQUEUE socket, runs the
   decision engine, persists rules and a verdict log in SQLite, serves a gRPC
   API on a Unix socket at `/run/colony-firewall/cfc.sock`.

2. **`colony-firewall`** (UI, per user session) - connects to the UDS, streams
   pending prompts, posts verdicts. Main window built with
   [iced](https://iced.rs/).

3. **`colony-firewall-tray`** (per user session, optional) - a
   StatusNotifierItem with the status, a pending-prompt badge and
   pause/resume. It opens the GUI on demand, and it sees to it that prompts
   are asked, in [the prompt window](#the-prompt-window) or in notifications.
   Prompt and overflow bubbles are sent with direct D-Bus `Notify` calls and
   answered over the same session-bus connection, because dunst and GNOME
   Shell send a click only to the connection that showed the bubble;
   `notify-rust` still sends the plain count notification and the short
   follow-ups.

The CLI tool `cfc` shares the same gRPC client path as the UI, and covers
the same surface: it can answer prompts (`sudo cfc prompts`), which is how a
headless machine gets a say. Run without sudo it is read-only (see
[IPC and the trust model](#ipc-and-the-trust-model)).

```
+----------------------------+     +----------------+
|  cfc-ui   (iced, user)     |     |  cfc (tty)     |
|   prompts, rules, live     |     |   status, rules|
|   stats                    |     |   prompts, log |
+------------+---------------+     +-------+--------+
             |                             |
             |  tonic gRPC over UDS, 0660 root:colony-firewall
             |  (peer process checked per change RPC)
             v                             v
+--------------------------------------------------+
|  colony-firewalld  (systemd, root)                |
|                                                   |
|   nfqueue worker  --+-- decision engine           |
|    (blocking thread)|    (RwLock<RuleSet>)        |
|          |          |                             |
|          |          +-- prompt router --> gRPC    |
|          |                                        |
|          +-- process resolution                   |
|          |     sock_diag -> /proc, TTL caches     |
|          +-- reject injection (raw sockets)       |
|          +-- hostname cache (observed, opt-in PTR)|
|          +-- observed feed --> event writer       |
|                                                   |
|   storage: sqlite (rules + events)                |
|   sd_notify: READY / WATCHDOG / STOPPING          |
+--------------------------------------------------+
```

### The prompt window

`colony-firewall --prompts` is the GUI binary without its main window: the same
state, connection and verdicts (`App`), and one card at a time. It is not a
program of its own because the daemon takes answers only from the installed
app and tray. The tray starts it when a prompt arrives, from the directory the
tray itself runs from, and it leaves 30 seconds after its last card.

On Wayland it is a `wlr-layer-shell` surface on the overlay layer (`layer.rs`),
made with `smithay-client-toolkit`, which iced's clipboard already brings in;
winit has no layer surfaces. The surface always has the height of the tallest
card, with the card at its bottom and clicks beside the card passed through.
Were it to change height, every button would get another place on it, and a
compositor does not tell that to a pointer at rest: the next click would land on
another button. On X11 it is an iced window with `override_redirect`, which no
window manager places or focuses. Both use iced's software renderer: the first
frame comes about 30 ms after the process starts and the whole process takes
32 MB, where the graphics card would need 200 ms and 218 MB.

The tray hears from it over one pipe (`cfc_client::asking`). `held 41 42` names
the prompts the window has, once they are drawn, at each change and every
second. `open` means that Details was pressed. Nothing is written in the other
direction, and the window leaves when its input ends. Its logs go to stderr.

`Asking`, in the tray, decides who asks. A prompt that the window has not named
for 3 seconds gets the window killed, and once the process is gone every open
prompt becomes a notification. Notifications then go on until no prompt is open.
Where they cannot be answered, for want of a server or of buttons, another window
is started in their place, with 3 seconds of its own. After a window that says
it cannot be shown (exit code 3) the tray starts no other, and after three in a
row that fail it starts none for a minute. A prompt is
therefore in a bubble, in a window that named it a moment ago, or in one that is
starting. Without an open prompt the window is killed when it is still there 3
seconds after its input was closed, or after 40 seconds without a word.

An app that is already open does not come forward while the tray asks. The tray
holds a lock on `$XDG_RUNTIME_DIR/cfc-tray/asking` for as long as it is
subscribed to prompts; without that lock the app raises itself, as it does with
the other two choices. While a prompt it stayed back for is open, the app looks
at the lock again every 2 seconds.

## Repository layout

```
crates/
  cfc/              cfc, the command-line tool
  cfc-core/         shared types and rule matching: Rule, Verdict, Connection, Process
  cfc-proto/        gRPC schema between the daemon and its clients (tonic + tonic-prost)
  cfc-client/       UDS gRPC client shared by the app, the tray and cfc
  cfc-daemon/       colony-firewalld, the privileged daemon
  cfc-ui/           colony-firewall, the iced app
  cfc-tray/         colony-firewall-tray, the StatusNotifierItem companion
  cfc-ebpf-proto/   POD event types and pure parsers shared by the eBPF programs and the daemon
  cfc-ebpf/         kernel-side eBPF programs, a workspace of its own
  cfc-xtask/        build automation, run as `cargo xtask` (builds the eBPF object)
assets/icons/       the app icon; the app and the tray embed its PNGs, drawn from the SVG
packaging/
  arch/             PKGBUILD (release), PKGBUILD-git and the pacman install scriptlet
  linux/            .desktop launchers, autostart entries and the polkit policy
  systemd/          units, the sysusers fragment, both nftables tables, daemon.toml.sample
  rpm/              RPM spec
  selinux/          SELinux policy module
  tarball-manifest.json   install and remove steps of the release tarball
scripts/            CI checks, the tarball installer generator, test and bench helpers
docs/               the guides (guide/), these internals (internals/) and the roadmap (project/), indexed by docs/README.md
```

Every root workspace member inherits `version`, `edition`, `rust-version`,
`license` and `repository` from `[workspace.package]`, so the whole workspace
carries one version. The one exception is the `rust-version` of
`cfc-ebpf-proto`: it declares 1.98, the nightly that `crates/cfc-ebpf` builds it
with, and so sets the Rust version that `cargo update` resolves the root
lockfile for. Every dependency, internal crates included, is declared
once in `[workspace.dependencies]` with its full version, and members inherit
it with `workspace = true`. `crates/cfc-ebpf` is excluded from the root workspace: it
builds for `bpfel-unknown-none` with the nightly pinned in its own
`rust-toolchain.toml`, keeps its own `Cargo.lock`, and only `cargo xtask
build-ebpf` (or a build from inside that directory) compiles it. Stable builds,
clippy and the MSRV check never see it. See [The eBPF layer](#the-ebpf-layer).

`scripts/tarball-installers.sh` turns `packaging/tarball-manifest.json` into
the tarball's `install.sh` and `uninstall.sh`, and
`scripts/check-release-assets.sh` checks that every file the manifest installs
is staged into the tarball. The packaging notes are in
[packaging](packaging.md).

Releases are cut by release-please and built by
`.github/workflows/release.yml` from the tag: the workspace and the eBPF
object, the tarball, the app under the name Colony installs
(`colony-firewall-control-linux`) and the Arch recipe. The shared
sign-and-publish workflow of Project-Colony-Resources then signs every
asset and publishes the release. Details in
[packaging](packaging.md#releases).

## Packet flow

```
kernel (nftables OUTPUT hook), in rule order
   |
   |  1. meta mark 0xcfc00002 oifname != "lo"  drop
   |  2. ct state established                   accept
   |  3. ct state related, ICMP/ICMPv6 errors and bare TCP resets  accept
   |  4. daemon refusal packets (root socket, RST or port-unreachable only):
   |       mark 0xcfc00001 on any interface, 0xcfc00002 on lo only  accept
   |  5. link control: ND, MLD, IGMP           accept
   |  6. oifname lo, helper-expected  queue num 0 bypass  (accepted if no daemon)
   |  7. oifname lo, ct state new     queue num 0 bypass  (accepted if no daemon)
   |  8. helper-expected              queue num 0
   |  9. ct state new                 queue num 0
   | 10. everything else              dropped
   v
NFQUEUE 0
   |
   v
colony-firewalld worker thread
   |  parse 5-tuple (IPv4 ihl check, IPv6 ext-header walk)
   |  resolve pid: sock_diag fast path, /proc fallback, TTL caches
   |  kernel-supplied uid/gid (NFQA_UID/NFQA_GID) override /proc
   |  DynamicUser uid in a cfc-app tree? --> the tree's manifest decides
   |  decision::Engine::evaluate(conn, proc)
   |
   +--> Resolved (rule hit)      --> ACCEPT, or DROP (+ reject response)
   |
   +--> NeedsPrompt
          |
          +-- paused?  --> ACCEPT without prompting
          |
          +-- program already has a prompt open?
          |      --> park this connection behind it (64 at most)
          |
          +-- program in a quiet period? --> DROP (blocked for now, or its
          |                                  last prompt went unanswered)
          |
          +-- no room to park --> DROP (Deny, source "default")
          |
          +-- new prompt --> park packet, push to subscribers
                              |
                              +-- user answers     --> the rules judge every
                              |                        parked packet again
                              +-- prompt times out -+-> fallback for every
                              +-- no subscriber    -+   packet no rule decides
```

Every resolved connection is also published on an internal broadcast feed,
which fans out to `StreamConnections` subscribers and to the event writer.

## The datapath is non-blocking

The original worker answered one packet at a time, so a prompt nobody
answered held the queue until it timed out - a single dialog could stall
every new connection on the machine. It no longer does.

The worker keeps two maps that are created and destroyed together:

- `waiters: HashMap<prompt_id, PendingPrompt>` holds the fallback and each
  parked packet's connection and process snapshot.
- `pending_programs: HashMap<ProgramKey, prompt_id>` finds the open prompt of
  a program.

Outcomes arrive asynchronously on a separate channel and are applied out of
order, so a slow prompt only delays its own program.

**The queue socket is non-blocking for the worker's whole life**, and every
idle turn of the loop waits up to `RECV_POLL_INTERVAL` (5 ms) on the verdict
channel. This paragraph used to describe the opposite - a blocking `recv` with
"no polling, no added latency" whenever no prompt was outstanding - which was
true of an earlier design and had not been true for some time. A thread parked
in a blocking `recv` cannot be woken to see a stop flag, and that was ninety
seconds of hang on every daemon stop; `crates/cfc-daemon/src/nfqueue/mod.rs` has
the full argument.

The price is real and is now measured rather than estimated: a queued flow
pays a whole idle beat, about 5 ms, because a client connecting in series
lands just after the worker committed to a fresh wait. `scripts/vm-bench`
attributes it - 4.90 ms of 5.67 at 300 flows, 5.24 ms of 7.61 at 3000, by
building the same daemon with the constant at 200 us and measuring both in one
boot. These are historical measurements, not a current performance guarantee.
Fast Allow was removed, so allowed flows also pay the queue round trip.

**Who shares a prompt.** A prompt stands for a program, whatever its
destinations. Connections share one when their `ProgramKey` is equal: the same
uid and the same origin, which is one of three.

- `Image`: an executable path with its digest. An image over 64 MiB has no
  digest, and its path alone identifies it when that path is root-sealed and
  confirmed to name the mapped image (`Process::exe_confirmed`), the same
  identity a path-only Allow for it uses. Every process running the image
  shares the prompt.
- `Process`: a known path whose image has no such identity (over 64 MiB on a
  path its user can write, or changing again and again). The pid and
  start time are part of the key, so each process gets its own prompt.
- `Unknown`: no executable, or a process whose start time could not be read.
  The destination address, port and protocol stand in for the program.

The first connection opens the prompt and is the one it shows. The others
wait behind it, and the prompt carries their number, the last 5 other
destinations, how many processes they came from (counted up to 256) and up to
5 distinct command lines, each cut at 512 characters.

**What an answer covers.** An answer without a rule covers the `FlowKey`
shown: that process (pid and start time) to that destination address, port and
protocol. The source port is left out, so parallel connections of the process
to the same place are answered together. A second process of the same image is
not covered, since the prompt showed the first one only. For an unknown
process the key is the exact 5-tuple. When an answer arrives, the daemon
stores its rule first and then sends the worker one of these outcomes
(`question.rs`):

| Outcome | Sent for | Shown connection | Other connections |
|---|---|---|---|
| `ReleaseShown` | an answer without a rule, or an Allow whose rule could not be stored | the answer | judged by the rules; those no rule decides are asked about in a new prompt |
| `Rejudge` | an answer whose rule was stored; a rule stored from the blocked programs while a prompt about the program is open; a password that was refused | judged by the rules, else the answer; asked about again when there is no answer or `AnswerShown` already gave it | as for `ReleaseShown` |
| `AnswerShown` | a rule that waits for a password; one of the others follows | the answer, before the dialog opens | keep waiting |
| `RefuseAll` | "block for now", a refusal whose rule could not be stored, a password dialog that outlasts the prompt timeout, an answer that crashed | refused unless a rule allows it | refused unless a rule allows it |
| `TimedOut`, `NoUi` | nobody answered, nobody could be asked | `timeout_action` or `no_ui_action`, unless a rule decides | as for the shown one |

In every row a rule that refuses the packet when it is released wins. A user's
own refusal of the connection shown stands even when a rule added meanwhile
would allow it. Asking again ends, because each answered prompt loses at least
the connection it showed.

A connection asked about again never takes an Allow from `no_ui_action`: it may
have been on somebody's screen, so it is refused if the last UI has gone. While
the firewall is paused such a connection passes instead of raising a new
prompt, unless a rule about it could not be decided.

Persistent prompt Allows use the queued image digest; they never rehash a later
image at a reused PID. A retargeted pathname cannot suppress the required hash
binding.

**Bounded parking.** One prompt holds at most 64 distinct connections, with 1
packet each, or 2 for UDP because a resolver sends its A and AAAA queries from
one socket. At most 512 prompts are open at once and one owner uid holds at
most 128 of them; at most 2048 packets are parked, 512 of them for one uid.
Flows with no known uid share one bucket.

- Once a connection holds that many, a further packet takes the place of its
  oldest one, which is dropped and recorded nowhere. The kernel may have
  flushed the older packet (a ruleset reload, a device going down), and an
  answer given to it would release nothing.
- A connection that finds no room behind its open prompt is dropped without a
  record too, and counted on the prompt. The worker remembers the last 1024 of
  these for 120 s, so a retransmit is not counted twice.
- A copy of a connection the user has refused without a rule (`d` then `1`, or
  "Block for now" with `quiet_secs = 0`) gets the same answer, without a prompt or
  a record. The worker remembers the last 1024 of these for 75 s, by process,
  addresses and ports: a connect sends its last copy 67 s after the first on
  Linux. A rule is read first. What only the policy has refused, such as while a
  password dialog stays open, asks again, and so does a ping, which has no port.
- A packet that cannot open a prompt (512 prompts, its uid's share, a packet
  cap, or a full router channel) is refused with Deny, recorded with source
  `default`.

None of them takes `no_ui_action` or `timeout_action`: a user may be looking at
the prompt for this very program, and either can be set to Allow.
`no_ui_action` applies when no UI may see the prompt, or the prompt router is
gone, with the exception above for connections asked about again.

**Quiet periods.** After "block for now" the worker refuses the program
without asking for `[prompts] quiet_secs` (600 by default, 86400 at most).
After an unanswered prompt it does so for 60 s, or `quiet_secs` if that is less,
and for the whole `quiet_secs` when the program's next prompt goes unanswered
too. With `quiet_secs = 0` the worker starts no period and skips the table
without emptying it, so a period that has not ended applies again once the
value is raised.

An answer about the program clears the count of unanswered prompts and ends a
period that a timeout started. An answer that arrives after the prompt timed
out does the same (`AnsweredLate`): it authorizes nothing (`accepted` is
false), but somebody is there again. The router remembers the last 512
timed-out prompts for this.

Neither of them ends a running "block for now": a late answer is about an older
prompt, and an answer given during the period comes from an unattended client.
It ends when its time is up and starts over when it is chosen again.
`LiftQuiet`, sent after `DecideBlockedProgram` has stored a rule, ends either
kind of period.

The table (`quiet.rs`) belongs to the worker, is keyed by `ProgramKey` and is
read only where no rule decides and a prompt would open. It holds only a Deny
or a Reject, so it cannot open anything. A timeout with
`timeout_action = "Allow"` starts no period, and neither does a prompt nobody
could be asked. A period also refuses while no UI is connected: with
`no_ui_action = "Allow"`, closing the app would otherwise open what its user
had just blocked. It does not apply to a uid whose prompts an unattended
subscriber (`SubscribeRequest.unattended`, set by `cfc prompts --auto-*`) may
answer. A period ends by the monotonic or the wall clock, whichever comes
first, so a suspend does not lengthen it, and a daemon restart forgets it.

The table holds 1024 entries, 256 per uid. When a new one finds no room, the
entries of any uid that ended more than `quiet_secs` ago go first, then the
entry of this uid that ends soonest. If this uid has none, no period starts and
the program is asked about again.

**Blocked programs.** `blocked.rs` lists the `Image` and `Process` programs
refused without a rule, with the reason: blocked for now, not answered, or
nobody to ask. Unknown processes and confined applications are left out. The
worker hands its reports over a channel of 1024 and drops one when it is full,
which costs a line in the list and no verdict. During a quiet period it reports
every refused packet, so `BlockedProgram.refused` counts retransmits. A prompt
that ends refused counts each connection it held once.

The list lives in memory only and holds 256 programs, 64 per uid. A uid at its
share loses its own program refused longest ago. When the list is full and the
uid is below its share, the uid that lists the most loses its oldest instead.
An entry goes once a rule decides its last connection, which is checked when
the list is read and when an entry is settled.

`DecideBlockedProgram` stores a rule about the entry's program through the
same checks as a prompt answer. For an Allow it judges the path again, since
the entry may be hours old: unless the path was root-sealed at the refusal and
still is, the rule is bound to the digest of the refused image, and it is
refused when the file there now has another one. A file the daemon's sandbox
hides cannot be compared, and the digest in the rule covers it. A `Process`
entry can only be blocked. The rules are read again under the lock that writes
the new one, so a rule stored in the meantime wins. An unknown id, another
user's entry and an entry a rule has decided since it was listed get the same
`NOT_FOUND`. Once the rule is stored, an open prompt about the program ends with
`Rejudge`.

**Events to clients.** A subscriber gets one event per prompt. One that sets
`SubscribeRequest.updates` (the app, the tray, `cfc prompts`) is also sent
`PROMPT_STATE_UPDATED` when connections join, at most once a second per prompt,
and `PROMPT_STATE_RESOLVED` when the prompt is over. For an answered prompt
that is after its rule was written. The worker notes joining connections in a
structure it shares with the router (`Waiting`), so a busy program cannot fill
the channel new prompts go through.

An answering UI that subscribes while prompts are pending is sent them with
their original deadline. A UI that fell behind the broadcast is sent the
prompts still open again, and, if it follows updates, the end of each prompt it
was shown that is over. Clients key prompts by `prompt_id` and must drop the
ones they show when they reconnect: the end of one may have been missed, and
those still open are sent again.

`deadline_unix_ms` is a wall-clock time, but the daemon's timer stops during a
suspend. A client that follows updates therefore keeps a prompt past its
deadline until `PROMPT_STATE_RESOLVED` arrives. That event does not say how the
prompt ended.

**Exactly-once resolution.** A prompt is open, then being answered, then gone,
and the router's `pending` map is the arbiter. An answer claims the open
prompt. From then on nobody else can answer it and it cannot time out. The
answer runs in a task of its own, so a client that hangs up changes nothing.
It gives the rule write 10 s, then releases the packets. A claim dropped
without an outcome (a panic, an aborted task) refuses everything that waits.
The other ways out are the timeout, a rule stored from the blocked programs, no
subscriber to begin with, and the last subscriber leaving before the prompt
went out. If the verdict channel disconnects entirely, every outstanding prompt
gets its fallback applied so no packet is stranded.

**Pause is not a kill switch.** Rules are still evaluated while paused;
only the prompt is skipped, and only for flows that no rule is about. An
explicit Deny or Reject rule keeps blocking, and a flow that a rule may be
about but cannot be decided (see below) is still prompted. Pause has a deadline: the
daemon clamps the requested duration (24h maximum), reports the real resume
time, and auto-resumes at that wall-clock time, checked every second, even
across a suspend. If the wall clock was set back, the pause ends after the
granted awake time. A pause and a resume that arrive together cannot leave
the firewall paused with no deadline: the flag and its generation are one
atomic value.

**Malformed packets** never reach the rule engine. The parser rejects an
IPv4 header claiming `ihl < 5` (which would otherwise make it read "ports"
from inside the IP header), walks the IPv6 extension-header chain bounded to
8 headers, and classifies non-first fragments as neither TCP nor UDP. A
packet it cannot parse gets the default policy applied silently.

## Process attribution

Given a 5-tuple, the daemon has to name the program behind it, in the few
hundred microseconds before the packet's latency becomes visible.

1. **TCP `sock_diag` fast path.** A netlink `INET_DIAG_REQ_V2` exact-tuple query
   returns the socket inode directly. It works unprivileged and avoids
   reading the whole `/proc/net` table.
2. **`/proc/net/{tcp,udp}{,6}` fallback**, silently, whenever the fast path
   misses. With the eBPF socket-cookie map loaded, UDP also takes one
   `sock_diag` request per flow, in the kernel's orientation, for the sending
   socket's cookie. UDP always reads all relevant tables. Every UDP socket
   of the packet's uid on the flow's source port is a candidate sender,
   whatever its bound address or remote: a connected UDP socket can still `sendto()` anywhere, and
   `IP_PKTINFO` sets any local source address. Attribution needs one process
   that holds every candidate, so one program with separate IPv4 and IPv6
   sockets on a port (avahi, systemd-resolved on 5353) is attributed, while
   sockets of two processes of one uid on the port are ambiguous. A sender
   that closes its socket before the daemon reads the tables can still be
   attributed to another process holding the port: the closed socket has
   already left `/proc/net/udp` and `udp_diag`, and only a socket cookie
   recorded at egress would close that. An unreadable table, a lookup
   budget used up before the tables were read, or an ambiguous port leave
   attribution unknown (with `--debug` the journal says which: "table unreadable", "attribution budget expired",
   "udp attribution ambiguous"); an absent table (`udp6` under
   `ipv6.disable=1`) counts as empty. An unknown owner is judged like any
   other incomplete identity: rules that name no program still answer, and
   where a program rule may apply the flow is prompted with the identity
   shown as unknown. The packet's socket UID,
   when present, filters candidates. All comparisons run on canonical form,
   so `::ffff:a.b.c.d`
   rows in the v6 tables match plain IPv4 flows - which is what dual-stack
   Java, Go and node runtimes produce. Rows with inode 0 (TIME_WAIT,
   orphans) are dropped first so they cannot shadow a live socket.
3. **inode -> pid** via the diagnostic cookie when available, otherwise by
   walking `/proc/*/fd` for a `socket:[inode]` link. A shared or passed socket
   descriptor still does not identify which holder sent a packet.

   Without a cookie, the processes that lately connected for the same user
   are tried first, with a quarter of the time. Then come the processes of the
   socket's user, the newest first, then all others, and PID 1 last, which
   keeps the socket of every systemd `.socket` unit while a service uses it.
   When a process of root has the socket and a child of it that runs as
   another user has it too, the child is named. A child that has detached
   itself from its parent is not seen, and its packets carry the parent's
   name.

   One walk of a process's descriptor table reads at most 6000 entries (about
   20 ms). The rest of a longer table is left for the end of the search, and
   is read for a process of the socket's own user only. The process that the
   cookie names is walked to its end at once.

A search that runs out of time says nothing about the program. It is kept for
30 s, and the packet is dropped without an answer to the sender, a question or
a line in the log. TCP sends its first packet again after one second, a DNS
client after its own delay, and the search goes on where it stopped, with three
times the budget. A connection waits this way three times at most, then it is
judged as an unknown process. A verdict that does not depend on the program is
given at once. The journal says once a minute how many connections started
late. A search for another socket of the same user looks at the newest
processes for half of its time and then jumps to where the last search stopped,
because some programs open a new socket for every try.

An outbound packet the kernel queues without `NFQA_UID`, while uid reporting
is on, comes from a socket with no file: a kernel socket (NFS, Ceph, kernel
WireGuard, VXLAN) or an MPTCP subflow. The owner search still runs, and an
MPTCP subflow is attributed to the process holding the MPTCP socket. When it
finds no owner, the 5-tuple is not searched again for 60 s (at most 1024
tuples remembered), and its later packets are judged as an unknown process
with no uid; the prompt goes to root subscribers only.

Two bounded caches avoid repeated socket walks and image hashing:

| Cache          | Key                                         | Lifetime |
|----------------|---------------------------------------------|----------|
| inode -> pid   | socket inode                                | 2s       |
| exe digest     | dev, inode, length, mtime and ctime with nanoseconds | key change or eviction |

A resolved process record is reused for up to 1 s while `/proc/<pid>/exe`
maps the same image (device, inode, size, mtime and ctime); an exec of a
different image misses it. For that second it can serve stale credentials
after `setuid()`, stale arguments, working directory, mount namespace and
package data, and the old path and arguments after an exec of the same file
through another name (a hard link or a bind mount). The descriptor and start
time checks still run on every packet. A cache hit on the inode cache
is re-verified by reading the `/proc/<pid>/fd` link back before it is trusted.
The socket lookup has a budget of 50 ms per flow, counted while its thread runs:
on a computer so busy that the daemon has to wait for a processor, the wait does
not use it up. After one second by the clock the lookup ends in any case, because
every other new outgoing connection waits behind it. The lookups for one user's
sockets that find nothing, or that take longer than 10 ms, may use half a second
in a row and a quarter of the time after that. Past it they get 5 ms each until
the user has rested, so a program with thousands of descriptors cannot keep the
other users waiting.

The binary's SHA-256 is read through `/proc/<pid>/exe`, so it hashes the
image actually running even if the file on disk was replaced or deleted.
The same opened file supplies metadata and bytes. Content changes during
hashing are rejected; the mapped link, metadata and process start time must
still agree before publishing executable identity. The link is rendered in
the process's own mount namespace, so a path that names a different file in
the daemon's view leaves the executable unknown. A deleted image's
`" (deleted)"` suffix is dropped only for a process in the daemon's user
namespace whose image sits on a mount of its own mount namespace; elsewhere
the former path cannot be checked.

`Process::exe_confirmed` records whether the path names the mapped image on
the host: true when the daemon could stat the path and found that image, or
when the path is hidden from the daemon's sandbox (`ProtectHome`,
`PrivateTmp`, a Flatpak `/app`, a container's own file) while the process
shares pid 1's mount namespace (`/proc/<pid>/ns/mnt` equals
`/proc/1/ns/mnt`) and its image sits on one of that namespace's mounts, read
from `/proc/<pid>/mountinfo`. An Allow scoped to a path alone needs a
confirmed path; Deny rules and hash-pinned rules match the reported path
either way. An unconfirmed path makes such an Allow undecidable, so the flow
is prompted, and an Allow answered there is bound to the image's digest.

A digest is cached only
when the image's ctime was at least 2 seconds old as hashing began. Userspace
cannot set ctime and any write moves it, so a changed image misses the cache;
an unchanged one is never rehashed per packet on the single worker. The
exception is a store through a shared writable mapping, which moves ctime only
when the page is first dirtied; it needs write access to the file. Files over
64 MiB retain their path but have no digest. On the packet thread an image
whose ctime changed in the last 2 s is not hashed at all, and a settled image
with no cached digest is charged to a byte budget for its owner class
(root-owned images, or all others): 32 MiB/s, up to 256 MiB at once, at least
1 MiB per hash. While a budget is spent, or the image is unsettled, the
process has no digest for that flow: rules pinned to a digest cannot decide,
provenance reads unknown, and a prompt Allow cannot be bound to a hash.

A flow no rule decides, from a program whose image is unsettled, is therefore
held until the 2 s are over (`Worker::hold`). The program is then read again,
and the rules decide or the prompt opens with its digest. Without the wait, a
program just built, copied or updated was asked about as an unidentified
process, and its retransmit a second later was asked about again as an
identified one, or let through by a rule after a "block for now". A flow waits
once: if the image changed meanwhile, or the process ended or runs another
image, the prompt shows the program as it was first seen. Its other
connections join that prompt without waiting while the file is still
unsettled. One that gets a digest after that belongs to an identified program
and is asked about separately, also after a "block for now" on the first
prompt.

Held packets count against the caps on parked packets, and one program has at
most 64 connections held. A further one is dropped and recorded nowhere, and
is judged when the program retries. A retransmit replaces the oldest copy held
and takes over its deadline.

This remains a read-time snapshot: an exec after the final check can change
the process before the queued packet receives its verdict.

The kernel also reports the originating uid and gid with each queued packet
(`NFQA_UID` / `NFQA_GID`). Those are authoritative and override whatever
`/proc` said. When nothing can be attributed, `uid` and `gid` are `None` -
never a fabricated 0, which used to make unattributed traffic match root's
uid-scoped rules.

### With the eBPF layer on

A table fed by the exec/exit tracepoints fills in what `/proc` can no longer
give:

| field | while the process runs | once `/proc` is gone |
|---|---|---|
| `ppid` | `/proc/<pid>/status` `PPid` | exec event |
| `uid`, `gid` | `/proc/<pid>/status` | exec event, i.e. the values at `execve()` |
| `exe` | `/proc/<pid>/exe` | unknown; raw exec arguments cannot attest the mapped path |
| `cmdline`, `cwd`, digest, package | `/proc` | unknown |

`/proc/<pid>/status` is read as bytes and decoded lossily, so a process whose
name is not valid UTF-8 keeps its credentials and start time. When the
process has already exited, the record can preserve uid/gid/ppid. Its
executable and digest stay unknown without a readable, consistent mapped
image. Packet decisions still use the socket owner from
`NFQA_UID` when the kernel reports it.

It does **not** remove the socket -> pid step - NFQUEUE gives the daemon a
packet, not a pid - and it does not override a readable `/proc/<pid>/exe`,
because the exec event carries the path as passed to `execve()` (possibly
relative, possibly an unresolved symlink) while rules, the digest and package
provenance are all in terms of the canonical path of the mapped image.

Pid reuse is handled exactly, not heuristically: each exec record is bound to
`/proc/<pid>/stat`'s start time, captured by the ring-buffer consumer right
after the event arrives, and a lookup presenting a different start time drops
the record and falls back to `/proc`.

## Confined application trees

`cfc applications run` (`crates/cfc/src/confinement/`) starts a tree in a
`cfc-app-<id>.service` unit with a DynamicUser uid (61184-65519) in the host
network namespace, and writes the peers an administrator approved into a
root-sealed manifest, `/run/colony-firewall-apps/<id>/manifest.json`. The
unit's own cgroup filter (`IPAddressAllow=`) enforces that list after the
OUTPUT hook, so the tree's new flows still reach the queue first.

`crates/cfc-daemon/src/confinement.rs` is the daemon's side. For an outbound
flow with a DynamicUser uid, the worker looks for the tree: by
`/proc/<pid>/cgroup` of the process holding the socket, or, when no process
was found or its cgroup names no tree, by the uid, through the live unit
cgroup under `/sys/fs/cgroup/system.slice` that holds a process of that uid
(at most 16
pids read per tree, from `/proc/<pid>/status`). It reads the manifest with
the CLI gate's checks (root-sealed, at most 1 MiB, naming the same tree) and
caches up to 64 of them. The manifest then decides the flow, and nothing
prompts: no desktop UI can see a prompt about a DynamicUser uid, so a prompt
would always take `no_ui_action`. An approved peer is allowed and anything
else is refused, whatever the pause state or default policy. A rule refusal
still applies, a rule Allow only to an approved peer, and a route over `lo`
is refused even to an approved address, as the unit's
`RestrictNetworkInterfaces=~lo` refuses it. A Deny or Reject that may apply
but cannot be decided refuses, and so does a legacy hostname rule
(`dst_host`) that cannot be decided, Allow or not. An Allow left undecided
by incomplete identity leaves the manifest's answer.
A manifest that cannot be read or fails its checks approves nothing. A flow
with neither a pid nor a uid takes the ordinary path. The manifest's own
verdicts (approved peer allowed, any other peer refused, an undecidable Deny,
Reject or legacy hostname rule refused) are recorded with source `default`,
as there is no dedicated source for them yet; a verdict from a matching CFC
rule keeps source `rule`.

## Rule evaluation

Executable policies name the canonical mapped target explicitly. New CLI,
GUI, native import, OpenSnitch import and daemon writes refuse paths that
resolve through an alias instead of silently saving its current target.
Shipped system-service bundles intentionally select a current fixed target
from their candidate list. They do not track later alias changes.

Missing absolute targets remain valid before installation when their existing
ancestors need no rewriting and no unresolved symlink is present. An alias
installed there later needs operator review. Existing stored paths remain
fixed targets: older rules lost the original alias spelling, so an automatic
migration cannot recover that intent. This is a policy-entry contract; it
does not pin an inode, follow aliases at exec time, or attest future pathname
changes. Legacy alias intent loss is not repaired by this validation.

`RuleSet` is kept sorted so that lookup is a linear scan, and the order does
not depend on what SQLite happened to return:

1. specificity descending (how many scope predicates are set; a `/0`
   network is not counted, since it narrows nothing within its address
   family, nor are the sources `local` and `any`: `allow tcp/22 from local`
   loses to `deny tcp/22`)
2. Deny, then Reject, then Allow
3. oldest `created_at` first
4. `id`, as a total-order tiebreak

One override is applied during the scan rather than in the sort: a Deny or
Reject rule that names a program (`exe_path` or `exe_sha256`) wins over
every Allow rule that names none, whatever their predicate counts. Rules that
name a program keep their specificity order among themselves, so
`allow --exe X --dst-port 443` still beats `deny --exe X`. Everything else
keeps the order above. The scan holds the first matching generic Allow
instead of returning it, and only a lower program rule can still change the
answer: a program Deny or Reject replaces it, and a program Allow answers in
its place with the same action (it is credited with the hit, since it is what
keeps a lower program Deny from winning). The
relation is not a total order (program Allow 3 > program Deny 2 > generic
Allow 5 > generic Deny 4 > program Allow 3), so no sort key could express
it. The in-kernel precompute (`Engine::process_wide_action`) walks the same
way, and every kernel writer (exec, the resync, the exe table) asks
`Engine::denies_process_wide`, so the connect hooks refuse a process only when
the packet path would refuse every flow of it. The kernel writers have no
digest, so a rule pinned to one cannot be decided there. An undecidable Allow
ends the walk with no answer: the kernel entry is cleared and the packet path
decides, prompting if the identity stays incomplete. An undecidable Deny or
Reject (an exe-less `deny --sha256`) is walked past, and so is a Deny or
Reject that names a destination, since it refuses the flows it covers: a
program-wide refusal found below either still answers for the kernel, and an
Allow found below makes the walk abstain. So `reject --protocol udp
--dst-port 9999` ranked above `deny --exe X` keeps X refused in the kernel,
while an Allow above it that names a destination or a digest
(`allow --exe X --dst-port 443`, `allow --exe X --sha256 H`) keeps X out of
the kernel's table (the packet path still applies the Deny).

**Incomplete identity is asked, not refused.** When the process's
executable, uid or digest is unknown (an unattributed socket, a binary over
the hashing cap, a process gone before `/proc` was read), a rule that tests
the missing field can be neither matched nor excluded. The scan walks past
such a rule and remembers whether it was an Allow or a refusal. If the rule
that then answers agrees with every rule passed that way (all allow, or all
refuse), it answers. Otherwise the flow is prompted, the prompt names the
first rule that could not be decided (`PromptEvent.undecided_rule_id`), and
the UIs show the identity as unknown. An answer without a rule covers the
connection shown. When the program's path is known, a lasting Block can still
be stored; for an unknown program no rule can. A TCP or UDP flow for which no
process was found is not asked about at all and takes `no_ui_action`, unless its
socket belongs to the kernel (WireGuard, NFS). With no answering UI connected any
flow takes `no_ui_action`; a packet that cannot park on a prompt is refused
(see [bounded parking](#the-datapath-is-non-blocking)). A path-only Allow for a
process whose path is not confirmed (`Process::exe_confirmed`) is undecidable
the same way. Neither pause nor the loopback
allowance lifts such a flow, except one of an unknown program that only an Allow
may be about. The recorded event and the live feed carry the
undecided rule's id in `rule_id` with a source other than `rule`. A legacy
hostname rule (`dst_host`) that cannot be decided is still refused, since no
answer can establish the name.

Disabled and expired rules are filtered at lookup, so a `Seconds(n)` rule
stops matching the instant it expires rather than when the reaper next runs.
The maintenance task is scheduled on the next expiry
(`Engine::next_expiry_unix_ms`), so an expired rule also leaves the store and
the kernel's table at its deadline; it flushes hit counts to disk every 30
seconds, and retries a flush that failed (a database locked by another
writer) at the next one and at shutdown. Both run on the blocking pool, not
on the async workers. An edit that changes a rule's number of seconds starts
its lifetime again at the edit; one that keeps it keeps the original start.

Stored rules are checked again at load. A row that no longer passes the
API's gates is quarantined: kept on disk, not applied, named in the journal.
Some are corrected in memory instead (a refusal's ignored `parent_exe` or
`other` protocol dropped, a digest lowercased). A stored Allow with a field
this version does not know, written by a newer one, is quarantined, since
without it the rule could match more than it says; a Deny or Reject loads
without the field. The hit-count flush writes counts only, so it does not
erase such fields. Versions 0.9.3 and earlier still load such an Allow
without the field. Every daemon since 0.2.0 refuses a database whose schema
version is above its own, so a new narrowing predicate needs a
`SCHEMA_VERSION` bump if downgrades to those versions must stay safe.

## Rejecting, as opposed to dropping

`Deny` and `Reject` hand the kernel the same DROP verdict; they differ in
what the application sees. A dropped packet leaves the program hanging until
its own connect timeout. `Reject` additionally injects a refusal so it fails
immediately:

- **TCP**: an RFC 9293 reset, sourced from the address the program dialed.
  A segment carrying RST is never answered with a RST.
- **UDP**: an ICMP (v4) or ICMPv6 (v6) port-unreachable quoting the
  offending datagram, with the correct pseudo-header checksum.

Refusals for inbound flows and for outbound flows go through separate raw
sockets. Inbound refusals carry mark `0xcfc00001` and may leave the host.
Outbound refusals answer a local program and carry `0xcfc00002`, which the
snippet drops on any interface but `lo` (its first output rule, ahead of the
conntrack accepts) and accepts only with `oifname "lo"`. The daemon also
sends a refusal only when the flow's address on this host is one the host
holds (`getifaddrs`, re-read at most once a second; loopback always counts),
never from a subnet-directed broadcast address, and sends an IPv6 link-local
refusal out of the interface that holds the host's own link-local address,
or not at all when that cannot be told. The ICMP refusal sockets set
`ICMP_FILTER`/`ICMPV6_FILTER` with every type blocked (IPv4 filters types
below 32), so incoming ICMP costs them nothing. The raw TCP refusal sockets
still receive a clone of each incoming TCP segment, which their socket filter
drops.

The raw sockets are opened once at startup, not per packet, so a missing
`CAP_NET_RAW` is reported exactly once. Without it the daemon warns and
Reject degrades to a plain drop - it never fails and never panics. IPv6 uses
`IPV6_HDRINCL` so the header is ours; a kernel-built one would carry a local
source address and the application would discard the reset.

The verdict carries its action verbatim from wherever it came - a matched
rule, an answered prompt, or the default policy - so a persisted `Reject`
rule refuses exactly like an interactive one. Deny and Reject are only
merged at the very last step, when the kernel is told to DROP.

## Inbound rules in the kernel

`colony-firewall-nft-inbound.service` owns `table inet
colony_firewall_inbound`, and the table is loaded when inbound filtering is on.
The shipped file sends each new connection to the chain `judge`, which queues
it to the first queue. Once the daemon has an inbound queue
(`[nfqueue] queue_num` + 3324), it replaces the content of `judge`: the kernel
then drops closed ports and floods without asking. The code is in
`crates/cfc-daemon/src/inbound/`, and the two texts are `judge.nft` and
`judge-short.nft` there. The short one is for kernels that lack `nft_socket`,
`nft_fib` or `nft_limit`.

An `always` Allow that names a protocol, a port and at most a source network
puts its port into the sets `open`, `open4` and `open6` (`sets.rs`). The kernel
accepts these ports by itself in two cases: nobody reads the queue, or more
connections arrive than the daemon can judge. SSH therefore stays reachable
when the daemon is dead. A refusal that could win over the Allow takes the port
out again, or closes it to one network through `shut4` and `shut6`. A refusal
for one user's program is ignored on the ports of root that no program of this
user holds. A UDP rule with the source `local` stays out of the sets, so its
port closes with the daemon: the sets do not know which card a packet came
through, and one datagram with a forged source would be enough. For TCP, `local`
stands for the private networks the computer is on, without those that a VPN has a
part of (`shared_networks` in `local_net.rs`): an address of the VPN inside the
network of the card, or a route into it that leaves by the VPN. The answers to such
an address do leave by the VPN, so its peers would get in.

One task (`writer.rs`) runs every `nft` that writes the table, four times a
second at most, always with a whole text. Before the long one, a transaction of its
own empties the chain `seen`: packets pass the old chain until a text is in force, and
a UDP caller added meanwhile would stay in for 30 seconds after its rule is gone.
Every minute, and 5 and 15 seconds
after a start, it compares the table with what it would write, and repairs it.
It also keeps `/var/lib/colony-firewall/inbound-open.nft`, the short text for
the first queue, meant for a boot in which the daemon does not start. The daemon
starts before the network and stops after it and after sshd, so this file goes
by what was there last (`remembered.rs`): a network stays in it until the
computer is on another one, and so does the fact that a VPN has a part of it. A
port stays root's until somebody else holds it, and a user who held it beside root
counts until the port has been free.

Rule changes go through `rule_change::apply`. A change that closes one of these
ports is written to the file and to the kernel first, then to the database, then
to the kernel again, because until the database has it the daemon still accepts
with the old rules. When nft refuses, or does not answer within five seconds,
the rule stays and the client gets the error. Other changes are stored first.
When the disk is too full for the new file, the change is refused before anything
is touched, and the error says that the disk is full. The old file is never
deleted to make room. A full btrfs has no room for another one after that either,
and the file is what keeps SSH open when the daemon does not start. When the
database refuses a change whose file is written already, the old file comes back,
which takes no room: until the change is stored it keeps a second name,
`inbound-open.nft.before`. At a start the rules can differ from the file with
nobody there to refuse. The old file then stays, the journal says that it may
open a port that a rule closes now, and the daemon tries again every minute.

`UpsertRule`, `ApplyRules`, `DeleteRule` and the answers to a prompt or in the
blocked list compare the ways in to SSH under the rules before and after, on one
reading of the computer (`closed_by_change` in `reachable.rs`). `note` names what
the change closes: "sshd listens on port 22 and no rule lets it in", open sessions
that could not connect again, a VPN or a relay, an address family. A change that
can only let more in is not looked at, and while nothing is filtered only the first
of these is said.

### Switching it on and off

`colony-firewall-nft-inbound.service` is the only owner of the table: enabled
means that the next boot filters, a loaded table that this one does. The daemon
keeps no setting of its own. `SetInbound` (`inbound/switch.rs`) drives the unit
through `systemctl`, one switch at a time, in the order below. Under the SELinux
policy the daemon may not talk to systemd. It starts its own file again there, which
runs `systemctl` in another domain (`systemctl.rs`).

1. Read what listens, the open connections and the VPN interfaces. Stop when
   something cannot be read, when a program the caller wants to keep is gone,
   or when a way into the machine would close that the caller has not accepted
   (`losses` in `reachable.rs`). A port held by something of root that is only
   called like an SSH server counts too, and so does an SSH unit that is enabled
   while nothing listens (the id `ssh-unknown`, no port). The rules are asked about
   the program that listens, so a refusal of another program of root is no loss. An
   Allow that names the program does not count, because the kernel cannot keep a
   port open for one program when the daemon is gone. A port of SSH that no rule
   opens to anybody is a loss as well when it is not among `shown_tcp_ports`, the
   ports of the list the caller chose from: a list can be two seconds old. What the
   daemon keeps of the last reading is dropped after each switch.
   The open connections say more (`ssh_ports.rs`). One that a process of root named
   like an SSH server holds, on a port where something else listens, makes that port
   one of SSH (`xinetd`). When nothing listens there any more, the session has to
   come back on a port that sshd has now. One from this computer to its own sshd,
   held by a program that other machines can reach, makes that program a way in like
   a VPN (sslh). A UDP port of the temporary range does not count there: cloudflared
   calls out from one. IPsec stays a loss whatever the rules open, since ESP has no port.
   A VPN is no way in either when nobody with an address of the networks behind it gets
   in to SSH. Those are the networks of its interface and of the routes into it.
2. Store the rules that keep things open, in one transaction with that check. The
   caller sends the ports it has shown, and a UDP port of the temporary range gets a
   rule only when it is among them.
3. Write `/run/colony-firewall/inbound-checked` for the unit's guard and set
   `inbound-open.nft` aside, which would hide what the shipped file says.
4. `systemctl reload-or-restart`, then read the table back. It has to send new
   connections to the first queue. With another `queue_num` the unit needs a
   local copy of the shipped file, as the outbound one does.
5. Write the daemon's own text and `inbound-open.nft`.
6. `systemctl enable`, and `syncfs` on `/etc/systemd/system`. Without the last
   one a power cut undoes the switch.

No kernel text is written between 3 and 5. A change of a rule that would close a
port is refused during that time, because the lock on the rules must not wait
for `systemctl`.

A step that fails puts back what was there: a table that was not loaded is taken
out again, and the unit is enabled or disabled as before. Taking the table out
takes `disable --now`, so a unit that was enabled is enabled again after it. The
rules that were added go last, and only when neither a table nor an enabled unit
is left that was not there before the call, because they may be the only way in.
They also stay when the unit was enabled without a table: the next boot filters.
From on, the texts are written again without the new rules. The caller gets the
reason, which for a mistake in the file is the line `nft -c` names, and whatever
is not as it was. A client that hangs up does not stop a switch that has begun.

Off is `systemctl disable --now`, never a plain stop, which would take the
network managers down with the unit. The open questions about incoming
connections end with it, and the rules stay. When the table is gone and the unit
could not be disabled for good, on a read-only `/etc` for example, the reply is an
error that says so.

`GetStatus` reads the table, the unit, the other firewalls
(`other_firewalls.rs`) and the SSH ports when a client asks: the first three when
the last answer is over 10 s old or the rules have changed since, the ports once
a minute. It waits 2 s for them. After that the state is unknown.

### The guard of the unit

`colony-firewalld --check-inbound` (`inbound/guard.rs`) runs before the unit
loads its table, through `scripts/inbound-lockout-guard.sh`. It uses the same
`losses` with the rules of the database, opened read-only, or with those that
`ListRules` gives when a daemon runs and has the database locked. It exits with 3
when somebody who is connected over SSH could not come back, also when nobody reads
its standard error. When nobody would be cut
off, but SSH is in use on a port that nobody can vouch for, it exits with 1 and
says so in the journal. The script refuses the load on 3 and on nothing else.
NetworkManager and systemd-networkd require the unit, so a refusal for any other
reason would cost the machine its network at boot. At that point nobody is
connected, and neither the configuration nor the database is opened.

The unit runs the script once before that, with the word `state`, as its
`ExecCondition=`. When `/var/lib/colony-firewall` does not exist, the start is
skipped and counts as no failure: `inbound-open.nft` is not there, the daemon has no
place for its state, and the table would close SSH to everybody. `After=` names the
mounts that can hold the folder, so a slow disk is not taken for a missing one.

### The first start after an installation

A first installation leaves an empty file, `/var/lib/colony-firewall/new-install`
(see [packaging](packaging.md)). The daemon uses it once
(`inbound/switch/first_start.rs`), in the background after `READY=1`, because
sshd waits for the network and the network for the daemon:

1. Ask systemd every two seconds for `FinishTimestampMonotonic`, until the boot
   has been over for a minute. A VPN can create its interface some seconds after
   the end of the boot. On a computer that has been up for longer there is
   nothing to wait for.
2. Look for the ports of SSH and for VPNs: their interfaces, and the servers that
   make one for each client and have none before (`VPN_SERVERS` in `reachable.rs`:
   ocserv, accel-ppp, pptpd, xl2tpd, SoftEther). A server with another name that
   does the same is not noticed.
3. Turn the switch as `SetInbound` does, with the rules `inbound-ssh-<port>` for
   each port of SSH and `inbound-mdns` for `.local` names from the local network.
   A rule is not stored when one with its name is there, or one that a button
   stored for the port, nor for a port of SSH that a lasting Allow is about. Another
   Allow about that port gives the new rule its source. Whether a refusal wins over
   them is not asked: that nobody gets in is no reason to let in others.
4. Delete the file and call `syncfs`.

When the unit is enabled and its table loaded already, the switch is left out: the
rules of step 3 are stored, and the journal names what is closed all the same.

Filtering stays off when SSH is in use on a port that was not found, when a VPN
could be the way to SSH and no rule opens its port, when a port of SSH would have
no rule, when nobody could be asked about incoming connections, when the boot is
not over after five minutes, and when the switch fails. The reason goes to
`/var/lib/colony-firewall/inbound-off-reason` before the first file is deleted,
and from there to `GetStatus`. It is deleted when the kernel filters, whoever
loaded the table, and by `SetInbound(off)`. It does not say whether filtering is
on; only the kernel does.

The daemon does not try twice. A server that was stopped at the first start would
otherwise be closed at some boot months later. Only a crash, a power cut or a stop
of the daemon or of the computer leaves the file, and the next start then does the
whole sequence again. It finds the rules by name, and completes or takes out a
table that was loaded but not enabled. Turning the switch during the wait, on or
off, or deleting the file ends the first start without a change.

A daemon that systemd did not start (`STATE_DIRECTORY` is missing) and one under
`--dry-run` leave the file to the next one: their rules can be in another database.

## Event log

Every verdict is persisted off the packet path. The worker verdicts a parsed
refusal first, queues its row straight into the event writer's bounded queue
with `try_send`, then logs it to the journal. Allow rows reach the same queue
through a feeder on the live feed. The writer commits in batches with WAL and
synchronous=FULL.

```
parsed Deny/Reject --> verdict --> bounded queue --> async writer
                                   \-> journal (20 lines/s) -> live feed
Allow             --> verdict --> live feed --> bounded queue --> async writer
```

The journal line is budgeted on the packet thread: 20 `connection blocked`
lines a second at info level, then debug lines and one info summary a second
with the count, so a refusal flood cannot push the control-plane audit lines
past journald's per-unit rate limit.

Incoming connections have budgets of their own, for the journal, the event log
and the live feed together: 20 refused and 200 allowed ones a second, the rest
only counted. Somebody who scans the machine can therefore not hide who got in.

Nothing on the worker thread waits for the database. An fsync per refusal
there let a flood of refused packets stall every new flow on the machine, and
a failed or slow commit used to end the worker, which dropped all new
non-loopback traffic until systemd restarted the daemon. Now a full queue,
feeder lag or a failed batch commit (full disk, I/O error) costs rows instead:
they are counted and logged ("events were not persisted", "event log write
failed"), and the journal names each refusal within its budget. Rows still in the
writer's batch, at most about a second of them, are lost on a crash, a power
cut or a stop. This does not audit malformed packets, nftables drops or
kernel-ring refusals. It is not a lossless audit or protection against root
rewriting the database.
The table is pruned to `[events] max_rows` every 60 seconds. Incoming
connections get at most a quarter of it, refused ones at most an eighth.
`ListEvents`
queries it with executable-substring, action and since filters; `cfc log` is
the front end. The action and start-time filters use the index
`idx_events_action_ts` on `events(action, ts_unix_ms)`, created when the
daemon opens the database (an existing one included, so the first start
after an upgrade builds it; the schema version stays 1). A substring filter
on the executable still scans the table. Queries run on the blocking pool,
two at a time. Event sources are `rule`, `user` and `default`: timed-out
prompts are recorded as `default`, like `no_ui_action`, `inbound_action`,
a packet that could not open a prompt, and undecidable legacy hostname rules.
A refusal during a quiet period keeps the source of what started it: `user`
after "block for now", `default` after a timeout. A row stores a
destination host name only when it was confirmed by a reverse lookup.

## IPC and the trust model

The daemon is root and drives the packet filter, so the control socket is
the entire attack surface. Two layers:

1. **File permissions.** After bind, the socket is chowned `root:<group>`
   (default `colony-firewall`) and then chmodded 0660 - in that order, so it
   is never briefly group-readable by the wrong group. If the group does not
   exist the daemon does not refuse to start: it warns with the exact fix and
   leaves the socket 0600, root-only.
2. **Who the peer process is.** Read-only RPCs (`ListRules`, `GetStatus`,
   `ListEvents`, `ListBlockedPrograms`, `ListInbound`, `StreamConnections`,
   `StreamPrompts`) are open to any peer that got past layer 1. Change RPCs
   (`SubmitVerdict`, `DecideBlockedProgram`, `UpsertRule`, `DeleteRule`,
   `ApplyRules`, `SetPaused`, `SetInbound`) are accepted from root (or the
   daemon's own uid) and from the installed app and tray only. From
   `SO_PEERCRED`'s pid, `official.rs` checks, between two start-time reads,
   that the process runs in the host namespaces, is not traced, runs under
   no seccomp filter (one can fake the prologue's `close_range`), has sealed
   itself (`cfc_client::seal_official_process`: inherited descriptors closed,
   non-dumpable), runs one of the root-sealed `[ipc] official_clients`
   binaries by device and inode on a host mount without `nosuid`, holds this
   connection's client end itself (`UNIX_DIAG` names it) and mapped no
   executable file that is not, by device and inode, a root-owned file in
   sealed directories on such a mount. `nosuid` is judged from
   `/proc/1/mountinfo`, not the unit's own mount namespace; on an overlayfs
   root the device is not compared. The check runs on the blocking pool.
3. **polkit.** `SetPaused` (pause and resume), `ApplyRules`, `SetInbound`,
   and an `UpsertRule` (or an answer) storing an enabled Allow that names no
   program, or an inbound one that is not limited to the caller's own uid,
   from the app or tray, also need `CheckAuthorization`
   for `org.projectcolony.firewall.pause`,
   `org.projectcolony.firewall.import-rules`,
   `org.projectcolony.firewall.allow-every-program` or, for the switch and
   the inbound rules among these, `org.projectcolony.firewall.inbound`
   (`polkit.rs`, one system-bus connection per call, 120 s timeout, the
   dialog cancelled on expiry). The policy keeps an authorization for a few
   minutes only for rule import; the others ask every time. Root is never
   asked. `SetInbound` asks once, for the switch and the rules it stores.

Every other peer is read-only. Its prompt subscription is not counted in the
router's census, so `no_ui_action` still applies when only such peers
listen, and it never enters a prompt's audience. An answering subscription
is checked again before each prompt it is handed; one that fails (an app or
tray whose binary an upgrade replaced) ends with the reason, which drops it
from the census. Prompt ownership comes on
top: the daemon records which answering subscriber uids actually received
each prompt and refuses a verdict from anyone else, so one desktop session
cannot answer another's. Root is exempt. A prompt with no owner uid (a kernel
socket) is delivered to root subscribers only. A closed UI leaves the census
at once, so the next prompt takes `no_ui_action` instead of waiting out the
timeout.

The feeds are scoped too. In `StreamConnections` and `ListEvents` a non-root
peer sees its own uid's flows in full; for other flows it gets the
addresses, ports, protocol, verdict and owner uid, with the process shown as
`<unknown>`, pid 0, and no command line, working directory, digest, package,
host name or rule id. A non-root executable filter searches only the caller's
own rows. `ListBlockedPrograms` returns the caller's own programs only, and
`GetStatus` counts the same ones; root sees every user's. A client that asks for
the entries about incoming connections also gets the system services and the ports
without a program that other machines were refused, which `GetStatus` counts apart
in `inbound.blocked`.

Resource limits apply to non-root peers only (root and the daemon's own uid
take no share): 32 connections, 16 `StreamPrompts`/`StreamConnections`
subscriptions, 2 `ListEvents` calls and 1 `ListInbound` call in flight per uid,
and 256, 256, 32 and 32 for all non-root uids together. Past a limit a call gets
`RESOURCE_EXHAUSTED` and an extra connection is closed at accept. One
connection carries at most 32 concurrent HTTP/2 streams, a connection that
sends no HTTP/2 preface within 10 s is closed, and running out of
descriptors pauses the accept loop for 100 ms instead of spinning it.

Values arriving over the wire are decoded strictly. An unspecified or
out-of-range action or duration is an `InvalidArgument` error, not a silent
fall-through to the zero value - which happened to be Allow.

Every change RPC (allowed or refused, with the official image and the polkit
action) and every Deny/Reject verdict (within the journal budget above) is
logged to the journal with the calling uid and pid. A prompt answer is logged
as `verdict submitted` before any await, and its standing rule as
`prompt rule stored` or `prompt rule not stored`; `rule delete` is logged
with the store write. A client that hangs up during a polkit dialog cannot
drop these lines. See [hardening](../guide/hardening.md).

## Threading model

`colony-firewalld` runs on a multi-threaded tokio runtime:

- **nfqueue workers** - two blocking threads, one for each queue, each with its
  own netlink socket, recv loop, parked-packet maps and reject injector. The
  first queue is for outgoing connections, the second (`queue_num` + 3324) for
  incoming ones. Everything on the packet path is synchronous; nothing here
  awaits. When either ends, the daemon does.
- **receiver search** (`receivers.rs`, thread `cfc-receivers`) - reads the
  descriptors of every process to find who holds a listening socket. The inbound
  worker keeps the packet meanwhile, for 6 seconds at most, and looks at the
  answer on its beat. After an Allow it waits for a search that began after the
  click.
- **inbound writer** (`inbound/writer.rs`) - the one task that writes the inbound
  table and `inbound-open.nft`. nft runs on the one thread of this task
  (`cfc-inbound`), not on the blocking pool, where rule changes wait for it. When
  the task ends, the daemon does: nothing else repairs the table.
- **decision engine** - sync, hot path. Rule lookup under a
  `parking_lot::RwLock`; hit counts accumulate in memory and are flushed
  every 30s.
- **prompt router** - bridges the sync worker to async gRPC subscribers.
  Prompts, their updates and their ends go out on a broadcast channel;
  outcomes go back on a dedicated channel the worker polls. One task per open
  prompt publishes its updates and applies its timeout, and one task files the
  worker's reports into the list of blocked programs.
- **ipc server** - tonic gRPC over the Unix socket.
- **event writer** - batches every verdict into SQLite and prunes on a timer.
  The worker queues refusals into it after their verdict and never waits for
  it; rows it cannot take are counted and logged.
- **storage** - sqlite behind a mutex. Reads are served from the in-memory
  `RuleSet`. Production startup requires WAL with synchronous=FULL. The daemon
  opens the database with `locking_mode=EXCLUSIVE`: the index of the WAL is then in
  its memory and not in a mapped `rules.db-shm`, where a write ends the process with
  SIGBUS when a btrfs disk is full. Nobody else can read the database meanwhile. When
  another program has it open at the start, the daemon shares it instead. The packet
  path never touches it. Event-log queries, rule writes, the hit-count flush,
  rule expiry and the in-kernel resync run on the blocking pool, never on the
  async runtime workers.

## Lifecycle and systemd integration

The unit is `Type=notify`. `READY=1` is sent only once **both** the first queue
and the control socket are bound, so "started" means "actually filtering".
A failure to bind one of them propagates and the process exits non-zero *before*
READY, so systemd marks the unit failed and `Restart=on-failure` retries - it
used to exit 0, which under the shipped fail-closed nftables rule meant a healthy
looking unit and a blackholed machine.

The second queue is not needed for READY. When its number is taken, or when the
receiver search cannot be started, the daemon warns and goes on without an
inbound worker. The writer then sends incoming connections to the first queue,
where only rules decide: nobody is asked about them, a rule that names a program
lets nothing in, and `GetStatus` says why in `cannot_ask_reason`.

`WatchdogSec=30` is backed by a real liveness signal rather than a timer
that always fires. Each worker stamps the time on every turn of its loop, and
no turn blocks for more than a few milliseconds (the idle wait is
`RECV_POLL_INTERVAL`), so an idle machine keeps the stamps fresh and is never
mistaken for a stall. The main task heartbeats `WATCHDOG=1` every 10s and
withholds it once the older of the two stamps is 60s old, which bounds detection
of a wedged daemon at about 90 seconds.

Signals:

- **SIGTERM / SIGINT** - graceful shutdown: `STOPPING=1`, both queues closed,
  the inbound chain sent back to the first queue for whichever daemon starts
  next, final hit-count flush, control socket removed.
- **SIGHUP** - reloads `profile`, `[default_policy]`, `[prompts]` and
  `[provenance]` in place, without dropping a packet. The policy lives behind a
  shared `RwLock` that the engine and the prompt router read per decision, so the
  next prompt uses the new timeout. A config file that fails to parse, or is
  missing when the signal arrives, is rejected with an error and the running
  policy is kept: SIGHUP reads through `Config::load`, where a missing file
  is an error, while startup uses `Config::load_or_default`. Everything else
  (the queue number and tuning, the database path, the socket path, the
  event cap, the pause default, the IPC settings, the eBPF layer, `[dns]`)
  is bound at startup and needs a restart.

## The eBPF layer

The kernel-side programs (`crates/cfc-ebpf`, built separately by
`cargo xtask build-ebpf`) and their userspace loader (`cfc-daemon/src/ebpf/`).
The loader is compiled in by default (the `ebpf` cargo feature, which is what
pulls `aya` in); the runtime defaults to automatic loading when the host supports it.
Compiling it in is not the same as running it: while the config switch is off,
`start` returns before any `bpf(2)` call, so a default build is exactly as
inert as one built with `--no-default-features`.

| program | attach | what the daemon does with it |
|---|---|---|
| `tracepoint/sched/sched_process_exec` | `sched:sched_process_exec` | fills a pid -> (exe, comm, uid, gid, ppid) table |
| `tracepoint/sched/sched_process_exit` | `sched:sched_process_exit` | evicts only on confirmed thread-group death |
| `cgroup_skb/ingress` | cgroup v2 root | copies received DNS response payloads; the names label flows as unverified and never decide a rule |
| `cgroup/connect4`, `cgroup/connect6` | cgroup v2 root, link **pinned** | refuse `connect()` for pids the daemon has denied outright, before a packet exists |

**In-kernel denials.** The connect hooks refuse an executable denied
process-wide with `EPERM`. Pinned denials outlive the daemon. Conditional rules,
prompts and Allow decisions remain on the normal NFQUEUE path. The pins live
under `/sys/fs/bpf/colony-firewall/v<ABI>`, now `v5`; the first start of a
new ABI removes the other versions' directories. When one cannot be removed,
that version's connect pair stays attached beside the new one and keeps
refusing by a map nothing steers, and an error in the journal is the only
sign: a cgroup link attach always stacks (`BPF_F_ALLOW_MULTI`), whatever the
attach mode, and detaching a link the daemon holds no pin for needs
`CAP_SYS_ADMIN`, which the unit does not grant. Remove
`/sys/fs/bpf/colony-firewall` by hand, or reboot.

A daemon that does not run the layer (`[ebpf] enabled = false`, the object
missing, untrusted or unreadable, or a failed load) removes
`/sys/fs/bpf/colony-firewall` at start, so a previous daemon's denials do not
keep refusing with nothing to lift them. It warns only when a link pin
(`connect4`, `connect6`, `exec`, `exit`) was there; an empty version
directory goes with a debug line. Under `--dry-run` nothing is removed, and
`cfc status` reports the in-kernel level `unsteered`: a previous daemon's
pins are attached and refusing, and this daemon does not steer them (also
after a failed removal).

A rule change reaches every running process, including ones started before
the daemon: the resync judges every pid in
`/proc` plus every pid already in `VERDICTS`. It runs on the blocking pool
after the change is committed, and a burst of changes costs one or two runs.
A deny is written only while its process still runs, and a rule change does
not overwrite the verdict of a process that exec'd another program
meanwhile. In-kernel denials need exit eviction (the exit consumer, or an
exit program that reads `group_dead`). Without it the daemon writes no deny,
the exec program's precommit gate stays shut, existing entries are only
cleared, and the packet path enforces every rule; the startup notes say
"process exits are not tracked".

The daemon's in-kernel verdicts (`on_exec` and the resync) take a
process's identity from the same checks as the packet path: a process whose
`/proc/<pid>/exe` names a different file in the daemon's view (a container,
`unshare -rm`), or whose image the daemon cannot open (FUSE without
`allow_other`, an LSM denial), is unknown, so the daemon writes no deny for
it from a host path rule. `" (deleted)"` is stripped only for an image on
the process's own mount in the daemon's user namespace. The exec program's
precommit has no such check. It hashes the `execve()` string, so a
container's `/usr/bin/curl` started while `EXE_RULES` holds a host
`deny --exe /usr/bin/curl` is refused in the kernel: until `on_exec`
corrects the verdict while the daemon runs, until the process exits or the
next resync if the exec record is lost, and for the process's lifetime while
no daemon runs.

`EXE_RULES` lets the exec program refuse a program started while no daemon
runs. It hashes the string `execve()` was handed, so the daemon compiles only
rules whose path is a canonical ELF regular file shorter than 255 bytes, the
one case where that string and the image `/proc` reports agree. A path the
daemon cannot resolve or open (under `/home` or `/tmp`, hidden by the unit's
sandbox) is compiled without these checks. Scripts, symlink aliases, FIFOs
and devices, and longer paths are left out; while the
daemon runs, it still installs their denies from `/proc`, on exec and on rule
changes. With no daemon, any other spelling of a denied program's path
(`/bin/curl` on a merged `/usr`, `//`, `..`, a symlink, `fexecve()`) starts it
unrefused.

**Fast Allow was removed.** It marked the sockets of a process a lasting Allow
covered so that nftables accepted them ahead of the queue. A socket mark cannot
prove the current sender's identity, and lifecycle checks do not repair that
property, so it opened bypasses; it was disabled in 0.7.0 and its userspace
side is gone. The `[ebpf] fast_allow` keys still parse and only log a warning.
ABI v5 drops the rest from the kernel object: the `FAST_ALLOW`,
`FAST_ALLOW_UNTIL`, `FAST_ALLOW_MARK` and `ALLOW_EVENTS` maps, the mark logic
and the unread `PROCS` map. A v5 daemon needs a v5 `cfc-ebpf.o`; an older
object fails the ABI check and the layer stays off, so the two are upgraded
together. Startup still flushes the legacy nft `fast_allow` set once, in
tables loaded by older snippets (the current snippet no longer declares it).
The nft snippet has no mark-set accept rule for application marks, and
package upgrades reload active nft units with one atomic transaction. A failed
flush emits an error and requires operator action before filtering can be
relied upon.

**Compatibility exit handling.** When `sched_process_exit` exposes `group_dead`,
the kernel evicts only on confirmed process death. Without that field, it
preserves identity and deny entries on thread or leader exit and reports the
leader's exit as a candidate. The daemon evicts a candidate once
`/proc/<pid>/task` is absent or lists only a zombie leader. The event usually
arrives before that, while the leader is still exiting or its workers still
run, so such a candidate is checked again every two seconds until its group is
gone, or dropped once its pid belongs to another process. At most 1024
candidates wait; past that the oldest leaves its entries to exec or the next
reconciliation.

**Loaded from a path, not embedded.** The kernel-side crate needs a dated
nightly (or `RUSTC_BOOTSTRAP`, as in the Arch recipes), `-Z build-std=core` and
a matching `bpf-linker`, and is deliberately
excluded from this workspace so a plain stable build never touches any of that.
`aya::include_bytes_aligned!` would hand that dependency straight back - so the
object is installed to `[ebpf] object_path` (default
`/usr/lib/colony-firewall/cfc-ebpf.o`) and read at startup instead. The two
build graphs stay independent and are matched at install time.

**BTF, done by the loader.** Rust/aya has no CO-RE field relocation, so the
programs cannot look up `task_struct::real_parent` themselves; they read two
`.rodata` globals that default to 0 ("unresolved", report ppid 0). The loader
parses `/sys/kernel/btf/vmlinux` and patches both offsets in before load. It
parses the blob directly rather than through `aya::Btf`, because aya-obj 0.6
exposes `id_by_type_name_kind` and keeps every route from a type id to a member
offset `pub(crate)`. Side benefit: the parser has no aya dependency and is unit
tested in the default build.

**Ring buffers.** One tokio task per buffer, each a `tokio::io::unix::AsyncFd`
around `aya::maps::RingBuf`: await readable, drain everything present, clear
readiness. Records are copied out of the mapped ring immediately, so a slow
consumer never holds the producer's tail. None of this is on the packet path -
the consumers write into the process table and the DNS cache, and the NFQUEUE
worker only ever reads them.

### The kernel-side crate

`crates/cfc-ebpf` compiles to a single BPF ELF object holding the programs in
the table above and the maps listed under [Maps](#maps). Nothing in it loads or
attaches anything - that is the daemon's job (see
[Loading](#loading-attaching-and-capabilities)).

Its userspace counterpart is [`cfc-ebpf-proto`](#shared-types-cfc-ebpf-proto),
which owns the shared `#[repr(C)]` event structs **and** all the DNS/IP parsing
arithmetic. That split is deliberate: verifier-constrained code is close to
untestable in place, so every branch that can be expressed as pure `no_std`
arithmetic lives in `cfc-ebpf-proto` and is unit-tested on the host against
hand-built packets.

### Shared types: `cfc-ebpf-proto`

`crates/cfc-ebpf-proto` holds the types and parsers shared between the
kernel-side programs and the userspace daemon.

It is dependency-free and compiles both as `#![no_std]` (for
`bpfel-unknown-none`) and with `std` (default, for the host). Same source, same
struct layouts, same parsing code on both sides - which is the point.

#### What lives here

**The wire format.** `ExecEvent`, `ExitEvent`, `DnsPacket` and
`ConnectReport` are the exact byte layout of the BPF ring buffers and hash-map
values. All of them are `#[repr(C)]` POD with **explicit** padding fields, so
`size_of` is stable and the kernel never copies uninitialised padding into a
ring buffer. The sizes are frozen by compile-time ABI assertions and tests:

| type | size |
|---|---|
| `ExecEvent` | 292 |
| `DnsPacket` | 514 |
| `ConnectReport` | 24 |
| `ExitEvent` | 4 |

`DnsAnswer` (276 bytes) is the parser's output in the daemon and never crosses
the kernel boundary, so it is not part of the ABI assertions. The counters in
`ENFORCE_STATS` are slots `DENIED` (0), `UNKNOWN` (1) and `REPORT_DROPPED`
(2).

**The parsers.** `dns` and `net` hold the arithmetic half of the
`cgroup_skb/ingress` program: DNS header/question/answer walking with
compression-pointer support, and IPv4/IPv6 → UDP payload offset math.

They are written to the eBPF verifier's rules - no panics (`slice::get`, never
`&buf[a..b]`), no unbounded loops, no dynamic slicing, no allocation, tiny stack
frames - but they are *ordinary Rust functions*, so the host test suite drives
them directly with hand-built packets. That is the whole reason the module is
here rather than in the kernel-side crate: a BPF object cannot be unit-tested, but this
can, and it is where all the interesting off-by-one risk lives.

Covered by the tests: plain `A` and `AAAA` records, compressed owner names,
`CNAME`-then-`A` chains, every truncation prefix of a valid packet, lying
`rdlength`, wrong `rdlength` for the record type, non-`IN` classes, forward and
self-referential compression pointers, over-long names, over-long jump chains, a
9-answer response proving the 8-answer cap, parsing at a non-zero base offset
(as the BPF scratch buffer does), and a small random-garbage fuzz loop. Plus
IPv4 options, IPv4 fragments, IPv6 extension headers, and payload-length
clamping on the `net` side.

#### Features

* `std` *(default)* - adds `comm_str()`, `filename_str()`, `name_str()`
  (lossy, never panic on invalid UTF-8 or an unterminated buffer), `ip_addr()`,
  `set_ip()` and readable `Debug` impls.

The kernel-side crate depends on this one with `default-features = false`.

`aya::Pod` is deliberately not implemented here: see
[Consuming the types](#consuming-the-types).

### The exec tracepoint: `cfc_sched_process_exec`

Fires on every successful `execve`. For each one it:

* reads `pid`/`tgid` from `bpf_get_current_pid_tgid()` and `uid`/`gid` from
  `bpf_get_current_uid_gid()`;
* copies `comm` via `bpf_get_current_comm()`;
* resolves the executable path from the tracepoint's `__data_loc filename`
  field (see below);
* best-effort resolves `ppid` (see [ppid](#ppid-and-the-absence-of-co-re));
* checks the path against `EXE_RULES` and writes or clears the pid's entry in
  `VERDICTS` (see [In-kernel denials](#the-ebpf-layer));
* pushes the resulting `ExecEvent` to the `EXEC_EVENTS` ring buffer.

#### The `__data_loc` dance

`/sys/kernel/tracing/events/sched/sched_process_exec/format` reports:

```text
field:unsigned short common_type;         offset:0;  size:2;
field:unsigned char  common_flags;        offset:2;  size:1;
field:unsigned char  common_preempt_count;offset:3;  size:1;
field:int            common_pid;          offset:4;  size:4;

field:__data_loc char[] filename;         offset:8;  size:4;
field:pid_t          pid;                 offset:12; size:4;
field:pid_t          old_pid;             offset:16; size:4;
```

`filename` is *not* the string. It is a 4-byte word encoding
`(length << 16) | offset`, where `offset` is relative to the start of the
tracepoint record and points into the record's variable-length tail. So:

```rust
let field_off = EXEC_FILENAME_DATA_LOC.load();          // patched at load time
if field_off == 0 || field_off > 64 { return; }         // sentinel, and bound
let data_loc: u32 = ctx.read_at::<u32>(field_off)?;     // bpf_probe_read_kernel
let offset =  (data_loc & 0xffff) as usize;
let len    = ((data_loc >> 16)  ) as usize;
let src    =  ctx.as_ptr().cast::<u8>().add(offset);
bpf_probe_read_kernel_str_bytes(src, &mut event.filename)
```

`bpf_probe_read_kernel_str_bytes` returns the bytes *excluding* the trailing
NUL, which is exactly the `filename_len` userspace wants. Paths longer than 256
bytes are truncated.

**Where the field is, is not assumed.** `EXEC_FILENAME_DATA_LOC` is a
`.rodata` global, patched by the loader from the format file above
(`cfc-daemon/src/ebpf/tracefs.rs`), exactly as the `task_struct` offsets are
patched from BTF. It has been 8 on every kernel this has run on and the
`common_*` header is about as stable as the tracepoint ABI gets - but the
failure mode of guessing wrong is silent and ugly. Read four bytes of whatever
field actually sits at offset 8, decode them as `(len << 16) | offset`, and the
program copies a plausible-looking path out of the middle of the record.
Nothing downstream can distinguish that from a real filename, so it would
surface as a firewall confidently attributing connections to a program that
does not exist.

Three outcomes, all handled in the loader:

| format file says | loader does | kernel side does |
|---|---|---|
| `__data_loc`, `size:4` | patches the offset in, unconditionally | reads it |
| `__rel_loc`, or another width | patches **0** in | reads nothing |
| unreadable | leaves the built-in 8 | reads offset 8 |

The middle row is the one that matters. Detecting an unreadable layout in
userspace and leaving the kernel program to read offset 8 anyway would be
byte-for-byte the silent failure this exists to prevent, so the refusal has to
reach the kernel. `0` is that signal.

The `> 64` bound is not belt-and-braces either. As a `const` the offset was a
compile-time literal and the verifier knew the exact address; read from a
global it is a runtime value with umax 2^32-1, about to be used in pointer
arithmetic on the context, and the verifier refuses the program without a
bound. A mask would not do - the point is to *reject* an implausible offset,
not fold it into range.

Measured cost of making it patchable: **+9 verified instructions** (248 → 257).

#### Why not `tp_btf`

A BTF-powered raw tracepoint would skip the format file entirely, reading
`bprm->filename` from the kernel's own type information. It was rejected
because it makes BTF **mandatory** for the exec *and* exit programs, where
today BTF is optional and its absence costs only `ppid`. A kernel built without
`CONFIG_DEBUG_INFO_BTF` would go from "process tracking, minus parent pids" to
"no process tracking" - a strange trade for a change whose purpose is to widen
the set of machines that work. Its residual assumption, that `bprm` is
raw-tracepoint argument 2, is also an undocumented internal detail whose
failure mode is the same silent wrong answer.

Reading the format file adds no dependency: aya already reads
`<tracefs>/events/sched/sched_process_exec/id` to attach at all, a sibling of
`format` in the same directory. No readable `format`, no attached program for
the offset to matter to.

### The exit tracepoint: `cfc_sched_process_exit`

Evicts process identity and deny state only when the tracepoint's `group_dead`
field confirms that the final thread has exited. The loader discovers that
field's offset from the live tracefs format.

On kernels without a readable `group_dead`, thread and leader exits preserve
identity and denials. Leader events are candidates for userspace cleanup only
after `/proc/<pid>/task` disappears. A leader can exit while workers remain, so
leader exit cannot justify eviction. This conservative fallback can retain stale
denials until exec or reconciliation; immediate final-thread cleanup is not
guaranteed on those kernels.

### The DNS observer: `cfc_dns_ingress`

Matches inbound UDP datagrams with **source port 53** and copies the DNS
payload into the `DNS_PACKETS` ring buffer as a `DnsPacket`. It always returns
`1` (pass) - it is an observer and never drops traffic.

It does **not parse DNS**. That is the whole design, and it is not a
simplification for its own sake: in-kernel DNS parsing does not fit in the
verifier's complexity budget. See
[Why the DNS parsing is in userspace](#why-the-dns-parsing-is-in-userspace).

What the kernel half does, in order:

1. `skb->len >= 40` (the shortest possible IPv4 + UDP + DNS header);
2. read the first 10 bytes onto the stack and check the IP protocol byte for
   UDP, so the TCP traffic that makes up most of what a host receives costs
   no map lookup and no copy;
3. copy up to 80 bytes - the worst-case header stack - into `PKT_SCRATCH`;
4. `cfc_ebpf_proto::net::udp_payload_from_l3` to confirm IPv4/IPv6 + UDP,
   unfragmented, and to locate the payload;
5. source port == 53;
6. payload length >= 12 and the **QR bit** set (`payload[2] & 0x80`) - one byte
   of sanity so a stray port-53 datagram does not cost a 514-byte record;
7. reserve a `DnsPacket`, copy the payload straight from the skb into it, write
   the length, submit.

Everything past that - opcode, rcode, section counts, questions, answers,
names, compression pointers - is the daemon's job.

#### Why `cgroup_skb/ingress` and not `socket_filter`

| | `cgroup_skb/ingress` | `socket_filter` |
|---|---|---|
| scope | every socket of every task in the cgroup | one socket you attached to |
| system-wide DNS | attach once to the root cgroup v2 | needs an `AF_PACKET` socket + `CAP_NET_RAW` |
| skb starts at | **L3** (IP header) | L2 (Ethernet), with per-link variation |
| capability | `CAP_NET_ADMIN` (which the daemon needs anyway) | `CAP_NET_RAW` |

`socket_filter` would have forced the program to parse Ethernet/VLAN headers
whose shape varies per interface, for no benefit. `cgroup_skb` hands us the IP
header directly and covers the whole machine from a single attach, using a
capability the firewall daemon already holds. The trade-off is that it only sees
tasks inside the attached cgroup - attaching to `/sys/fs/cgroup` (the v2 root)
covers everything.

#### What the DNS parser supports

The parser is `cfc_ebpf_proto::dns`, running in the **daemon**, over
`DnsPacket::payload()`. It still obeys the panic-free, constant-loop-bound,
no-dynamic-slicing style it was written in - that style is worth keeping for a
parser fed attacker-influenced bytes, and it keeps the option of moving pieces
back into the kernel open - but it no longer answers to the verifier, so the
caps are set for correctness rather than for a budget.

* `A` (type 1) and `AAAA` (type 28) records, class `IN`, in the **answer**
  section of a response (`QR=1`) with `RCODE == NOERROR`.
* Name compression pointers (RFC 1035 §4.1.4), which real resolvers use for
  essentially every answer's owner name. At most **4** pointer jumps per name,
  and only **backwards** pointers (`target < current_offset`) - that constraint
  alone makes non-termination impossible, independent of the jump cap, and kills
  the classic compression-bomb.

#### What it deliberately skips

| skipped | why |
|---|---|
| answers past the 8th | `MAX_ANSWERS = 8`; more than that from one response is not worth the work |
| responses with > 4 questions | the answer offset needs the questions walked; real responses have 1 |
| names longer than 253 bytes | RFC limit, and the `DnsAnswer::name` field size |
| labels > 63 bytes, reserved label types (`0b01`/`0b10`) | malformed |
| everything past 512 captured bytes | `DNS_BUF_LEN`, i.e. the RFC 1035 §4.2.1 limit on an unextended UDP message; larger EDNS(0) responses are truncated and parsing stops at the first record it cannot read *in full* |
| `CNAME`/`NS`/`SOA`/`MX`/… | skipped by `rdlength`, not reported |
| the authority and additional sections | not needed for IP→name attribution |
| IPv4 fragments after the first | they carry no UDP header |
| IPv6 with extension headers | next-header must be UDP; chain-walking is another unbounded-ish loop for little gain |
| TCP DNS, DoT, DoH, mDNS | out of scope for this hook |


### Maps

| name | type | shape | purpose |
|---|---|---|---|
| `VERDICTS` | `HASH` | `u32 → u32` (10240) | process-wide verdicts by tgid, read by the connect hooks |
| `EXE_RULES` | `HASH` | `u64 → u32` (4096) | process-wide rules by executable path hash, so a process started while no daemon runs still gets an answer |
| `EXE_RULES_ON` | `ARRAY` | 1 × `u32` | whether `EXE_RULES` holds anything, so an empty table costs no hashing on every execve |
| `SOCK_PIDS` | `LRU_HASH` | `u64 → u32` (16384) | socket cookie → tgid, written at `connect()`, read by attribution |
| `ENFORCE_STATS` | `PERCPU_ARRAY` | counters | connect-path counters (`cfc_ebpf_proto::enforce_stat`) |
| `DENY_EVENTS` | `RINGBUF` | 64 KiB | `connect()` calls refused in-kernel (24-byte `ConnectReport`) |
| `EXEC_EVENTS` | `RINGBUF` | 256 KiB | exec stream |
| `EXIT_EVENTS` | `RINGBUF` | 64 KiB | exit stream |
| `DNS_PACKETS` | `RINGBUF` | 256 KiB | DNS response payloads (514-byte records) |
| `EXEC_SCRATCH` | `PERCPU_ARRAY` | 1 × `ExecEvent` | see below |
| `PKT_SCRATCH` | `PERCPU_ARRAY` | 1 × `[u8; 80]` | copied header prefix |

The scratch maps exist because **a BPF program gets 512 bytes of stack in
total**, and `ExecEvent` alone is 292 bytes. Per-CPU array slots are the
standard workaround and cost nothing at runtime - BPF programs are
non-preemptible, so a slot cannot be clobbered mid-program.

`PKT_SCRATCH` is 80 bytes rather than 512 because only *headers* are read out
of it now: 60 bytes of worst-case IPv4 header, 8 of UDP, and the first 12 of the
DNS message. The payload never passes through it - `bpf_skb_load_bytes` writes
it directly into the reserved ring-buffer record, so it is copied exactly once
and never touches the stack.

Measured size and stack usage of the built object:

```text
cgroup_skb/ingress                     355 insns, 56 bytes of stack
tracepoint/sched/sched_process_exec    158 insns, 48 bytes of stack
tracepoint/sched/sched_process_exit     25 insns,  4 bytes of stack
```


### Verifier constraints that shaped the code

These are not stylistic preferences; each one is a thing that failed, or would
have failed, and forced a rewrite.

**No panics anywhere.** Every read goes through `Option`-returning accessors
(`slice::get`, never `&buf[a..b]`). A reachable `panic!` in a BPF object either
fails to link (no `core::fmt`) or traps at runtime. The `#[panic_handler]` is a
bare `loop {}` rather than `unreachable_unchecked()` on purpose: if a panic path
ever *did* survive optimisation, `loop {}` makes the verifier reject the program
at load time - which the daemon handles as "degrade gracefully" - whereas
`unreachable_unchecked()` would instead let the optimiser delete the bounds
check that guarded it and run unsound code in the kernel.

**Constant loop bounds only.** Every loop is `while i < CONST` with an early
`break`, never `while i < runtime_value`. The verifier explores all paths, so a
runtime-bounded loop either gets rejected outright or explodes the instruction
budget.

**No large `memset`.** This is the one that bites hardest, and it produces a
link-time error rather than a verifier error:

```text
ERROR llvm: A call to built-in function 'memset' is not supported.
```

Two independent causes, both fixed here:

1. bpf-linker passes `-bpf-expand-memcpy-in-order` to LLVM by default, which
   sets the BPF backend's `MaxStoresPerMemset` and `MaxStoresPerMemcpy` to
   **zero** while only custom-lowering `MEMCPY`. Every `llvm.memset` then
   becomes a libcall - even a 16-byte `[0u8; 16]`. Fixed by
   `-C link-arg=--disable-expand-memcpy-in-order` in
   [`.cargo/config.toml`](../../crates/cfc-ebpf/.cargo/config.toml).
2. Even with inline expansion restored, a 292-byte `*event = ExecEvent::zeroed()`
   is far past what the backend will expand to stores. So the programs never
   zero a whole event struct. Instead every scalar field is assigned
   unconditionally, and the two large byte arrays (`ExecEvent::filename`,
   `DnsAnswer::name`) are written as "prefix + one NUL terminator". The stale
   tail is unreachable from userspace: `filename_len`/`name_len` bound it and
   `cfc_ebpf_proto::nul_terminated` stops at the NUL as well. The per-CPU slots
   start out zeroed by the kernel, so this is never *uninitialised* memory.

   The same rule killed the obvious `for i in written..MAX { out[i] = 0 }` tail
   clear inside `read_name` - LLVM's loop-idiom pass rewrites it straight back
   into a 253-byte `memset`.

**`bpf_skb_load_bytes` needs a constant length**, and fails outright if that
length runs past the end of the skb. There is no "copy up to N bytes". Hence the
descending ladders: constant-size attempts, first fit wins.

There are two of them, because they have different jobs:

* `load_prefix` fills `PKT_SCRATCH` for header classification. Rungs at 80, 72,
  64, 56, 48 and 40 (`MIN_DNS_PACKET` = 20 + 8 + 12) - 8 bytes apart, because
  the shortest thing it has to reach is `udp.offset + 3` on a 60-byte IPv6
  response.
* `copy_payload` fills the ring-buffer record, and has to cover 12..=512 bytes.
  One ladder fine enough for that would be sixty-odd rungs, so it is three
  passes: **coarse** in 64-byte steps (0..=448), **fine** in 8-byte steps over
  what is left, and a **tail** - one fixed 8-byte read positioned to *end*
  exactly at the end of the payload, filling in the last `len % 8` bytes. The
  tail overlaps what the fine pass already wrote; copying the same bytes twice
  is free, and it is what makes the result exact.

That exactness is load-bearing, and was found the hard way. A first version
rounded the length down to a multiple of 8 - losing at most 7 bytes, which
sounded harmless. It is not: those 7 bytes are the *end of the last answer
record*, `parse_answer_at` refuses a record it cannot read in full, and the
common case is a response carrying exactly one answer. The rounded version
captured packets perfectly and produced zero answers.

Note also that `copy_payload` is driven by `UdpPayload::declared_len` (the
length in the UDP header) and **not** by `UdpPayload::len`. The latter is
clamped to however much of the packet was copied into `PKT_SCRATCH`, which is
only ever headers - using it would have capped every capture at ~50 bytes.

**No unchecked pointer arithmetic on packet data.** Every packet byte the
program *reads* comes through the copied `PKT_SCRATCH` buffer, and every byte it
*forwards* is written by the kernel's own helper into a reserved ring-buffer
record. The programs never touch `skb->data`/`skb->data_end` directly. Kernel
memory (the `task_struct` walk) goes exclusively through
`bpf_probe_read_kernel`, which faults gracefully instead of oopsing.

#### Why the DNS parsing is in userspace

The verifier gives a program **1,000,000 instructions** of state exploration.
Not instructions executed - instructions *walked*, across every path it has to
prove safe. In-kernel DNS name parsing does not fit, and the gap is not close.

The kernel-side parser was written to every rule above: constant loop bounds,
`slice::get` everywhere, no allocation, scratch in a per-CPU map. Three verifier
rejections were diagnosed and fixed in sequence - a zero-sized
`bpf_skb_load_bytes` read (the aya wrapper's `min`, see above), an unprovable
store into the name buffer (fixed with an index mask, because LLVM deletes a
redundant *check* but cannot delete a mask that changes the value), and then
lowered caps. It still died on:

```text
processed 1000001 insns (limit 1000000)
```

at roughly **24,000 states**, on kernel 7.1.8. Lowering the caps further did not
move it - not `MAX_ANSWERS` 8 → 4, not `MAX_LABELS` 32 → 24, not `DNS_BUF_LEN`
512 → 256. That is the tell. The cost is not any single bound but the *product*
of the nested `answer × label × byte` loops, which the verifier must explore
exhaustively; shaving a factor off one term leaves the shape intact.

So the parsing moved out. The kernel now does only what the kernel is uniquely
able to do - see the packet, cheaply, in flight - and the daemon does the part
that needs loops, where there is no verifier and where the parser
(`cfc_ebpf_proto::dns`, 63 host tests) already lived.

The result, measured on the same kernel:

| program | verified insns | budget used |
|---|---|---|
| `cfc_dns_ingress` | **17,058** | 1.7% |
| `cfc_sched_process_exec` | 257 | 0.03% |
| `cfc_sched_process_exit` | 25 | 0.003% |

From over budget to 1.7% of it. The loader records these counts on every load
(`Report::verified_insns`, logged at `debug`), so a change that makes a program
dramatically more expensive is visible before it becomes "the program stopped
loading on someone else's kernel". The root test asserts they are recorded and
prints them.

Re-measured on kernel 7.1.8 after `EXEC_FILENAME_DATA_LOC` became a patchable
global: exec went 248 → 257, the cost of the sentinel check and the bound.

The costs of the split, stated plainly: one extra copy of the payload (into the
ring buffer), 514-byte records instead of 276-byte ones, and DNS answers now
arrive after a ring-buffer hop instead of being extracted in place. None of it
is on the packet path - NFQUEUE only ever *reads* the resulting `DnsCache`.

#### `ppid` and the absence of CO-RE

Rust/aya has **no CO-RE field relocation**: LLVM only emits the relocation
records for C's `__builtin_preserve_access_index`. Hard-coding
`offsetof(task_struct, real_parent)` would silently break on every kernel that
reorders the struct.

So the program does not guess. Two `.rodata` globals -
`TASK_REAL_PARENT_OFFSET` and `TASK_TGID_OFFSET` - default to `0`, meaning
"unresolved", and the program leaves `ppid = 0` in that case. The **loader** is
expected to read both offsets out of `/sys/kernel/btf/vmlinux` (aya can parse
BTF) and override them via `EbpfLoader::override_global` before load. That is real
CO-RE, done at load time by the side that can actually do it.

`ppid == 0` is a defined, non-fatal state: userspace treats it as "unknown" and
may fall back to `/proc/<pid>/stat`.


### Building the object

Requirements:

* `bpf-linker` (`cargo install bpf-linker`) - **0.11.0** here;
* the dated nightly pinned in [`rust-toolchain.toml`](../../crates/cfc-ebpf/rust-toolchain.toml) with
  the `rust-src` component.

```sh
# from the repository root
cargo xtask build-ebpf                       # release (default)
cargo xtask build-ebpf --debug
cargo xtask ebpf-path                         # print the object path
# --debug is the only option; anything else, --target and --release
# included, is an error. The target is always bpfel-unknown-none.

# or, equivalently, from crates/cfc-ebpf
cargo build --release
```

The plain `cargo build` form works because `crates/cfc-ebpf` carries its own
`rust-toolchain.toml` and `.cargo/config.toml` (target + `-Z build-std=core`).
The fully explicit form is:

```sh
cd crates/cfc-ebpf
cargo +nightly-2026-07-01 build --release \
    --target bpfel-unknown-none -Z build-std=core
```

Output:

```text
crates/cfc-ebpf/target/bpfel-unknown-none/release/cfc-ebpf.o (~158 KiB)
```

#### The nightly pin is load bearing

`bpfel-unknown-none` sets `obj-is-bitcode = true`, so rustc hands bpf-linker raw
LLVM **bitcode**. rustc's LLVM must therefore not be *newer* than the LLVM
bpf-linker was built against, or the link fails with `ERROR llvm: Invalid
record`.

```text
bpf-linker 0.11.0    -> system LLVM 22.1.8
nightly-2026-07-01   -> rustc 1.98.0-nightly, LLVM 22.1.8   OK
nightly (2026-08-17) -> rustc 1.100.0-nightly, LLVM 23.1.0  breaks
```

Before bumping the pin, check `rustc +<pin> -Vv | grep LLVM` against
`llvm-config --version`.

#### Isolation from the stable workspace

The kernel-side crate is **not** a member of the root workspace: it is listed under
`exclude` *and* declares its own `[workspace]` table, so it gets its own
`Cargo.lock`. Consequences, all intentional:

* `cargo build --workspace`, `cargo test --workspace`,
  `cargo clippy --workspace --all-targets` and the MSRV 1.100 check never see
  the crate and are completely unaffected by it;
* `aya-ebpf` never enters the root lockfile, so it never widens the `cargo deny`
  surface of the shipped userspace binaries;
* the nightly pin and the BPF target settings live in `crates/cfc-ebpf`
  (`rust-toolchain.toml`, `.cargo/config.toml`). rustup and cargo resolve both
  by walking **up from the current working directory**, so a build started at
  the repository root can never pick them up. The root `.cargo/config.toml`
  contains only an `[alias]`, nothing that could affect a stable build.


### Loading, attaching, and capabilities

Loading needs privileges. What each attach asks for:

| program | attach | required capabilities |
|---|---|---|
| `tracepoint/sched/sched_process_exec` | `TracePoint::attach("sched", "sched_process_exec")` | `CAP_BPF` + `CAP_PERFMON` |
| `tracepoint/sched/sched_process_exit` | `TracePoint::attach("sched", "sched_process_exit")` | `CAP_BPF` + `CAP_PERFMON` |
| `cgroup_skb/ingress` | `CgroupSkb::attach(cgroup_fd, Ingress, …)`, cgroup v2 root at `/sys/fs/cgroup` | `CAP_BPF` + `CAP_NET_ADMIN` |
| `cgroup/connect4`, `cgroup/connect6` | `CgroupSockAddr::attach` to the cgroup v2 root, link pinned under `/sys/fs/bpf/colony-firewall` | `CAP_BPF` + `CAP_NET_ADMIN` |

All programs declare `license = "GPL"` (the object has a `license` section)
because every helper they use - `bpf_probe_read_kernel`, `bpf_ringbuf_*`,
`bpf_get_current_task`, `bpf_skb_load_bytes` - is GPL-only. The project is
GPL-3.0-or-later, so this is both required and accurate.

Kernel requirements:

* **BTF** at `/sys/kernel/btf/vmlinux` (present on the target host, kernel
  7.1.8). Needed for the `.rodata` globals and for the loader's `task_struct`
  offset resolution.
* Ring buffers → kernel ≥ 5.8. `BPF_MAP_TYPE_ARRAY` `.rodata` with
  `BPF_F_MMAPABLE` → ≥ 5.5. Bounded loops → ≥ 5.3. `CAP_BPF` as a distinct
  capability → ≥ 5.8. In practice: **kernel 5.8+**, running unprivileged-BPF-
  disabled as every modern distro does.
* cgroup v2 mounted (unified hierarchy) for the DNS program.

The unit starts on a kernel without `/sys/fs/bpf` (no `CONFIG_BPF_SYSCALL`):
its `ReadWritePaths=-/sys/fs/bpf` tolerates the missing directory, and the
eBPF layer reports itself unavailable.

**The daemon must degrade gracefully when any of this is unavailable.** Missing
`CAP_BPF`, a kernel without BTF, a verifier rejection, or a cgroup v2 path that
does not exist are all expected conditions on some machines, not errors: the
eBPF backend is an *enrichment* layer over the existing nfqueue/procfs path, and
Colony Firewall Control must keep working with it switched off. Each program
attaches independently, so losing a cgroup attach (e.g. no `CAP_NET_ADMIN`)
still leaves exec/exit tracking running.

#### Consuming the types

`cfc-ebpf-proto` deliberately does **not** depend on `aya`, so that the marker
trait does not drag aya into the stable workspace's dependency graph.

An earlier version of this section told the loader to write
`unsafe impl aya::Pod for cfc_ebpf_proto::ExecEvent {}`. **That does not
compile**, and cannot: `aya::Pod` and `ExecEvent` are both foreign to
`cfc-daemon`, so the impl is refused by the orphan rule (E0117). It is also
unnecessary - `aya::Pod` is needed for *typed map access*
(`aya::maps::HashMap<_, K, V>`, `Array<_, V>`, `EbpfLoader::override_global`),
and the loader touches none of the typed maps: everything userspace needs
arrives through the ring buffers, which hand back `&[u8]`. Records are decoded
with a checked-length `ptr::read_unaligned`, which is sound for exactly the
reasons the marker trait would have asserted: all three types are `#[repr(C)]`,
contain no pointers, no `Drop` and no niches, and carry explicit padding fields
that the kernel side always writes.

#### What the loader actually does

Implemented in `crates/cfc-daemon/src/ebpf/`, behind the daemon's `ebpf` cargo
feature (**on** by default) and `[ebpf] enabled` in `daemon.toml` (default
`"auto"`: loads wherever the kernel supports it, `false` turns it off).

1. reads the object from `[ebpf] object_path`, default
   `/usr/lib/colony-firewall/cfc-ebpf.o`. It is **not** embedded with
   `include_bytes_aligned!`: that would make a stable `cargo build --features
   ebpf` depend on the kernel-side crate's nightly + bpf-linker toolchain,
   which is exactly what excluding that crate from the workspace was for.
2. resolves `TASK_REAL_PARENT_OFFSET` / `TASK_TGID_OFFSET` from
   `/sys/kernel/btf/vmlinux` and patches them in with
   `EbpfLoader::override_global` (`set_global` is deprecated as of aya 0.13.2).
   It parses the BTF blob by hand rather than through `aya::Btf`, because
   aya-obj 0.6 exposes only `Btf::id_by_type_name_kind` publicly and keeps
   `Btf::types()`, `type_by_id`, `BtfMember` and `Struct::members` all
   `pub(crate)` - there is no public "offset of this member" API.
3. attaches each program independently; any failure is a warning.
4. drains each ring buffer from a tokio task built on
   `AsyncFd<RingBuf<MapData>>`.
5. logs one startup line naming the sources that came up, with
   `exec_offset`; tracefs notes are logged once, at the mode's level (info
   under `auto`, or warning when the layer came up only partly or the
   verifier rejected a program; error when forced on). With
   `[dns] reverse_lookups = false`, the default, host names come from
   observed DNS answers only.

Programs are addressed by their **ELF symbol** (`cfc_sched_process_exec`,
`cfc_sched_process_exit`, `cfc_dns_ingress`), not by section name.

#### Verified on a live kernel

Loaded and attached under root on kernel 7.1.8 (x86_64). **The exec, exit and
DNS programs load, verify and attach**, and `dns_capture = true`.

* the BTF patch works end to end - a captured exec event reads
  `KernelProc { pid: 1472174, ppid: Some(1472170), uid: 0, gid: 0,
  exe: "/usr/bin/sleep", comm: "sleep" }`, with a **resolved ppid**, which is
  only possible if both `.rodata` offsets reached the program;
* the exit tracepoint evicts the record when the process dies;
* `cgroup_skb/ingress` captures real answers. Observed in one run, off the
  wire, through the ring buffer and the userspace parser and into `DnsCache`:

  ```text
  one.one.one.one -> 1.1.1.1
  one.one.one.one -> 1.0.0.1
  one.one.one.one -> 2606:4700:4700::1111
  one.one.one.one -> 2606:4700:4700::1001
  example.com     -> 104.20.23.154
  example.com     -> 172.66.147.243
  ```

  Note that those were captured off *systemd-resolved's* socket, not the test
  process's: the program is attached to the cgroup v2 root, so it sees the whole
  machine. The corollary is that a name the local resolver answers from its own
  cache produces no packet and therefore no observation - which is why the live
  half of the test prints and asserts nothing.

##### Reproducing it

```sh
cargo xtask build-ebpf
cargo test -p cfc-daemon --profile fast --no-run
sudo -n env CFC_EBPF_OBJECT=$(cargo xtask ebpf-path) \
    ./target/fast/deps/cfc_daemon-<hash> --ignored --nocapture loads_and_attaches
```

`loads_and_attaches_on_this_kernel` asserts both tracepoints attach, that the
BTF offsets resolve, that `dns_capture` is true, and that a DNS answer reaches
`DnsCache`. The last one is hermetic on purpose: it binds `127.0.0.1:53`, sends
one handmade response to a socket of its own, and requires the answer to come
out the far end. Loopback is enough because `cgroup_skb/ingress` runs at the
receiving socket rather than at a device - so the assertion needs no resolver,
no uplink, and no luck.

## Why GPL-3.0?

We are porting opensnitch, which is GPL-3.0. Derivative works inherit the
license. If we later add modules that are clean-room reimplementations
(eBPF programs from scratch, novel UI flows), those can be dual-licensed,
but the workspace stays GPL.
