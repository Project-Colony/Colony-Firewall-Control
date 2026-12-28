# Quick start

Open the GUI:

```sh
colony-firewall
```

A prompt stands for one program. Connections the program opens while its
prompt waits are held behind it, up to 64, and the card counts them. The
buttons on the card:

| Button | What it does |
|---|---|
| Allow this program, Block this program | stores a lasting rule for the program, which also settles the connections that wait |
| Block for now | refuses everything that waits, then refuses the program without asking for 10 minutes (`[prompts] quiet_secs`) |
| Customize | opens the rule editor: a destination, a duration (always, 1 hour, until restart), or this connection only |

A prompt can also be about another machine that connects to a program of yours,
once [incoming connections](incoming.md) are filtered. Its buttons are "Allow
from the local network", "Block this program", "Not now", Customize and, last,
"Allow from anywhere". The daemon writes the rule for the program, for your user
and all its ports.

With the tray running you do not need the app open to answer: each prompt
appears in a small window in the corner of the screen, with Allow, Block and
"Not now", which is Block for now. "Details" opens the app. [The prompt
window](preferences.md#the-prompt-window) has the rest, and how to be asked in
another way.

Closing the window of the app changes nothing about this: the tray goes on
asking. "Quit and stop asking" in the tray's menu does. The firewall keeps
running then, but nobody is asked any more, and a program without a rule is
blocked until the tray or the app is open again (`no_ui_action` in `daemon.toml`
decides what happens to it). `colony-firewall-tray &` starts the tray again, and
so does the next login.

The icon beside the program's name, on a card and in the Blocked programs tab,
comes from the installed application whose menu entry starts that program. A
program in a home directory, an interpreter such as Python and a program with no
menu entry all show the icon of Colony Firewall instead, which says nothing
about the program (see [hardening](hardening.md#rule-design-principles)).

"Allow this connection only" takes the place of "Allow this program" when the
daemon could not identify the content of the program's file, because no
lasting Allow can be stored then; Customize opens on "This connection only" for
the same reason. An answer for one connection covers that process and that
destination; the program's other connections are asked about next.

When the daemon finds no process for a connection, it asks nothing: the
connection is refused, as if nobody had answered, and Live shows it as
`<unknown>`. This is rare with the eBPF object (`in-kernel` in `cfc status`).
Three things without a name are still asked about, for one destination at a
time: a process whose file the daemon may not read (SELinux on Fedora, for an
AppImage or a program in `~/.config`), a ping, and a socket of the kernel itself,
such as a WireGuard tunnel or an NFS mount.

A program whose file changed less than 2 seconds ago (just built, copied or
updated) waits until those 2 seconds are over, unless a rule already decides
without the file's content. Its prompt can then name the exact file.

A prompt nobody answers in time ends in a refusal under every profile, and the
program is then refused without a new prompt for a minute, or for the whole 10
minutes when its next prompt goes unanswered too. The Blocked programs tab
lists the programs refused without a rule, and its Allow and Block buttons
store one; see [A program is refused without a
prompt](troubleshooting.md#a-program-is-refused-without-a-prompt).

`1` to `4` switch tabs, `5` opens Blocked programs and `6` Incoming connections.
On the Prompts tab,
`a` allows the connection shown on the top card once and `d` blocks it once.
`Shift+A` and `Shift+D` store an always-allow or always-block rule for the
program; they must be pressed twice within 3 seconds on the same card
(releasing Shift in between is fine), and they work only on a prompt that
arrived while the window already had focus. For the prompt that raised the
window, or one you switched back to, use the card's button. Held keys do not
repeat an answer, and the verdict keys stay disarmed for a second after the
window takes focus and after any other key press, so text typed for another
window does not answer a prompt. On a card about an incoming connection no key
allows anything: `d` is "Not now", and `Shift+D` pressed twice blocks. The
buttons of a card that has just appeared wait a second as well, and the two that
let another machine in wait two. So do all the
buttons of the cards and of the Blocked programs tab when they may have moved: a
card or a listed program went away, or a line of the status log or a banner came
or went. The form that Customize opens ignores Save and Enter for its first
second.

The Customize form shows the connection of the card and the time left to
answer. It starts with a rule for the program on that port, whatever the
address; "Use the address shown" limits the rule to the address of that
connection. The daemon names a rule saved there `user prompt <id>`, so the form
has no name field; rename the rule from the Rules tab afterwards.

A new rule in the Rules tab is about outgoing connections. One about incoming
connections starts from a card, from a row of the Live tab, from a rule you
already have, or from `cfc rules add --direction in`.

The Rules tab shows at most 200 rows (busiest first by default) and says how
many matched; the search box reaches the rest, and
`cfc rules list` lists them all. The editor will not change the program of a
rule pinned to a sha256: add a new rule (`cfc rules add --exe ... --pin-hash`,
or the app) and delete the old one. A stored protocol or action the editor
does not offer (the legacy `other` protocol, an unset action) shows as
"(not listed)", and Save sends it back unchanged. The Stats tab's Top apps
table names each program by its full path.

Drag the line between two headers of that list to widen or narrow a column, and
double-click it to go back to the width of the texts. The widths are saved. In a
window too narrow for the columns, each rule is shown on a few lines instead.
Its headers then only sort.

Or drive everything from the CLI:

```sh
# Status: version, uptime, whether it is actually enforcing, policy
cfc status

# Answer prompts from this terminal - no GUI needed.
# a=allow d=deny r=reject b=block for now s=skip q=quit. After a, d or r:
# a duration, then a scope. When another machine connects: a, then who may
# connect.
sudo cfc prompts

# Programs refused without a rule, and a rule for one of them
cfc blocked
sudo cfc blocked allow 1f0a5c7e
sudo cfc blocked block 9b31 --for 2h
sudo cfc blocked allow 4c02 --from local    # another machine was refused

# Incoming connections: what listens and who is connected, and the switch
cfc inbound
sudo cfc inbound on
sudo cfc inbound off

# Add a rule from the command line (changes need sudo; reading does not)
sudo cfc rules add --action allow --exe /usr/bin/curl --dst-port 443 --name curl-https
sudo cfc rules add --direction in --protocol tcp --dst-port 8080 --src-net local --name web-lan

# Rules take an id, a unique id prefix, or the rule's name
cfc rules show curl-https
sudo cfc rules disable 3f2a

# Watch traffic decisions in real time (colorized), with filters
cfc live --denied
cfc live --exe firefox --follow

# What has this machine been talking to, and who connected to it?
cfc log --since 24h
cfc log --exe firefox --action deny

# Pause enforcement for a bounded window (the daemon auto-resumes).
# --for takes at least 1s; leave it out for the daemon's default.
# From the app or tray, Pause asks for an administrator password instead.
sudo cfc pause --for 30m
sudo cfc resume

# Back up rules
cfc rules export --out rules.json

# Migrate from an existing opensnitch install. A rule with no equivalent
# here (hostname, regexp) stops it; --skip-unconvertible imports the rest.
sudo cfc rules import-opensnitch /etc/opensnitchd/rules
```

Every binary (`colony-firewalld`, `colony-firewall`, `colony-firewall-tray`
and `cfc`) prints its name and version with `--version` (or `-V`) and
exits. The app and tray answer it before they open a window, a tray icon
or a daemon connection, so it also works over SSH or in a script.

## Who can change what

| who | read status, rules, logs, live view, prompts, blocked programs, what listens | answer prompts, settle blocked programs, add/edit/delete rules | pause, resume, import rules, Allow rules that name no program, let other machines in beyond your own programs, switch the filter for incoming connections |
|---|---|---|---|
| root (`sudo cfc`) | yes | yes | yes |
| the installed Colony Firewall app and tray, run by a `colony-firewall` group member | yes | yes | after an administrator password (polkit; asked every time); neither imports rules (use `sudo cfc rules import`) |
| any other program of a group member, including `cfc` without sudo | yes | no | no |

The daemon recognises the app and tray by the running image: it must be the
installed, root-owned `/usr/bin/colony-firewall` or `colony-firewall-tray`,
started normally (not traced, no seccomp filter, no library preloaded from
your files or from a mount you made). After an upgrade, restart both; until
then they are read-only.
Details and limits are in [hardening](hardening.md).

Executable rules require the canonical mapped target explicitly. An alias
such as `/bin/tool` on a system where `/bin` links to `/usr/bin` is refused;
review and name `/usr/bin/tool` instead. Rules remain attached to that fixed
target and do not follow later alias changes. Missing canonical paths can be
prepared before installation, but installing an alias there requires review.
Legacy rules retain their stored targets; lost original alias intent cannot
be migrated automatically.

## Scripting

Every command takes `--json` (or `-o json`). One-shot commands print a
single JSON document; the streaming ones (`live`, `prompts`) print NDJSON,
one object per line, flushed as events arrive:

```sh
cfc --json status | jq .enforcing
cfc --json log --since 1h --action deny | jq -r '.[].exe' | sort | uniq -c
cfc --json live --denied | jq -r '"blocked: \(.exe)"'
cfc --json inbound | jq -r .state      # on, off, drops_all or unknown
```

`cfc inbound on` asks before it changes anything. In a script, or with `--json`,
it needs `--yes`, and `--accept-loss` for each way in that would close (see
[Incoming connections](incoming.md#switching-it-on-and-off)).

Exit codes are a contract, so failures are distinguishable without
parsing stderr:

| Code | Meaning                                                  |
|------|----------------------------------------------------------|
| 0    | success                                                  |
| 1    | runtime or RPC error, or an answer of no                 |
| 2    | usage error (bad or missing flags or arguments)          |
| 3    | not found (no rule, blocked or listening program matches)|
| 4    | daemon unreachable (not running, stale socket, no access)|

Shell completions and man pages are generated by the binary itself, so
they cannot drift from the CLI. The packages install both, and so does the
[manual install](first-run.md#manual-install); `cfc completions <shell>` prints a script to
stdout and `cfc man --dir <dir>` writes one page per subcommand.
