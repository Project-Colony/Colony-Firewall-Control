<div align="center">

<img src="assets/logo.svg" width="128" height="128" alt="Colony Firewall Control logo: a burgundy shield with a keyhole on a parchment disc">

# Colony Firewall Control

A firewall for Linux desktops and servers that asks before a program reaches the
network or another machine reaches a program, and remembers the answer.

[![Latest release](https://img.shields.io/github/v/release/Project-Colony/Colony-Firewall-Control?label=release&color=6d1a2d)](https://github.com/Project-Colony/Colony-Firewall-Control/releases/latest)
[![check](https://github.com/Project-Colony/Colony-Firewall-Control/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/Project-Colony/Colony-Firewall-Control/actions/workflows/check.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-6d1a2d)](LICENSE)
[![Platform: Linux](https://img.shields.io/badge/platform-linux-6d1a2d)](#installation)
[![Colony app: security](https://img.shields.io/badge/Colony-security-6d1a2d)](https://github.com/Project-Colony/Colony)

[Installation](#installation) | [First run](docs/guide/first-run.md#first-run) | [Documentation](docs/README.md) | [Privacy](#privacy) | [Releases](https://github.com/Project-Colony/Colony-Firewall-Control/releases)

</div>

Linux ships no outbound firewall that works per program: ufw, firewalld and
plain nftables decide by address and port, so a browser and a payload phoning
home on port 443 look the same to them, and opensnitch, the closest
equivalent of Windows Firewall Control, needs a Go daemon plus a 200 MB PyQt5
GUI. Colony Firewall Control is a Rust port of the opensnitch model: the
kernel queues every new connection, a root daemon decides it from rules that
name the program, and an [iced](https://iced.rs/) app, a tray icon or the
terminal asks you about the rest.

> [!NOTE]
> The daemon, the app, the tray and the `cfc` CLI filter outgoing and incoming
> connections. A new install filters incoming ones from its first start, except
> where SSH may depend on a VPN or its port is not found: `cfc status` then says
> `NOT filtered` and why (see [New installs and
> upgrades](docs/guide/incoming.md#new-installs-and-upgrades)). An upgrade keeps
> the setting it finds. CI tests real packet verdicts on a live
> NFQUEUE in a network namespace, loads the eBPF layer on several kernels and
> installs the RPM end to end on Fedora. The app and the tray have unit tests
> only there. They were used by hand on one desktop, Arch with Hyprland and an
> NVIDIA card. Nothing is published on the AUR yet: use the release tarball or
> build the PKGBUILD each release carries. The copy Colony installs is a
> read-only monitor (see [Via Colony](#via-colony-recommended)). Explicit
> application confinement is experimental. Releases after 0.8.0 are signed with
> the organisation key.

## Why Colony Firewall Control

- A rule names the executable that connects, checked against the image
  actually running, so allowing a browser on 443 does not allow everything
  else on 443. An Allow rule that names no program takes an administrator
  password.
- The daemon, the app, the tray and `cfc` are one Rust workspace instead of a
  Go daemon and a PyQt GUI. They share one gRPC schema over a Unix socket, and
  the root daemon that parses untrusted packets is memory-safe.
- Headless machines get every feature: `sudo cfc prompts` answers prompts
  over SSH, and every command takes `--json`.
- It fails closed and says so. With the daemon down, new non-loopback
  connections drop instead of passing, except incoming ones to a port that a
  rule opens by its protocol and number, such as SSH. `cfc status` and the app
  say when nothing is being enforced.

## How it works

```mermaid
flowchart TB
    app["colony-firewall<br/>iced app, runs as you<br/>pop-ups, rules editor, live feed, stats"]
    tray["colony-firewall-tray<br/>runs as you<br/>status, prompt badge, pause and resume"]
    cli["cfc<br/>terminal<br/>status, rules, prompts, log"]
    sock[["/run/colony-firewall/cfc.sock<br/>tonic gRPC, 0660 root:colony-firewall<br/>peer credentials checked per RPC"]]
    daemon["colony-firewalld (systemd, root)<br/>NFQUEUE intercept, out-of-order verdicts<br/>process resolution: sock_diag + /proc, cached<br/>decision engine with deterministic precedence<br/>reject injection: TCP RST or ICMP unreachable<br/>SQLite: rules and event log<br/>prompt router between NFQUEUE and the clients"]
    kernel["Linux kernel<br/>nftables queues each new connection<br/>optional eBPF programs"]

    app --> sock
    tray --> sock
    cli --> sock
    sock --> daemon
    daemon <--> kernel

    classDef client fill:#f3e9d2,stroke:#6d1a2d,color:#3a0b15
    classDef root fill:#6d1a2d,stroke:#3a0b15,color:#f3e9d2
    classDef kernel fill:#2e0a13,stroke:#6d1a2d,color:#f3e9d2
    class app,tray,cli client
    class sock,daemon root
    class kernel kernel
```

## What it does

### Filtering

- Per-application outbound filtering: the kernel hands each new connection to
  the daemon through NFQUEUE
- One prompt per unknown program: the connections it opens in the meantime
  wait behind that prompt, and a rule stored from the answer settles them
  together
- "Block for now" refuses a program without asking again for 10 minutes
  (`[prompts] quiet_secs`). Programs refused without a rule are listed, and
  can be allowed or blocked for good from the list
- Incoming connections: one question per program of yours that another machine
  reaches, answered for the local network or for any address. System services
  are never asked about; those that were refused are listed, and a rule opens
  their port. See [guide/incoming.md](docs/guide/incoming.md)
- A real `Reject`: a TCP RST or an ICMP port-unreachable, so a blocked app
  fails at once instead of hanging on its own timeout
- Named profiles in `daemon.toml`: relaxed, balanced and strict
- An optional eBPF backend: exec tracking from inside the kernel supplements
  `/proc` attribution, a program denied outright is refused at `connect()`,
  and host names read from DNS answers label flows, marked unverified; no
  rule decides on them

### The app, the tray and `cfc`

- An iced app with a parchment and burgundy theme, six tabs (Prompts, Rules,
  Live, Stats, Blocked programs, Incoming connections) and a countdown on every
  prompt
- A tray companion (`colony-firewall-tray`): the status at a glance, a
  pending-prompt badge, and pause and resume. It asks about each program in a
  small window in the corner of the screen that never takes the keyboard, or in
  a desktop notification where that window cannot be shown (GNOME on Wayland)
- `cfc` for the status, rule editing, the live feed, prompts, blocked
  programs, incoming connections and the log. `sudo cfc prompts` answers prompts
  on a headless server or over SSH
- A persistent verdict log (`cfc log`): what an app contacted, who connected to
  it, and what the firewall did with each connection
- `--json` on every `cfc` command, NDJSON for the streaming ones, and a
  documented exit-code contract for scripts
- Shell completions and man pages, generated from the binary
- The app and the tray speak English and French: the language chosen in
  Preferences, or by default the system language (`LC_ALL`, `LC_MESSAGES`,
  then `LANG`); `cfc` output stays in English for scripts and logs
- Preferences behind the app name: the shared Colony themes, accents and
  typography, high contrast, the OpenDyslexic font, reduced motion and a text
  scale, saved at once with no Save button
  ([guide/preferences.md](docs/guide/preferences.md))

### Administration

- A group-gated control socket (`root:colony-firewall`, 0660) with per-RPC
  peer-credential checks and an audit trail in the journal
- Policy reload on `SIGHUP` without a restart, and a systemd `Type=notify`
  unit that reports ready only once it is filtering
- JSON export and import for backup and machine-to-machine sync
- One-shot migration from opensnitch through its JSON rules

## Installation

### Via Colony (recommended)

Search for **Colony Firewall Control** in
[Colony](https://github.com/Project-Colony/Colony) (category Security) and
install it. Colony installs the app for your user and keeps it updated.

A firewall also needs parts that Colony, which runs nothing as root, cannot
install: the daemon, its systemd units, the nftables ruleset, the
`colony-firewall` group and the polkit policy. Install those from the
[release tarball](#direct-binary-download), the
[Arch recipe](#arch-linux-aur) or a [source build](#build-from-source), then
follow [First run](docs/guide/first-run.md#first-run). The copy Colony
installs is a read-only monitor: it shows the status, prompts, rules and
live traffic, but the daemon accepts changes only from the root-owned
`/usr/bin/colony-firewall` and `/usr/bin/colony-firewall-tray` that the
packages install, and the app shows the daemon's reason when it refuses one.

### Arch Linux (AUR)

Not published on the AUR yet. Each release carries the recipe CI built
against its tag, with the real source checksum (`PKGBUILD` and `SRCINFO`);
[docs/internals/packaging.md](docs/internals/packaging.md#arch-linux-aur) shows how to build
it. From a checkout, the `-git` recipe builds the current source:

```sh
build=$(mktemp -d)
cp packaging/arch/PKGBUILD-git "$build"/PKGBUILD
cp packaging/arch/colony-firewall-control.install "$build"/
cd "$build" && makepkg -si
```

Either package installs everything except the eBPF object (the three
units, the sysusers fragment, both nftables rulesets and the inbound
lockout guard, the polkit policy, the desktop entries and icon,
completions and man pages) and prints the first-run steps on install.
Without the object the daemon runs on `sock_diag` + `/proc`; the release
tarball ships it, see [docs/internals/packaging.md](docs/internals/packaging.md#release-tarball).

### Direct binary download

Grab the assets from the [latest release](../../releases/latest):

| Asset | What it is |
|---|---|
| `colony-firewall-control-<V>-linux-x86_64.tar.zst` | everything: the daemon, the app, the tray, `cfc`, the units, the eBPF object and an `install.sh` |
| `colony-firewall-control-linux` | the app alone, x86_64; the file Colony installs |
| `PKGBUILD`, `SRCINFO` | the Arch recipe for this release |
| `SHA256SUMS` | sha256 of the tarball and of the app |

Check a download as described under [Code signing policy](#code-signing-policy),
then install the tarball as root:

```sh
tar --zstd -xf colony-firewall-control-<V>-linux-x86_64.tar.zst
cd colony-firewall-control-<V>-linux-x86_64
sudo ./install.sh      # then First run
```

On a computer that never had Colony Firewall, only SSH and `.local` names get in
from the first start on. A web server, Samba and any other server stop answering
other machines until you allow them, in the app or with a command such as
`sudo cfc inbound on --keep nginx=anywhere`. To keep incoming connections open,
run `sudo rm /var/lib/colony-firewall/new-install` between `install.sh` and the
first start.

`sudo ./uninstall.sh` from the same directory removes it again. Your rules and the
log of connections stay in `/var/lib/colony-firewall`; delete that folder if you do
not want them. What the tarball contains and how its scripts are generated:
[docs/internals/packaging.md](docs/internals/packaging.md#release-tarball).

### Build from source

```sh
git clone https://github.com/Project-Colony/Colony-Firewall-Control
cd Colony-Firewall-Control
cargo build --workspace --release --locked
```

Requires Rust 1.100 or newer and `protobuf-compiler`. Installing the build by
hand (binaries, units, nftables ruleset, group, polkit policy) is in
[docs/guide/first-run.md](docs/guide/first-run.md#manual-install); building
and testing for development is in [docs/internals/development.md](docs/internals/development.md).

## Documentation

Full documentation is in [docs/](docs/). Start at
[docs/README.md](docs/README.md): first run, the CLI, profiles, hardening,
troubleshooting and the architecture.

## Code signing policy

Every release asset is signed by the Project Colony organisation in CI, never on
a developer machine. Next to each asset on the release page:

| File | What it is |
|---|---|
| `<asset>.sig` | an ed25519 signature over the asset, made with the organisation's release key |
| `<asset>.meta` | three lines binding the asset to its file name, its sha256 and the release version |
| `<asset>.meta.sig` | an ed25519 signature over the `.meta` |

The private key is an organisation secret, used only by the shared
[sign-and-publish workflow](https://github.com/Project-Colony/Project-Colony-Resources/blob/main/.github/workflows/sign-and-publish.yml)
in a job that builds nothing; the jobs that compile Colony Firewall Control
never see it. Colony checks all three files before it installs or updates
Colony Firewall Control, and refuses a release older than the one installed.
To check a download yourself with OpenSSL 3 (the same commands work for every
asset):

```bash
cat > colony-release.pub <<'EOF'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEARNjg3Nn8H6/aBg1unwGjkUTcrdTxERNefVaqU8cFu0s=
-----END PUBLIC KEY-----
EOF
a=colony-firewall-control-linux
openssl pkeyutl -verify -pubin -inkey colony-release.pub -rawin -in "$a" -sigfile "$a.sig"
openssl pkeyutl -verify -pubin -inkey colony-release.pub -rawin -in "$a.meta" -sigfile "$a.meta.sig"
cat "$a.meta"     # version=<tag>, asset=<file name>, sha256=<digest>
sha256sum "$a"    # the digest must equal the sha256 line
```

Releases up to 0.8.0 predate this policy and carry no signatures. The app and
the tarball also carry a build provenance attestation, see
[SECURITY.md](SECURITY.md#verifying-releases).

How releases are built, signed and published:
[design/releases.md](https://github.com/Project-Colony/Project-Colony-Resources/blob/main/design/releases.md#5-signing).

## Privacy

Colony Firewall Control sends no telemetry, no analytics and no crash
reports, checks for no updates and has no server of its own. What it keeps
stays on this machine:

| Data | Stored or sent | Where, and why |
|---|---|---|
| Rules | stored | `/var/lib/colony-firewall/rules.db`, readable by root only: what you allowed or blocked, with program paths, and a hash for rules pinned to a binary |
| Connection log | stored | the same database. For every decided flow: the time, direction, protocol, source and destination address and port, confirmed destination host name, program path, pid, uid, verdict and deciding rule. `cfc log` reads it. Capped at `[events] max_rows` rows (100000 by default), oldest first, a quarter of them at most about incoming connections; set it to 0 in `/etc/colony-firewall/daemon.toml` and restart the daemon to keep none |
| Incoming connections | stored | `/var/lib/colony-firewall/inbound-open.nft`, readable by root only: the ports your rules open by protocol and number, the networks they are open or closed to, the local networks of the computer, those a VPN has a part of, and the user ids that hold these ports, for a boot in which the daemon does not start. When the first start left incoming connections unfiltered, `inbound-off-reason` beside it says why |
| System journal | stored | blocked connections (program, pid, uid, destination, or the address that connected) and every accepted or refused change (who asked, which program, the polkit answer), through systemd-journald like any service log |
| Blocked programs | stored in memory | programs refused without a rule: path, pid, uid, command line, working directory, digest, package and the last 5 destinations. At most 256 programs, 64 per user. Beside them, at most 64 entries about other machines that were refused, with their last 5 addresses. Gone when the daemon stops |
| Host names | stored in memory; sent only if you opt in | with the eBPF layer on, DNS answers this machine receives are read in the kernel to label flows; they stay in the daemon's memory, and the event log keeps only confirmed names. With `[dns] reverse_lookups = true` (off by default) the daemon also names a newly allowed destination by a reverse (PTR) lookup, confirmed by a forward lookup, through the system resolver, so your DNS server sees those lookups |
| App and tray | stored | `$XDG_CONFIG_HOME/Colony/Colony Firewall Control/preferences.json` (`~/.config` when unset): the choices made in Preferences (language, theme, accent, text size, accessibility, prompt and notification options) and nothing else. The app writes it, the tray only reads it. The tray also writes its icon to `$XDG_RUNTIME_DIR/cfc-tray/icons`, which lives in memory until you log out, only when the icon theme lacks it, and keeps an empty file, `$XDG_RUNTIME_DIR/cfc-tray/asking`, locked while it asks about prompts. The app has a socket in `$XDG_RUNTIME_DIR/cfc-app`, by which a second start tells the open app to show itself, and an empty file there, `showing`, locked while you have its prompts in front |
| Rule exports | stored | only where `cfc rules export --out` is told to write |

The app, the tray and `cfc` talk to the daemon only through the local socket
`/run/colony-firewall/cfc.sock` (`root:colony-firewall`, 0660). Colony
Firewall Control connects to no server: the opt-in DNS lookups above are the
only network traffic it causes itself.

## License

GPL-3.0-or-later, see [LICENSE](LICENSE). Inherited from
[opensnitch](https://github.com/evilsocket/opensnitch) since this is a
derivative port.

### Credits

- [opensnitch](https://github.com/evilsocket/opensnitch) by Simone
  Margaritelli (evilsocket) and Gustavo Iniguez Goia, the project this is a
  port of.
- The Rust [tonic](https://github.com/hyperium/tonic),
  [aya](https://github.com/aya-rs/aya), [iced](https://iced.rs/), and
  [nfq](https://crates.io/crates/nfq) crates.
- The interface fonts, embedded through
  [colony-ui](https://crates.io/crates/colony-ui) under the SIL Open Font
  License: JetBrains Mono Nerd Font, OpenDyslexic and Font Awesome 6 Free.
