# Development

Requires Rust stable (MSRV 1.100, gated in CI) and `protobuf-compiler`.
On Debian/Ubuntu:

```sh
sudo apt install protobuf-compiler
```

```sh
cargo build --workspace --profile fast
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
```

The daemon needs `CAP_NET_ADMIN` to bind NFQUEUE, so run it as root or via
the bundled systemd unit. The UI and CLI run as your regular user.

For development without root, the daemon accepts `--dry-run` which skips
the NFQUEUE bind and lets you exercise the gRPC server and UI against a
daemon that just reports rules and a stub status feed. Point its rule
database somewhere writable (the default is under `/var/lib`), and point
the clients at its socket: `cfc` takes `--socket`, the GUI and tray read
`CFC_SOCKET`. A daemon running as your own user accepts changes from
anything else you run, a development build of the GUI included:

```sh
mkdir -p /tmp/cfc-dev
printf '[storage]\npath = "/tmp/cfc-dev/rules.db"\n' > /tmp/cfc-dev/daemon.toml
cargo run -p cfc-daemon -- --debug --dry-run \
    --config /tmp/cfc-dev/daemon.toml --socket /tmp/cfc-dev/cfc.sock
# in another terminal
CFC_SOCKET=/tmp/cfc-dev/cfc.sock cargo run -p cfc-ui
cargo run -p cfc -- --socket /tmp/cfc-dev/cfc.sock status
```

## What CI tests

`check.yml` runs on every push and pull request: rustfmt, clippy, the test
suite with and without the eBPF feature, the release-profile build, the MSRV
build, the version and release-asset consistency scripts, and the packaging
lints plus a full `makepkg` of `PKGBUILD-git`. `ebpf.yml` builds the BPF
object with the pinned nightly and loads it on the runner kernel and on
other kernels in a VM. `rhel.yml` compiles the SELinux module, builds the
source RPM and installs the package end to end on Fedora. `deny.yml` runs
`cargo deny` against the RustSec advisory database.

Real packet verdicts are tested in CI. The `e2e` workflow
(`.github/workflows/e2e.yml`) runs `scripts/armed-e2e.sh` on pushes to
`main` and on pull requests: it loads the shipped nftables snippet in a throwaway network
namespace, runs the daemon (built without the eBPF layer) on a real NFQUEUE
and asserts that an allowed flow gets HTTP 200, while a denied or unmatched
one is silently dropped (curl exit 28). It also checks that new flows drop
before the daemon starts and after it stops on SIGTERM or is killed with
SIGKILL, that rules survive a restart, that the event log names the deciding
rule and that new loopback flows still pass with no daemon. For incoming
connections it loads the shipped file and lets the daemon write its own text and
the file for the next boot with a real `nft`, then runs the guard script with the
daemon of the checkout and an open SSH session. The separate
`smoke` workflow drives a `--dry-run` daemon to cover the gRPC and CLI
surface.

The following tests check, without root or a live system, what would
otherwise need one:

- `crates/cfc-daemon/tests/nftables_snippets.rs` reads both shipped snippets
  and checks the rule properties the daemon relies on but never sees, such
  as related traffic skipping the queue only as an ICMP error or, outbound,
  a bare TCP reset, and the inbound table admitting only the DHCPv6 client
  port.
- The switch for incoming connections (`inbound/switch/tests.rs`) runs against
  stand-ins for `systemctl` and `nft`, in which each step can fail, hang or
  report a success that is none. `crates/cfc-daemon/tests/lockout_guard.rs` runs
  the guard script of the inbound unit with a stand-in for the daemon. Nothing
  in CI switches a real unit.
- The first start after an installation (`inbound/switch/first_start/tests.rs`)
  runs once for each of its steps with a crash there, with a power cut there and
  with an error there, and a second daemon goes on from what is left. The wait
  for the end of the boot runs on a stopped clock.
- `scripts/check-first-install.py` runs the install, upgrade and removal scripts
  of the Arch package, the RPM and the tarball in a scratch root, with stand-ins
  for `systemctl` and `nft`. Run it as an ordinary user.
- The unprivileged tests in `crates/cfc/src/confinement` cover the runtime
  tree walk, the peer checks, the gate's systemd service-property
  attestation, the denial controls, the strike count of the running-tree
  checks, what triggers a re-check, and the rule that only the launch needs
  an external interface. Nothing runs `cfc applications run` as root yet: on
  systemd 262 or newer, with and without `--allow`, check that a
  non-approved peer, `127.0.0.1` and an AF_UNIX socket are refused and the
  approved peer works, run `systemctl daemon-reload` mid-run, and check that
  stop leaves no unit, cgroup, manifest or failed entry.
- The tray's D-Bus tests start a private `dbus-daemon` with a config that has
  no service directories, so they never start a real notification server.
  One test adds a service directory of its own, whose service file only
  creates a file in a temporary directory. They print `skipped` and pass
  when `dbus-daemon` is not installed.
- The prompt window is laid out, drawn and clicked in memory, and one test runs
  it against a fake daemon on a socket (`crates/cfc-ui/src/prompt_window/tests.rs`).
  The tray's side runs against a shell script that hangs, crashes or leaves
  (`crates/cfc-tray/tests/fake-window.sh`). `layer.rs` has tests for its loop
  and for the choice of a seat, against a socket that answers as a compositor
  would, and the X11 window has one for the second its buttons are held. The
  surface, the pointer and touch events and what X11 shows have none: after a
  change there, try them on a desktop.

`scripts/vm-bench/run.sh` with `PLAN=smoke` runs an armed regression check in
a throwaway VM, on a developer machine with KVM; see
[benchmarks](benchmarks.md#the-armed-regression-run-plansmoke). CI does not
run it.

The Arch package is built end to end on every push
(`makepkg` on the `-git` recipe), but it has never been published to the
AUR, so the release recipe's tag tarball and checksums are only exercised
at tag time.

The release workflow and what it publishes are described in
[packaging](packaging.md#releases). The phase checklist
is [roadmap](../project/roadmap.md).
