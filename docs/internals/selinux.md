# SELinux policy for Colony Firewall Control

For RHEL, Rocky, AlmaLinux and Fedora, where SELinux is enforcing by default.

The alternative to shipping this file is shipping instructions that say "set it
permissive", which on those distributions is advice to turn off the thing they
are built around. So: a real module.

The policy sources live in
[`packaging/selinux/`](../../packaging/selinux/): `colony_firewall.te`,
`colony_firewall.if` and `colony_firewall.fc`.

## Build and install

From `packaging/selinux/`:

```sh
make -f /usr/share/selinux/devel/Makefile colony_firewall.pp
sudo semodule -i colony_firewall.pp
sudo restorecon -RvF /usr/bin/colony-firewalld /etc/colony-firewall \
    /var/lib/colony-firewall /run/colony-firewall
```

`selinux-policy-devel` provides that Makefile. The `.spec` in `packaging/rpm`
does all of this in `%post`.

Removing it, where the firewall stays:

```sh
sudo semodule -r colony_firewall
sudo restorecon -RFi /usr/bin/colony-firewalld \
    /usr/lib/systemd/system/colony-firewall*.service \
    /etc/colony-firewall /var/lib/colony-firewall /run/colony-firewall
sudo systemctl daemon-reload
sudo systemctl restart colony-firewalld
```

Without `restorecon` the files have a label that no policy knows. systemd may
not start the daemon then, and after the next boot nft may not read which ports stay
open, so SSH is closed. The daemon runs unconfined from there on. `dnf remove` takes
the module of the package and the firewall together. That module has another
priority, 200: `semodule -X 200 -r colony_firewall`.

## What it grants, and what each denial costs

Grouped that way on purpose: the failure modes are not equivalent, and an AVC
tells you which kind of trouble you are in.

| group | denial costs |
|---|---|
| `nnp_transition` from `init_t` | **everything.** The unit has `NoNewPrivileges=`, and without this right the daemon stays in `init_t`. It may not open its database there and restarts every 2 seconds, behind an outbound table that drops new connections. A permissive `colony_firewalld_t` does not help, because the denial is about `init_t` |
| netlink_netfilter, raw sockets | **everything.** The daemon exits before `READY=1`, and the ruleset is fail-closed (except new loopback flows), so the machine loses non-loopback outbound network |
| unix socket under `/run` | the daemon does not start when it may not create the socket. When only a client may not connect, the CLI, tray and GUI cannot reach the daemon; filtering continues, unattended |
| `passwd_file_t`, `sssd_t` | the daemon does not find the group of the socket and leaves it to root. `sudo cfc` works, the app and the tray do not. A group that only winbind or systemd knows has the same result |
| `bpf`, `perf_event`, tracefs, cgroup | the ring-0 layer. Attribution falls back to `sock_diag` + `/proc`, and flows lose the host names observed in DNS answers (only `[dns] reverse_lookups = true` still names them). Logged once, then filtering continues |
| bpffs (`/sys/fs/bpf`) | in-kernel denials no longer survive the daemon being killed. Silent apart from `enforcement=process` in the startup line |
| `/proc` of other domains | process attribution. Connections resolve to "unknown" |
| `cap_userns sys_ptrace` | the same for a program in a user namespace of its own: Flatpak, `bwrap`, the sandbox of a browser, a rootless container. While one runs, other machines reach no listening program of the same person either, since any process of that person could hold the socket |
| program images: every exec type (`bin_t`, `chronyd_exec_t`, `NetworkManager_exec_t`...), `usr_t` (`/opt`), `tmp_t`, `user_tmp_t`, `user_home_t`, `home_bin_t`, with the gnome module `data_home_t`, `cache_home_t`, `gconf_home_t`, with `flatpak-selinux` `flatpak_home_t`, and `var_lib_t`, `mnt_t`, `unlabeled_t` (a disk formatted without labels), `dosfs_t` (NTFS, exFAT, FAT) | attribution opens `/proc/<pid>/exe` and hashes the file, and SELinux checks that open against the image's own label. Denied, the flow resolves to `exe=<unknown>`, no exe rule matches it, and a root daemon falls to `no_ui_action`. `user_home_t` is the default label of most files in a home directory, so this is read access to home content, not only to binaries. `var_lib_t` is the default label of `/var/lib`: the data of every service without a policy of its own has it, keys and tokens included, and the daemon can read those too. Some places [stay denied](#programs-that-stay-unknown) |
| `var_run_t` files (confined-tree manifests under `/run/colony-firewall-apps`) | every flow of a `cfc applications run` tree is refused, approved peers included |
| `rpm_exec_t`, `rpm_var_lib_t` | provenance. No prompt names a package, and the journal has a warning. rpm also tries to open its database for writing, which the policy and the sandbox of the unit refuse. It reads all the same |
| `colony_firewall_systemctl_t`, the [second domain](#what-an-attacker-in-the-daemon-can-do): `systemctl`, the socket of systemd, `service` permissions on `colony_firewall_unit_file_t`, `reload` on `init_t` | the switch for incoming connections (`cfc inbound on` and `off`). It puts back what it has changed and gives the reason. The list of what other machines can reach is incomplete as well, since it asks systemd for the units of SSH. Filtering that is on stays on |
| `service status` on every unit (`systemd_unit_file_type`) | the daemon cannot ask what a waiting socket such as `cockpit.socket` starts, so it takes it for SSH on an unknown port. A new installation is then never filtered (`inbound-off-reason` says `SSH_PORT_UNKNOWN`), and `cfc inbound on` names a loss that is none when somebody is connected to it. The journal says "systemctl does not say what ... starts" |
| `cgroup_t` directories, `netlink_route_socket` | the daemon does not know which unit holds a listening socket, with the same result as the row above, nor which networks are local: "local network" then lets nobody in, and `cfc inbound on` refuses because the interfaces cannot be read |
| `iptables_t` reading `colony_firewall_var_lib_t` | the unit cannot load `inbound-open.nft`. After a boot in which the daemon does not start, SSH is closed even though a rule opens it |

The first two are fatal, and so is the third where the daemon may not create its
socket. Everything else is a narrower feature set and one log line, which is the same
contract the daemon keeps everywhere else.

The daemon creates files in `/var/lib/colony-firewall`, `/run/colony-firewall` and
`/sys/fs/bpf`, and nowhere else. A database or a socket at another path needs a folder
with the label of the first or the second (`semanage fcontext`, as below, with
`colony_firewall_var_lib_t` or `colony_firewall_runtime_t`).

## Programs that stay unknown

The daemon may not read a program in one of these places:

| place | label |
|---|---|
| `~/.config`, which holds the tokens and the profiles of browsers | `config_home_t` |
| `/root` | `admin_home_t`; `/root/bin` is `bin_t`, and a program there has its name |
| `/srv`, `/var/cache`, `/var/local` | `var_t` |
| a new folder below `/`, such as `/games` | `default_t` |
| a FUSE mount, an AppImage for example | `fusefs_t` |
| the storage of containers, for a container on the network of the host | `container_file_t`, `container_ro_file_t` |

The list is not complete. The label decides (`ls -Z`), and a folder that belongs to
some service has one of its own, `~/public_html` and `/var/spool` for example.

Such a program is `<unknown>` in every prompt and in the log. "Allow once" works,
and so does a rule about an address or a port. A rule that names the program never
applies, and other machines reach it by a rule about the port only. The journal of
`colony-firewalld` names each one once: `"/srv/app/server" may not be read`. The
audit log stays empty for the places in the table, because a program that listens would
write a denial four times a second. `sudo semodule -DB` shows them.

For a folder of your own, the label of `/opt` settles it:

```sh
sudo semanage fcontext -a -t usr_t '/srv/app(/.*)?'
sudo restorecon -RF /srv/app
```

Every confined service may read files with that label. An AppImage stays unknown on
every distribution, with or without SELinux: its mount admits its owner only.

## What an attacker in the daemon can do

The daemon runs as root and reads what other machines send. Whoever takes it over is
still in its domain, and some ways from there to the rest of the system are closed:

- The daemon cannot connect to systemd, neither at `/run/systemd/private` nor over
  D-Bus. systemd enables a unit for any process of root and does not ask SELinux about
  it (seen with systemd 262), so a connection would be enough to have any program
  started as root, outside of the domain. For the switch of the inbound unit the daemon
  starts `/usr/bin/colony-firewalld` once more. That process runs in
  `colony_firewall_systemctl_t`, accepts only the commands the daemon has, and becomes
  `systemctl`.
- On D-Bus it reaches polkit, and otherwise only what the policy of the system opens to
  every process, such as systemd-resolved.
- It creates no file in `/run` or `/var/lib` itself. One in `/run/tmpfiles.d` would be
  carried out as root at the next installation of a package.

The first two are why the module uses neither `init_daemon_domain` nor
`auth_use_nsswitch` nor `dbus_system_bus_client`.

What stays possible is what the daemon is there for: deciding about every connection,
switching the inbound filter, changing the tables of nftables, forging packets with
`CAP_NET_RAW`, and reading every file with a label from the table above, whatever its
mode. It can also read the environment of every process, where a service may have its
tokens. With `CAP_BPF` and `CAP_PERFMON` a BPF program can read the memory of the
kernel, and so the keys and passwords that other programs hold. The policy does not
protect those.

## What is deliberately not here

**`CAP_SYS_ADMIN`.** The seven capabilities in `colony_firewall.te` are exactly
the seven the systemd unit grants - the five BPF/network ones plus `chown`
(the control socket is chgrped to `colony-firewall` after bind) and
`dac_read_search` (the `/proc/*/fd` walk behind attribution; its absence once
took a real machine's network down, see the capability comment in the `.te`).
That the BPF set is sufficient is a test rather than a claim:
`attaches_with_only_the_units_capabilities` drops to uid 1000, asserts
`CAP_SYS_ADMIN` is absent from its own effective set, and requires all five BPF
programs to load, attach and pin. If an AVC ever asks for `sys_admin`, that is
a regression to find, not a rule to add.

**A domain for the client binaries.** `cfc`, `colony-firewall` and
`colony-firewall-tray` run as the invoking user and do nothing privileged.
Labelling them would confine the user's session rather than the process holding
`CAP_NET_ADMIN`. They get `colony_firewall_stream_connect` and nothing else.

**A transition to `rpm_t`.** The provenance backend runs `rpm -qa` in the
daemon's own domain. Transitioning would hand the child a domain that can
install packages, to run a read-only query.

**`permissive colony_firewalld_t`.** Adding that line would make this file look
like a policy while behaving like `setenforce 0` for one domain.

## Status

**Fedora 45: tried, enforcing.** With `selinux-policy-targeted` 45.35 and kernel 7.2,
the dontaudit rules off, a second machine as the peer and login sessions in
`unconfined_t`, the package went through Step 3 below. It also went through upgrades
from 0.11.1 and back, the removal, a power cut in the middle of the switch, firewalld,
WireGuard, rootless Podman, Flatpak and a full relabel. The only denials left were
those that Step 3 calls expected. A program in the domain and the sandbox of the daemon
then tried the closed ways of [the section above](#what-an-attacker-in-the-daemon-can-do),
and each was refused. The eBPF object was put in by hand, as Step 3 says.

Of the graphical clients, the tray and its question window were used, on X11. The tabs
of the app and a Wayland session were not.

**Rocky, AlmaLinux and RHEL: not tried.** The workflow `.github/workflows/rhel.yml`
builds the module against the `selinux-policy-devel` of Rocky 9 and of Fedora, which
proves that the syntax is right and that every type and interface it names exists
there. It then links the module into `selinux-policy-targeted` with `semodule -n`
(built, not loaded) and asks `sesearch` for one or more rights of every row in the
table above, and for rights that would lead out of the domain. That finds a right that
is gone and one that is too much. It does not find one that nobody thought of.

A person with a confined SELinux user (`staff_u`, `user_u`) was not tried either. The
module lets `unconfined_t` connect to the daemon and nobody else.

## Validating the policy on an enforcing host

On Fedora the module had compiled for four months when its first run on an enforcing
system showed that the daemon did not start with it. So a change of the policy, and a
distribution that nobody has tried, need this pass. Please report what you see.

### What you need

- A Rocky 9 or Fedora VM with SELinux enforcing (`getenforce` says
  `Enforcing`). A VM, not your workstation: the ruleset is fail-closed
  (except new loopback flows), and a policy gap in the wrong group takes the
  machine's outbound network down.
  For the same reason, have **console access**, not just SSH.
- The audit tooling: `dnf install audit policycoreutils-python-utils`.
  `semanage` and `audit2allow` live in the second package, and on a minimal
  install neither is present. If `auditd` is not running, AVCs go to the
  kernel ring buffer instead and `ausearch` finds nothing - `systemctl
  enable --now auditd` first.
- The package. Either the `rpms-fedora` artifact from the `rhel` workflow
  (Fedora VMs only - they are Fedora RPMs), or a local build on the VM
  itself following [Build from source](../../README.md#build-from-source) in the main README.

### Step 1: install, and make the domain permissive

From the RPM (the selinux subpackage's `%post` runs `semodule` and the
relabel for you):

```sh
sudo dnf install ./colony-firewall-control-*.x86_64.rpm \
                 ./colony-firewall-control-selinux-*.noarch.rpm
```

Or by hand, from `packaging/selinux/` in a checkout (the same commands as
[Build and install](#build-and-install) above):

```sh
make -f /usr/share/selinux/devel/Makefile colony_firewall.pp
sudo semodule -i colony_firewall.pp
sudo restorecon -RvF /usr/bin/colony-firewalld /etc/colony-firewall \
    /var/lib/colony-firewall /run/colony-firewall
```

Verify the label took - this is the single most common way a policy "fails"
while being perfectly correct:

```sh
ls -Z /usr/bin/colony-firewalld    # must say colony_firewalld_exec_t
```

If it says `bin_t`, the domain transition never happens, the daemon runs
unconfined, and every test below passes while testing nothing.

Do not start the daemon yet. The types exist since the installation, so the domains of
the daemon and of its `systemctl` can be made permissive now:

```sh
sudo semanage permissive -a colony_firewalld_t
sudo semanage permissive -a colony_firewall_systemctl_t
```

Two domains, not the machine (`setenforce 0` would also stop *collecting*
useful evidence, since other domains' behaviour changes too). Permissive for
these two means every rule this module is missing shows up as an
AVC in the audit log **without being enforced** - observed, not suffered.

Why that ordering matters here more than for most policies, in the module's
own words: a denied `netlink_netfilter` socket is not a degraded feature, it
is a daemon that exits before `READY=1` - and because the nftables ruleset is
fail-closed for everything except new loopback flows, which are allowed while
no daemon listens, a daemon that does not come up takes the machine's
non-loopback outbound network with it. Running the first pass
permissive converts that outage into a log line.

It does so for denials about those two domains only. `init_t` stays enforcing,
and starts the daemon: see Step 2.

Dontaudit rules hide denials, and this module carries some
(`init_dontaudit_use_fds`, `userdom_dontaudit_search_user_home_dirs`, the places
under [Programs that stay unknown](#programs-that-stay-unknown)). For a
validation pass you want to see everything:

```sh
sudo semodule -DB     # rebuild policy with dontaudit disabled
# ... run the tests ...
sudo semodule -B      # put it back when done
```

### Step 2: start the daemon and turn enforcement on

```sh
sudo systemctl enable --now colony-firewalld
sudo systemctl enable --now colony-firewall-nft.service
sudo cfc rules bootstrap-defaults   # DNS/NTP/DHCP allows, so the VM keeps working
ps -o label= -p "$(systemctl show -p MainPID --value colony-firewalld)"
```

The last line must show `colony_firewalld_t`. `init_t` there means that the change of
the domain was refused: look for `nnp_transition` with `init_t` as the source. No other
result counts until that is repaired. `Type=notify` means the unit
reaching `active` already proves the queue and the control socket bound - if
the unit cycles through restarts instead, you have found something: go to
Step 4 now.

### Step 3: exercise every group the .te documents

The `.te` groups its rules by failure mode. Each row below drives one group;
the point is that after this table every rule in the module has had the
chance to be needed.

| group in the .te | how to exercise it | what a denial looks like |
|---|---|---|
| netlink/NFQUEUE filtering | any new outbound connection: `curl https://example.com`, answer the prompt in `sudo cfc prompts` | daemon exits before READY=1; permissive: AVC on `netlink_netfilter_socket` |
| raw sockets | answer one prompt with **r** (Reject - it sends the refusal via a raw socket; Deny does not) | Reject behaves like Deny (silent drop instead of an immediate refusal); AVC on `rawip_socket` |
| sock_diag fallback | exercised by every connection while ring 0 is down - which is the RPM's normal state, see next row | attribution falls to /proc alone; AVC on `netlink_tcpdiag_socket` |
| bpf/perf ring 0 | **degraded by design in the RPM**: no eBPF object ships (see the spec's `%build` comment), so the journal says `ring0=unavailable degrade=object_missing` once at startup and the bpf/perf/bpffs/tracefs rules are never reached. That log line *is* the expected result. To exercise the group for real: build the object (`cargo xtask build-ebpf`, pinned nightly + bpf-linker), drop it at `/usr/lib/colony-firewall/cfc-ebpf.o`, restart, and expect `ring0=active` | with the object installed: `degrade=not_permitted` where `object_missing` was, and AVCs on `bpf`, `perf_event`, `tracefs_t`/`debugfs_t` or `bpf_t` |
| /proc attribution walk | after `sudo cfc rules bootstrap-defaults`, let chronyd sync: `cfc log` must show the NTP flow with `exe=/usr/sbin/chronyd` (`/usr/bin/chronyd` on Fedora 45) matching the `default-chrony` rule. Restart NetworkManager and check that its DHCP flow names `/usr/sbin/NetworkManager` (`/usr/bin/NetworkManager` there). As a normal user, run a network client copied into `~/bin` and one under `~/.local/share`; each prompt must name its real path | those flows show `exe=<unknown>`, and the AVC is `{ open read }` with `tclass=file` on `chronyd_exec_t`, `NetworkManager_exec_t`, `home_bin_t`, `user_home_t` or `data_home_t`. Enforcing, this is the outage mode: no exe rule can match those programs |
| a user namespace of its own | as a normal user, `unshare -Ur curl https://example.com`: the prompt must name `/usr/bin/curl`. Then let a program of that user listen, with a rule for it, and connect from another machine while `unshare -Ur sleep 60` runs | the prompt says `<unknown>`, the other machine gets no answer; AVC for `sys_ptrace` with `tclass=cap_userns` |
| confined trees | `sudo cfc applications run --allow <peer> -- <command>`: a flow to the approved peer must be allowed with no prompt | the journal says `confined tree's manifest cannot be used, refusing all its flows`, with an AVC for `getattr`, `open` or `read` on a `var_run_t` file named `manifest.json` |
| rpm provenance | automatic: one `rpm -qa` at startup and after any `dnf install`. A prompt about a program from a package must name the package and say `verified`. Install any small package, wait ~2 minutes, and check the same for its program | no prompt names a package, and the journal has a warning (`rpm provenance query failed`, or `/var/lib/rpm cannot be read`); AVC on `rpm_exec_t` or `rpm_var_lib_t`. `write` by `comm=rpm` is expected |
| control socket, unconfined client | `cfc status` and `cfc rules list` as a normal logged-in user in the `colony-firewall` group (not root, not sudo) | connection refused/denied; AVC with the client's domain (`unconfined_t`) and `colony_firewall_runtime_t` |
| official clients | run the installed `colony-firewall` GUI as a group member, then delete a rule from it; then run `cfc rules remove <id>` without sudo, which must be refused with "read-only access" | the GUI's change is refused with a reason naming a stat or "unix_diag"; AVCs with `getattr` on `bin_t`/`lib_t`/`usr_t` or on `netlink_tcpdiag_socket` |
| polkit over D-Bus | press Pause in the GUI: your polkit agent must show "Authentication is required to pause or resume the firewall"; cancel it, then press Pause again and authenticate | "system D-Bus is unreachable" or "polkit check failed" instead of the dialog; AVCs on `system_dbusd_t` (`unix_stream_socket connectto`, `dbus send_msg`) or `policykit_t` |
| the inbound switch | from the console: `sudo cfc inbound on`, `sudo cfc inbound on` again, `sudo cfc inbound off`, `sudo cfc inbound on`, then `sudo systemctl mask colony-firewalld` and reboot. A connection to a port that a rule opens by number must still get in, and `systemctl --failed` must be empty | the command fails with a line from `systemctl`, or after the reboot the port is closed; `USER_AVC` on `init_t` or `colony_firewall_unit_file_t`, AVC on `colony_firewall_systemctl_t`, `systemd_systemctl_exec_t`, `init_var_run_t` or, from `iptables_t`, on `colony_firewall_var_lib_t` |
| the first start | on a VM that never had the package, with `cockpit.socket` enabled and nobody connected to it, install it, `sudo systemctl enable --now colony-firewalld`, and wait until a minute after the end of the boot (`systemd-analyze` says how long that took). `sudo cfc inbound` must say that incoming connections are filtered, and `/var/lib/colony-firewall/new-install` must be gone | the daemon does not start, with an AVC on `var_lib_t`: `%post` made the folder and its `restorecon` did not label it. Or `inbound-off-reason` there says `FAILED` with a line from `systemctl`, or `SSH_PORT_UNKNOWN` with a `USER_AVC` for `status` on the label of a unit |
| sqlite WAL in /var/lib | answer any prompt with a persistent choice (**a**, then `3`=always), then `ls /var/lib/colony-firewall/` - `rules.db-wal` must exist while the daemon runs. Again with `sudo sqlite3 /var/lib/colony-firewall/rules.db` open since before the daemon started: `rules.db-shm` exists then, and the daemon must start | `durable storage requires WAL` in the journal, and an AVC with class `file` permission `map` on `colony_firewall_var_lib_t` |
| the guard of the inbound unit | connected over SSH, with the daemon running, inbound filtering off and no rule for SSH: `sudo systemctl start colony-firewall-nft-inbound` must fail and name the session | the unit starts, and its journal says `asking the daemon` with an error. The guard runs as `unconfined_service_t` on Fedora 45, so a denial about `colony_firewalld_t` does not explain it |

An AVC for `getattr`, `open` or `read` on a label under [Programs that stay
unknown](#programs-that-stay-unknown) is expected, and that program shows
`exe=<unknown>`. For another label, report it with the program's path.

With the dontaudit rules off, each start of `systemctl` by the daemon writes some more,
which cost nothing: `siginh`, `rlimitinh` and `noatsecure` between
`colony_firewalld_t` and `colony_firewall_systemctl_t`, `net_admin` and `sys_ptrace`
from `systemctl`, and `read write` on the `netlink_netfilter_socket` of the daemon.

Let the daemon run for at least a few minutes of normal use - browse
something, let NTP and DNS happen, `sudo dnf check-update` for the provenance
path. The rules that get missed by policies written away from the platform
are the periodic ones, not the startup ones.

### Step 4: collect the verdict

```sh
sudo ausearch -m AVC,USER_AVC,SELINUX_ERR -ts boot | grep colony
sudo audit2allow -w -a
```

`-ts boot` covers the time since the last boot, so run it before a reboot too, or
give the time at which the pass began. `USER_AVC` is what systemd refuses, about a
unit for example. `SELINUX_ERR` is a change of the domain that the kernel refused.

`audit2allow -w` translates each denial into which rule would have allowed
it - that output is the report, not something to apply.

A **clean run** is: the first command prints nothing but the expected denials named
in Step 3, across the whole session, with dontaudit disabled. Denials about
*other* domains are normal background noise on any host.

### Step 5: the same pass, enforcing

Only after a clean permissive pass:

```sh
sudo semanage permissive -d colony_firewalld_t
sudo semanage permissive -d colony_firewall_systemctl_t
sudo systemctl restart colony-firewalld
```

and repeat Step 3. Permissive mode reports only the *first* denial on some
paths (subsequent ones can be short-circuited), so an enforcing pass can
surface a rule the permissive pass hid behind another. If the machine loses
outbound network here, that is the console access earning its place:
`semanage permissive -a colony_firewalld_t` from the console restores it.

### Reporting

Open an issue containing:

- distro and release (`cat /etc/os-release`),
- `colony-firewalld --version`,
- whether the run was permissive or enforcing,
- the full `audit2allow -w -a` output, and the matching raw `ausearch` lines.

A missing rule is a bug in `colony_firewall.te`, **not something to add
locally**. A local module would fix your machine and nobody else's, and the
next package update would reintroduce the gap for everyone whose machine it
never fixed. The one exception carved out under
[What is deliberately not here](#what-is-deliberately-not-here): if the denial
asks for `sys_admin`, that is a regression in the daemon to find, not a rule
to add anywhere.
