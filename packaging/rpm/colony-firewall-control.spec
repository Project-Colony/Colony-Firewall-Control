%global forgeurl https://github.com/Project-Colony/Colony-Firewall-Control
%global selinuxtype targeted
%global modulename colony_firewall

# No -debuginfo subpackage, and not as an oversight: the workspace's release
# profile strips in the linker (Cargo.toml, `strip = "symbols"`), so find-debuginfo
# has nothing to extract, and rpmbuild treats the resulting empty
# debugfiles.list as an error rather than a warning - a full `rpmbuild -ba`
# on Fedora dies there. Shipping real debuginfo would mean unstripping the
# release profile, which is a Cargo.toml decision, not a spec one.
%global debug_package %{nil}

Name:           colony-firewall-control
# x-release-please-start-version
Version:        0.11.2
# x-release-please-end
Release:        1%{?dist}
Summary:        Application-aware firewall for Linux

License:        GPL-3.0-or-later
URL:            %{forgeurl}
Source0:        %{forgeurl}/archive/v%{version}/%{name}-%{version}.tar.gz

ExclusiveArch:  x86_64

BuildRequires:  cargo
BuildRequires:  rust >= 1.100
BuildRequires:  protobuf-compiler
BuildRequires:  pkgconf
BuildRequires:  gcc
BuildRequires:  systemd-rpm-macros
BuildRequires:  selinux-policy-devel
# %check runs the event loop of the prompt window, which dlopen's it.
BuildRequires:  libwayland-client

# nft(8) is required by colony-firewall-nft.service and by the uninstall
# cleanup. Everything else the daemon needs it speaks itself: the nfq crate
# talks netlink directly rather than linking libnetfilter_queue, and rusqlite
# is built with the bundled feature.
Requires:       nftables
# The same version: with the policy of an older one, the daemon has no right to
# what it has learned since.
Requires:       (%{name}-selinux = %{version}-%{release} if selinux-policy-%{selinuxtype})
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

# The GUI dlopen's these; the daemon, CLI and tray do not need them, which is
# why they are weak. A headless server installs none of them.
Recommends:     libxkbcommon
Recommends:     libwayland-client
# On X11 it opens these as well, and nothing else on the system need have them.
Recommends:     (libXcursor if libX11)
Recommends:     (libXi if libX11)
Recommends:     (libxkbcommon-x11 if libX11)
Suggests:       libnotify
# The app and tray ask for an administrator password through polkit before
# they pause, resume, import rules or let other machines in; without it only
# sudo cfc can.
Recommends:     polkit

%description
Colony Firewall Control asks before a program is allowed to reach the network,
the way Windows Firewall Control does, and remembers the answer per executable.
It asks in the same way when another machine connects to a program of yours. A
new installation filters incoming connections from its first start on, with SSH
kept open, and an upgrade leaves that as it is.

Filtering happens in nftables via NFQUEUE; the daemon attributes each flow to
the process that opened it and either applies a stored rule or prompts. That
is the whole of what this package does on its own: it deliberately ships no
eBPF object, because building one needs a pinned nightly toolchain that does
not belong in a distro build root.

Install one - `cargo xtask build-ebpf`, dropped at
/usr/lib/colony-firewall/cfc-ebpf.o, in the directory this package creates for
it - and the daemon adds process attribution, DNS display enrichment, and
in-kernel connect(2) denial. Pinned denials survive a daemon crash. Fast Allow
was removed; allowed connections go through NFQUEUE.

The ruleset is fail-closed for everything except new loopback flows. If the
daemon is not running, new non-loopback outbound connections are dropped
rather than allowed; new loopback flows are allowed so local IPC keeps working.

%package selinux
Summary:        SELinux policy module for %{name}
BuildArch:      noarch
Requires:       selinux-policy-%{selinuxtype}
Requires(post): selinux-policy-%{selinuxtype}
Requires(post): policycoreutils
Requires(postun): policycoreutils
%{?selinux_requires}

%description selinux
SELinux policy module for Colony Firewall Control.

Confines the daemon. It keeps netlink_netfilter and raw
sockets, bpf() and perf_event_open(), the bpffs pin directory, other domains'
/proc entries for attribution, read access to program images for hashing
(executables, /opt, /var/lib, /tmp, mounted disks and home directories), a
read-only rpm query for package provenance,
running nft(8) to probe the tables, write the inbound chain and flush the
legacy Fast Allow set,
and, in a domain of its own, systemctl(1) to switch this package's inbound
unit. The daemon itself cannot connect to systemd.
CAP_SYS_ADMIN is deliberately not granted; that it is
unnecessary is covered by a test rather than assumed.

%prep
%autosetup -n Colony-Firewall-Control-%{version}

%build
export CARGO_TARGET_DIR=target
cargo build --workspace --profile release --locked

# The eBPF object is deliberately NOT built here. It needs a pinned nightly,
# -Z build-std and a matching bpf-linker, none of which belong in a distro
# build root. Without it the daemon reports Degrade::ObjectMissing once and
# runs on sock_diag + /proc, which is a supported configuration - see
# docs/guide/troubleshooting.md. Users who want the ring-0 layer build it with
# `cargo xtask build-ebpf` and drop the object at
# /usr/lib/colony-firewall/cfc-ebpf.o.

pushd packaging/selinux
make -f %{_datadir}/selinux/devel/Makefile %{modulename}.pp
bzip2 -9 %{modulename}.pp
popd

%install
install -Dpm 0755 target/release/colony-firewalld     %{buildroot}%{_bindir}/colony-firewalld
install -Dpm 0755 target/release/colony-firewall      %{buildroot}%{_bindir}/colony-firewall
install -Dpm 0755 target/release/colony-firewall-tray %{buildroot}%{_bindir}/colony-firewall-tray
install -Dpm 0755 target/release/cfc                  %{buildroot}%{_bindir}/cfc

install -Dpm 0644 packaging/systemd/colony-firewalld.service \
    %{buildroot}%{_unitdir}/colony-firewalld.service
install -Dpm 0644 packaging/systemd/colony-firewall-nft.service \
    %{buildroot}%{_unitdir}/colony-firewall-nft.service
install -Dpm 0644 packaging/systemd/colony-firewall-nft-inbound.service \
    %{buildroot}%{_unitdir}/colony-firewall-nft-inbound.service
install -Dpm 0644 packaging/systemd/colony-firewall.sysusers \
    %{buildroot}%{_sysusersdir}/colony-firewall.conf

install -Dpm 0644 packaging/systemd/daemon.toml.sample \
    %{buildroot}%{_sysconfdir}/colony-firewall/daemon.toml
install -Dpm 0644 packaging/systemd/nftables-snippet.conf \
    %{buildroot}%{_datadir}/colony-firewall/nftables-snippet.conf
install -Dpm 0644 packaging/systemd/nftables-inbound.conf \
    %{buildroot}%{_datadir}/colony-firewall/nftables-inbound.conf
install -Dpm 0755 scripts/inbound-lockout-guard.sh \
    %{buildroot}%{_prefix}/lib/colony-firewall/inbound-lockout-guard.sh

install -Dpm 0644 packaging/linux/colony-firewall.desktop \
    %{buildroot}%{_datadir}/applications/colony-firewall.desktop
install -Dpm 0644 packaging/linux/colony-firewall-autostart.desktop \
    %{buildroot}%{_sysconfdir}/xdg/autostart/colony-firewall.desktop
install -Dpm 0644 packaging/linux/colony-firewall-tray-autostart.desktop \
    %{buildroot}%{_sysconfdir}/xdg/autostart/colony-firewall-tray.desktop
install -Dpm 0644 assets/icons/colony-firewall.svg \
    %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/colony-firewall.svg
install -Dpm 0644 packaging/linux/org.projectcolony.firewall.policy \
    %{buildroot}%{_datadir}/polkit-1/actions/org.projectcolony.firewall.policy

# Where the eBPF object goes if one is installed later. Shipping the directory
# means the loader's ownership check (root-owned, unwritable by anyone else)
# passes for a file dropped into it, instead of failing on a directory the user
# had to create by hand.
install -dpm 0755 %{buildroot}%{_prefix}/lib/colony-firewall

install -Dpm 0644 packaging/selinux/%{modulename}.pp.bz2 \
    %{buildroot}%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2
install -Dpm 0644 packaging/selinux/%{modulename}.if \
    %{buildroot}%{_datadir}/selinux/devel/include/distributed/%{modulename}.if

# Completions and man pages come out of the binary just built, so they cannot
# drift from the actual CLI surface. Neither subcommand talks to the daemon,
# which is what makes this work in a build root.
target/release/cfc completions bash >cfc.bash
target/release/cfc completions zsh  >_cfc
target/release/cfc completions fish >cfc.fish
target/release/cfc man --dir man

install -Dpm 0644 cfc.bash %{buildroot}%{_datadir}/bash-completion/completions/cfc
install -Dpm 0644 _cfc     %{buildroot}%{_datadir}/zsh/site-functions/_cfc
install -Dpm 0644 cfc.fish %{buildroot}%{_datadir}/fish/vendor_completions.d/cfc.fish
install -dpm 0755 %{buildroot}%{_mandir}/man1
install -pm 0644 man/*.1 %{buildroot}%{_mandir}/man1/

%check
# Dev profile: the release profile sets panic=abort, which the libtest harness
# cannot use. The eBPF live tests are #[ignore]d and need root, so they do not
# run here.
cargo test --workspace --locked --no-fail-fast

%pre
if [ $1 -gt 1 ]; then
    # The unit of 0.11 and before does not load this file, and the daemon that
    # goes with it does not write it. One that is there is from before a return
    # to that version, and the new unit would open the ports of rules that are
    # gone since.
    grep -qs inbound-open.nft /usr/lib/systemd/system/colony-firewall-nft-inbound.service ||
        rm -f /var/lib/colony-firewall/inbound-open.nft
fi

%post
%systemd_post colony-firewalld.service colony-firewall-nft.service
%sysusers_create_compat %{_sysusersdir}/colony-firewall.conf
if [ $1 -eq 1 ]; then
    # The daemon switches the filtering of incoming connections on at its first
    # start when it finds this file. Not where the package has been before: its
    # rules may still be there, and nobody expects a server to close.
    if [ ! -e /var/lib/colony-firewall ] &&
        install -d -m 0750 /var/lib/colony-firewall &&
        install -m 0600 /dev/null /var/lib/colony-firewall/new-install; then
        # systemd labels this folder when it makes it, and this one is not
        # systemd's. With another label the daemon cannot open its database.
        [ ! -x /usr/sbin/restorecon ] || /usr/sbin/restorecon -R /var/lib/colony-firewall || :
        echo "Incoming connections: from the first start of the daemon on, only SSH and .local names get in."
        echo "A server on this machine stops answering until you allow it, in the app or with"
        echo "sudo cfc inbound on --keep NAME=anywhere"
        echo "To leave incoming connections open, delete /var/lib/colony-firewall/new-install before the first start."
    else
        echo "Incoming connections are not filtered. To filter them: sudo cfc inbound on"
    fi
fi
if [ $1 -gt 1 ]; then
    # Left by an installation whose daemon never used it. One has run here since
    # when there are rules, that of 0.11 after a return to it for example, and
    # its next start is not a first one.
    if [ -e /var/lib/colony-firewall/new-install ] && [ -e /var/lib/colony-firewall/rules.db ]; then
        rm -f /var/lib/colony-firewall/new-install
        echo "Incoming connections are not filtered. To filter them: sudo cfc inbound on"
    fi
    # Reload active nft units atomically before the daemon restart in postun.
    # Reenable only enabled nft units: the daemon's Also= would enable an nft
    # unit the admin disabled.
    systemctl daemon-reload
    for unit in colony-firewall-nft.service colony-firewall-nft-inbound.service; do
        if systemctl is-enabled --quiet "$unit"; then
            systemctl reenable "$unit" || exit 1
        fi
    done
    systemctl try-reload-or-restart colony-firewall-nft.service colony-firewall-nft-inbound.service || {
        echo "Firewall rules could not be refreshed; reload colony-firewall-nft and inspect the journal before relying on filtering." >&2
        exit 1
    }
    # The daemon trusts only the binaries now installed.
    echo "Restart Colony Firewall and its tray now: until then the daemon refuses their answers and changes."
fi

%preun
if [ $1 -eq 0 ]; then
    # Disable with a daemon reload before the stop. %%systemd_preun stops with
    # --no-reload, so the network managers' Requires= on the nft units is
    # still loaded and the stop would take NetworkManager or systemd-networkd
    # down with them, with nothing to start them again.
    systemctl disable --now colony-firewall-nft-inbound.service colony-firewall-nft.service colony-firewalld.service >/dev/null 2>&1 || :
fi
%systemd_preun colony-firewalld.service colony-firewall-nft.service colony-firewall-nft-inbound.service

%postun
%systemd_postun_with_restart colony-firewalld.service
if [ $1 -eq 0 ]; then
    # The ruleset is fail-closed, so leaving the table behind on uninstall
    # would leave the machine with no outbound network and no daemon to
    # explain why. The BPF pins are the same story: they hold denials in the
    # kernel and nothing would be left to steer or remove them. The inbound
    # table is the same story a third time, aimed the other way: left
    # loaded, it silently drops every new inbound connection - SSH first -
    # on a machine that no longer has the package.
    nft delete table inet colony_firewall 2>/dev/null || :
    nft delete table inet colony_firewall_inbound 2>/dev/null || :
    rm -rf /sys/fs/bpf/colony-firewall 2>/dev/null || :
    # What the installation has left to do and to say. The rules stay, and a
    # folder that holds nothing else goes: a later installation is a first one
    # again.
    rm -f /var/lib/colony-firewall/new-install /var/lib/colony-firewall/inbound-off-reason
    rmdir --ignore-fail-on-non-empty /var/lib/colony-firewall 2>/dev/null || :
    if [ -e /var/lib/colony-firewall ]; then
        echo "Your rules and the log of connections stay in /var/lib/colony-firewall."
        echo "Once you delete that folder, a later installation is a first one again."
    fi
fi

%pre selinux
%selinux_relabel_pre -s %{selinuxtype}

%post selinux
%selinux_modules_install -s %{selinuxtype} %{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2

%postun selinux
if [ $1 -eq 0 ]; then
    %selinux_modules_uninstall -s %{selinuxtype} %{modulename}
    # The types are gone, and what had them counts as unlabeled. systemd may not
    # start such a program then, nor nft read the ports that stay open without
    # the daemon: where the firewall stays, SSH would be closed after the next
    # boot. Where it goes too, the rules it leaves behind get a label again.
    if /usr/sbin/selinuxenabled 2>/dev/null; then
        /usr/sbin/restorecon -RFi /usr/bin/colony-firewalld %{_unitdir}/colony-firewall*.service \
            %{_sysconfdir}/colony-firewall /var/lib/colony-firewall /run/colony-firewall || :
        # systemd remembers the label of a unit, and refuses to touch this one.
        systemctl daemon-reload >/dev/null 2>&1 || :
        systemctl try-restart colony-firewalld.service >/dev/null 2>&1 || :
    fi
fi

%posttrans selinux
%selinux_relabel_post -s %{selinuxtype}

%files
%license LICENSE
%doc README.md docs/internals/architecture.md docs/guide/hardening.md docs/guide/troubleshooting.md docs/guide/first-run.md docs/guide/incoming.md
%{_bindir}/colony-firewalld
%{_bindir}/colony-firewall
%{_bindir}/colony-firewall-tray
%{_bindir}/cfc
%{_unitdir}/colony-firewalld.service
%{_unitdir}/colony-firewall-nft.service
%{_sysusersdir}/colony-firewall.conf
%config(noreplace) %{_sysconfdir}/colony-firewall/daemon.toml
%dir %{_sysconfdir}/colony-firewall
%dir %{_datadir}/colony-firewall
%{_datadir}/colony-firewall/nftables-snippet.conf
%{_unitdir}/colony-firewall-nft-inbound.service
%{_datadir}/colony-firewall/nftables-inbound.conf
%dir %{_prefix}/lib/colony-firewall
%attr(0755,root,root) %{_prefix}/lib/colony-firewall/inbound-lockout-guard.sh
%{_datadir}/applications/colony-firewall.desktop
%{_sysconfdir}/xdg/autostart/colony-firewall.desktop
%{_sysconfdir}/xdg/autostart/colony-firewall-tray.desktop
%{_datadir}/icons/hicolor/scalable/apps/colony-firewall.svg
%dir %{_datadir}/polkit-1
%dir %{_datadir}/polkit-1/actions
%{_datadir}/polkit-1/actions/org.projectcolony.firewall.policy
%{_datadir}/bash-completion/completions/cfc
%{_datadir}/zsh/site-functions/_cfc
%{_datadir}/fish/vendor_completions.d/cfc.fish
%{_mandir}/man1/cfc*.1*

%files selinux
%doc docs/internals/selinux.md
%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2
%{_datadir}/selinux/devel/include/distributed/%{modulename}.if

%changelog
* Thu Oct 08 2026 MotherSphere <mothersphere.colony@gmail.com> - 0.8.0-1
- Accept rule changes only from root and the installed app and tray; polkit guards pause, resume, rule import and Allow rules naming no program
- A program Deny or Reject now wins over every Allow rule that names no program
- Prompt instead of silently refusing flows whose program or UDP owner is only partly known
- Keep IPv6 neighbour discovery, MLD and IGMP working under the outbound policy
- Settle loopback: judged by the daemon while it runs, allowed while it is down
- Remove the disabled Fast Allow path from the daemon, CLI and protocol

* Wed Sep 30 2026 MotherSphere <mothersphere.colony@gmail.com> - 0.7.0-1
- Add opt-in headless application confinement with explicit numeric IP permissions
- Disable Fast Allow and new hostname policies; require explicit canonical targets
- Commit parsed refusals before verdicts and require filtering before network managers
- Harden control credentials, prompt bindings, packet attribution and build permissions

* Mon Sep 28 2026 MotherSphere <linhajahad@gmail.com> - 0.6.0-1
- Raise the minimum supported Rust version to 1.89
- Update notify-rust, dns-lookup, futures, chrono, and ipnet
- Update the pinned Rust toolchain GitHub Action

* Sun Sep 06 2026 MotherSphere <linhajahad@gmail.com> - 0.5.0-1
- Security: the fast path could grant what the packet path denies (uid divergence)
- Security: a rule that could not be decided was walked past into a lower allow
- Security: an unconfirmed hostname may now refuse but not admit
- Security: ICMP refusals no longer forged with a multicast source, and are budgeted off-box
- The measured cost of the fast path, and scripts/vm-bench that measures it

* Sat Sep 05 2026 MotherSphere <linhajahad@gmail.com> - 0.4.0-1
- Fast-allow path, opt-in: lastingly allowed processes skip the NFQUEUE round trip
- eBPF ABI v4
- The daemon arms one nftables set and the SELinux policy grants exactly that
- Kernel matrix brackets RHEL 9 with 5.10 and 5.15; veth latency bench

* Wed Sep 02 2026 MotherSphere <linhajahad@gmail.com> - 0.3.0-1
- Hash-bound prompt allows
- Tray icon fallback
- RPM packaging
- Forty-seven findings from an adversarial audit of the 0.2.x line

* Thu Aug 27 2026 MotherSphere <linhajahad@gmail.com> - 0.2.3-1
- Inbound filtering, default-deny with no prompts
- In-kernel enforcement that survives the daemon, for new processes too
- Rules can bind to a binary's contents (--pin-hash)
- The inbound bundle no longer opens mDNS/LLMNR/DHCP to the internet

* Wed Aug 19 2026 MotherSphere <linhajahad@gmail.com> - 0.2.0-1
- First RPM packaging, with an SELinux policy module.
- rpm provenance backend: binaries on this platform can now be verified
  against their package rather than reporting as unpackaged.
