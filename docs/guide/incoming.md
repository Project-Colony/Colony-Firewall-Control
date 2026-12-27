# Incoming connections

Colony Firewall Control can refuse what other machines open towards this
computer, and ask once about each program of yours that one of them reaches.
Outgoing connections are filtered separately, and nothing on this page changes
them.

## Whether they are filtered

The app has a tab for it, "Incoming connections". In a terminal, `cfc inbound`
shows the same: the state, what listens for other machines and whom your rules
let in, who is connected now, and what stays open without a rule.

The state is read from the kernel, not from the saved setting. `cfc status` has
a line about it:

| `cfc status` | In the app | Meaning |
|---|---|---|
| filtered | Blocked unless a rule allows them | a connection that no rule allows is refused, or asked about |
| NOT filtered | Not filtered | this firewall lets every incoming connection in |
| all dropped, except ports a rule opens by number | the same | the rules are loaded, but the daemon does not read their queue: restart it with `sudo systemctl restart colony-firewalld` |
| unknown | Unknown | the daemon could not read the kernel or needed too long, it is older than 0.12 and has to be restarted after the upgrade, or it runs with `--dry-run` and filters nothing |

All of them say when the state differs from what the next boot will do. The menu
of the tray has a line only when something is wrong.

## Switching it on and off

In the app, press "Switch on..." in the tab. It shows what listens on this
computer, and you choose for each program: blocked, local network or anywhere.
An administrator password is asked each time you press the button there, for the
switch and the rules it stores: once, or again after a way in that would close.

In a terminal:

```sh
cfc inbound                    # what there is, no root needed
sudo cfc inbound on            # shows what stays open, then asks
sudo cfc inbound on --keep jellyfin --keep 8080=anywhere
sudo cfc inbound off
```

While the filter is on, "Allow more..." in the tab opens the same choices and proposes
nothing. In a terminal, `sudo cfc inbound on --no-default-keep --keep nginx=anywhere`
lets that program in and changes nothing else.

Two things are proposed: SSH from anywhere, on the ports it listens on, and
`.local` names (UDP port 5353) from the local network. Neither is proposed where
a rule of yours already says who may connect, or refuses everybody. When all that
lets SSH in is a rule that ends, or one that needs the daemon, a lasting rule for the
port and the same addresses is stored beside it, if they are any address or the
local network. With another network in that rule nothing is stored, and SSH closes
when the rule ends or the daemon stops. Write the lasting rule yourself then:

```sh
sudo cfc rules add --name office --direction in --protocol tcp --dst-port 22 \
    --src-net 203.0.113.0/24
```

A rule needs the daemon when it names `sshd` or a user, or leaves out the protocol
or the port. Everything else that listens is blocked until you allow it.

An SSH server that is not the one of your system is not proposed. Keep its port
yourself, with `--keep 2222=anywhere`. That is one in a container or a folder of its
own, one that `xinetd` starts, or one with another name than `sshd`, `dropbear` or
`tinysshd`. The last two kinds are noticed only while somebody is connected to them,
and a server without `sshd` in its name, such as Teleport, never is. Do the same for
a relay such as sslh, haproxy or stunnel that takes SSH on a port of its own, 443 for
example, and passes it on to `sshd`: it is noticed while somebody is connected
through it, when it runs as a service of the system. One that a person has started,
rootless containers included, is not. Nor is one that only has UDP ports from the
range of temporary ports (`net.ipv4.ip_local_port_range`), except 41641 and 51820, the
usual ones of Tailscale and WireGuard. `cloudflared` is such a program. It opens the
connection from here, so SSH through it needs no rule for incoming connections. When
its metrics page is open to other machines (`--metrics 0.0.0.0:PORT`), it is named
all the same: accept that with `--accept-loss tunnel-cloudflared`, and do not open the
port for it.

`--keep` takes a port, the name or the path of a program, or a service, as
`cfc inbound` lists them. `=local` and `=anywhere` say who may connect. Without
one, `--keep` adds nobody where a rule says already who may connect; elsewhere it
is what is proposed for that entry, or the local network. A program of a person
gets one rule for all its ports. A service gets one for each port. Because of
that, `--keep 445` is refused when the program behind it listens on 139 as well:
name the program, or open the one port with `cfc rules add` first. It is also
refused when a rule of yours that refuses the program or the port would win over
the new one. `--no-default-keep` leaves the two proposals out.

`cfc inbound on` asks on a terminal. With its input or its output somewhere else,
it changes nothing unless `--yes` is given.

Open connections stay open when you switch. The setting holds for the next
boots. It is the systemd unit `colony-firewall-nft-inbound.service`: enabled
means on at boot.

When it would close a way in that somebody may need, it changes nothing and says
which one:

- a port of SSH with a session open that no lasting rule would let in again. A rule
  that needs the daemon does not count, since the port closes with it;
- a port of SSH that no rule lets anybody in on and that was not in the list you
  chose from, because `sshd` was started in between. The next list has it. When it
  is not proposed there, keep it yourself, as described above. With `--yes` nobody
  reads that list, so `cfc` prints the rule to add first;
- SSH on a port that was not found, because its service is enabled and nothing
  listens. Start the service first, and its port is proposed as above. When `sshd`
  listens on 127.0.0.1 only, for people who come in through `cloudflared` or a Tor
  service, nothing of it can close: accept that with `--accept-loss ssh-unknown`;
- a VPN (see [below](#vpn)), or a relay on this computer through which somebody is
  connected to SSH. Of the ports of a relay, those have to be open that another
  machine is connected to at that moment.

The app shows each of these with a button to accept it. In a terminal,
`--accept-loss ssh-22` does, with the name that was printed; `--yes` alone does
not accept it.

A service can open and close UDP ports between the list and the password. Only the
ports that were listed when you chose get a rule, also when the app has read the list
again since. When one of its other ports has changed, the switch is refused and asks
you to look at the list again.

A switch that fails says why and puts back what was there. The rules it had added
go too, unless the kernel or the next boot may filter after all: they can be the
only way in then, and the message says that they stay. When systemd cannot save
"off", on a read-only `/etc` for example, everything gets in from that moment on,
and the message says that the next boot may filter again.

A computer that runs with another `[nfqueue] queue_num` than 0 needs a local
copy of the inbound ruleset first; see [Changing the shipped
ruleset](troubleshooting.md#changing-the-shipped-ruleset).

## New installs and upgrades

On a computer that never had Colony Firewall Control, incoming connections are
filtered from the first start: one minute after the first boot has finished, or
at once on a computer that has been running for longer. SSH stays open when it
is in use, and so do `.local` names from the local network. Where a rule of yours
already lets somebody in to SSH, a script's for example, it stays open to the
addresses of that rule and to no others. Any other server on the computer stops
answering until you allow it. To keep incoming connections open, delete
`/var/lib/colony-firewall/new-install` before the first start.

The first start leaves them unfiltered in these cases, and does not try again:

- SSH is in use and its port was not found, for example because its service is
  enabled and does not run or listens on 127.0.0.1 only, or because a server of the
  kinds [listed above](#switching-it-on-and-off) was noticed;
- SSH is in use and the computer has a VPN, which may be the only way to SSH, or
  somebody is connected through a relay such as sslh;
- SSH is in use and your own rules let nobody in, such as one for the local network
  on a rented server;
- the computer had not finished starting after 5 minutes;
- the switch failed.

The app, `cfc inbound` and `cfc status` then say why, and the menu of the tray has
a line that opens the app there. To leave incoming connections open and end the
message, press "Switch off" in the tab or run `sudo cfc inbound off`. A reboot, a
crash or a power cut before the end is not one of these cases: the next start begins
again. When
`/var/lib/colony-firewall` already exists, after a reinstall for example, the
switch stays as it is and the message of the installation says so.

Where `xinetd` starts the SSH server, where it has another name, or behind a relay,
the first start can notice nothing while nobody is connected. It filters then, and
that way in is closed. On such a computer, delete the file named above before the
first start, and switch the filter on yourself with `--keep`.

In an image, or with a script that enables `colony-firewall-nft-inbound` before the
daemon has ever run, the first start finds the filter on. It then stores the rules
for SSH and `.local` names, once, and leaves the rest as it is. What stays closed all
the same, a VPN for example, is in the journal of `colony-firewalld`. When it could not
look for the port of SSH, it stores nothing, and the next start tries again.

An upgrade switches nothing on or off. Restart the app and the tray after it:
until then nobody is asked about incoming connections. A script that reads
`/var/lib/colony-firewall/rules.db` with `sqlite3` gets `database is locked` from 0.12
on, for as long as the daemon runs. Use `sudo cfc rules export` and
`sudo cfc log --json` there. The log gives the newest 50 records, up to 1000 with
`--limit 1000`, and `--offset` skips the ones you have. For a full copy, stop the
daemon first. If the filter was already on, what 0.11.1 let in still gets in, except above [the flood limits](#floods)
on a port that no rule opens by protocol and number, and three things open that
were closed before: DHCP answers, DNS and DHCP for virtual machines, and answers
to questions this computer asks the network. They are listed
[below](#what-is-open-without-a-rule).

## The question

The first time another machine connects to a program of yours that no rule is
about, the program's name, the address and the port appear in the prompt window,
in a notification or in the app, and the connection waits.

| Answer | What it does |
|---|---|
| Allow local network | stores a rule: machines of the local network can reach the program |
| Allow from anywhere | stores a rule: any address can, the internet included |
| Block | stores a rule that refuses everybody, and switches off the older rules about this program. A rule you wrote for one of its ports stays, and the answer names it |
| Not now | refuses without asking until the program restarts, and for 10 minutes at least (`[prompts] quiet_secs`, never less than a minute) |

A rule stored this way is about the program on all its ports, for your user, and
covers what the program runs: allowing `python3` allows every Python script you
start. Customize, in the app, narrows it to a port, an address or a time, or
allows this connection only.

When no lasting Allow can name the program (a file over 64 MiB outside the system
folders), the two Allow answers open the port instead, for any program that
listens there, and ask for an administrator password.

No key of the app lets another machine in, since the other machine chooses when
the card appears: `D` is "Not now", and `Shift+D` pressed twice blocks. In
`sudo cfc prompts` it takes two keys, `a` and then who may connect, and a terminal:
answers that come from a pipe are for outgoing connections only. In a
notification, a click on the bubble itself opens the app. A question nobody
answers ends in a refusal, whatever `timeout_action` says. It can come back
after a minute, then every 10 minutes.

There is one question about incoming connections at a time for each user. While
it is open, connections to your other programs are refused without a record;
most programs try again by themselves. Nobody is asked during a pause, and a
pause opens nothing. `cfc prompts --auto-allow` never answers these questions.

### What "local network" means

An address in a private network of the Wi-Fi or Ethernet card that the
connection came through. In a café, that is the network of the café. A VPN never
counts: not WireGuard, Tailscale, OpenVPN or ZeroTier. A virtual machine or a
container on this computer does count: "Allow local network" lets all of them in
too, and the card says so when one of them asks.

A rented server has a public address and usually no local network at all, or a
private address in a network of its own (`10.128.0.2/32`). A rule for the local
network lets nobody in there. The tab, `cfc status` and the tray count SSH that is
limited to it as SSH without a rule.

The address on a card is the one written in the packet, which the other machine
can forge.

After "Allow local network", a connection from elsewhere is refused without a
new question. The program then shows up among the blocked programs, where you
can open it to any address.

## Services and other programs nobody is asked about

A system service (a web server, Samba, a shared printer) belongs to the whole
computer, so you are not asked about it. The app lists it under Blocked programs
once another machine was refused, and so does `cfc blocked`:

```sh
cfc blocked
sudo cfc blocked allow 1f0a --from local      # or --from anywhere
```

The rule opens the port, whatever program listens there. In the app it takes an
administrator password.

Nobody is asked either about a port that several programs of yours share. Allow
and Block are about that port then, whatever program listens there, and the list
says so.

Nor is anybody asked about a program whose file is on a network drive or on FUSE,
an AppImage for example: to read such a file can take for ever, and the search for
all other programs with it. It is listed by its port as well.

A Block that is about a port is refused when a rule lets some machines reach that
port. All others are refused already, and the Block would shut those machines out
as well. Switch the rule off if that is what you want.

The list stays when the filtering is switched off. The app and `cfc blocked` then
say that nothing in it is refused at that moment. A Block stored meanwhile counts
once the filtering is on again.

UDP ports that the kernel hands out by itself (32768 to 60999 unless you changed
it) are not asked about either: they belong to calls and web pages. A server
that uses one on purpose, WireGuard on 51820 for instance, needs a rule:

```sh
sudo cfc rules add --name wireguard --direction in --protocol udp \
    --dst-port 51820 --src-net any
```

Sharing this computer's connection over Wi-Fi takes two rules, both about
`dnsmasq`: UDP port 67 gives the phone its address, and port 53 answers its name
lookups. The second shows up among the blocked programs after the first is
allowed.

## SSH

A lasting rule that names the protocol and the port, and nothing else but a
source, keeps SSH reachable even while the daemon is down. That is the kind that
is proposed, and the kind this command writes:

```sh
sudo cfc rules add --name ssh --direction in --protocol tcp --dst-port 22 --src-net any
```

It is written once. SSH that you enable later, or move to another port, has no
rule and nobody is asked about it. The tab, `cfc status` and the tray say
`sshd listens on port 2222 and no rule lets it in`, and so does the answer when you
remove or change the last rule that did.

While the filter is on, the answer to a change of the rules also names what it
closes: open SSH sessions that could not connect again, a VPN or a relay that SSH
is reached through, and all of IPv4 or IPv6 when a refusal such as
`--src-net 0.0.0.0/0` shuts it out. Nothing holds the change back. The port of some
VPNs is not known (see [below](#vpn)). While somebody is connected to SSH through one,
the answer says that it may be lost whenever a port other than that of SSH, or an
address, is closed. IPsec without an interface of its own is not noticed there.

Before you change the port of SSH on a computer you reach over the network:

1. Add the rule for the new port.
2. On Fedora, RHEL, Rocky or AlmaLinux, let `sshd` have the port. Without this
   `sshd` does not start again after step 3, and only open connections are left:

   ```sh
   sudo semanage port -a -t ssh_port_t -p tcp 2222    # package policycoreutils-python-utils
   ```

3. Change the port and restart `sshd`.
4. Open a second connection, on the new port, before you close the first one.

Do the same after `sudo cfc inbound on`. The connection you are in survives the
switch, so if the second one does not work, `sudo cfc inbound off` still does.
The [dead-man's
switch](troubleshooting.md#testing-over-ssh-without-locking-yourself-out) covers
the case where you lose both.

The unit checks SSH again each time it starts, at boot too. It refuses to start
only when somebody is connected over SSH and no lasting rule would let them in
again, or the rules do not open the VPN or the relay they came through. A session
on a port that `sshd` has left since counts as well: some port that it listens on
now has to let that address in. When it cannot read the rules, because the
configuration is broken or another program has locked the database, it loads the table
all the same and its journal says so: a unit that fails at boot would take the network
with it. `sudo cfc inbound on` refuses in that case, so prefer it to `systemctl start`.

Limiting SSH to the local network works, with three consequences. It does not
cover a VPN. A return to version 0.11.1 closes SSH. And where a VPN has some of the
addresses of that network (10.0.0.0/8 on the card and 10.8.0.0/24 behind WireGuard),
SSH closes for the network while the daemon is down, because the kernel cannot tell
the two apart. The tab and `cfc status` say so, also while the VPN is down: it can come
back. That ends when the computer is on another network.

## VPN

A VPN that carries your SSH connections has a port of its own. If nothing opens
that port, the VPN comes down some time after the switch and SSH goes with it,
although a rule opens port 22. `cfc inbound on` therefore stops when SSH is in
use and the computer has a VPN interface, whether or not somebody is connected.
It also stops for ocserv, accel-ppp, pptpd, xl2tpd and the SoftEther server,
which have no interface until a client connects.

On a WireGuard server, open its port first with the command above, and the warning
goes away. Its rule has to let any address in, and SSH has to be open to any address
or to a network behind this VPN: its own, or one that a route leads there for. Nobody
behind a VPN is on the local network. Lists of bogus networks contain 10.0.0.0/8, which
covers a VPN on 10.8.0.0/24. A refusal of that network on port 22 shuts the VPN out of
SSH, and it wins over a rule that lets 10.8.0.0/24 in: leave it out of such a list. In
the app, port 51820 stands at the end of the list, among the UDP ports that may be
temporary.
`sudo wg show wg0 listen-port` prints the one of `wg0`. Another UDP port that the
kernel holds, such as 8472 or 4789 of VXLAN, does not have to be open for WireGuard.
The servers just named need a rule for each port they listen on, which `cfc inbound`
lists.

The port of another VPN, such as Tailscale or OpenVPN on a `tun` interface, cannot
be found out, and the clients of a PPTP server send GRE, which has no port: there
the warning stays whatever your rules open. Accept the loss in that case, and on a
computer where the VPN is not how you reach SSH: with its button in the app, or
`--accept-loss tunnel-tailscale0`. If you do reach SSH through such a VPN, open its
port all the same before you switch.

The warning stays for IPsec too. Its keys travel over UDP 500 and 4500. With NAT
between the two ends the traffic goes over 4500 as well, and rules for both ports
are enough. Without NAT it is ESP, which has no port. Rules for the two ports then
let the tunnel come up and carry nothing. A rule for the address of the other end
and nothing else lets ESP in, and with it everything that computer sends:

```sh
sudo cfc rules add --name office --direction in --src-net 203.0.113.9/32
```

An open session survives the switch. It is lost when the VPN is silent for two
minutes, or when the other machine changes address or port.

Three kinds of VPN are not recognised: a GRE tunnel without a fixed remote
address, an interface that is a member of a bridge (except that of OpenVPN on port
1194), and a server that makes an interface for each client and is not named above.

## Virtual machines and containers

The guests of libvirt, LXC, LXD, Incus and Waydroid get DNS and DHCP from this
computer without a rule, and those of Podman get DNS. Anything else they open
towards this computer is an incoming connection from the local network.

Ports published by Docker, or by Podman run as root, are not filtered: they do
not pass through the chain this firewall uses. The list shows a port of Docker as
"not filtered", under `docker-proxy`, and offers no choice for it. Publish such
ports on `127.0.0.1` when other machines should not reach them. On a network where
Docker does not use IPv6, connections over IPv6 end at `docker-proxy` instead. Those
are filtered, and need a rule for the port.

Containers run without root are filtered. They appear as `rootlessport` or `pasta`,
and one rule covers the ports of all of them.

## Ping

Ping is refused while incoming connections are filtered, and nothing asks or
lists it: it has neither a port nor a program. A rule allows it:

```sh
sudo cfc rules add --name ping --direction in --protocol icmp --src-net local
```

Every other protocol without ports is refused the same way, among them OSPF, VRRP,
GRE and ESP. Nothing warns you before the switch, nor at the first start of a new
install. A server that learns its default route by OSPF loses its neighbour once the
dead interval is over, 40 seconds by default, then the route and every connection
that uses it. `--protocol` does not know these protocols. A rule about the network
alone lets them in, and opens every port to that network as well:

```sh
sudo cfc rules add --name routers --direction in --src-net 192.0.2.0/24
```

## Another firewall on the same computer

firewalld, ufw or an nftables file of your own can refuse a connection that
Colony Firewall Control has let in: each of them decides for itself, and the
connection has to pass all. The tab, `cfc inbound` and the confirmation of an
Allow name the other firewall when they find one. Open the same port there, for
instance with `sudo firewall-cmd --permanent --add-port=8096/tcp` and
`sudo firewall-cmd --reload`, or switch it off.

An iptables-legacy ruleset and one that refuses before routing are not found.
With firewalld's default zone set to `trusted`, the notice appears although
firewalld refuses nothing.

## What is open without a rule

No rule closes these, not even a Block:

- the answers to what this computer asks the network by multicast, such as
  finding a printer or a screen: 6 seconds, from private addresses, on the port
  that asked. A device that has answered can go on for 30 seconds;
- DHCP answers, which give this computer its address;
- DNS and DHCP for the guests listed above;
- IPv6 neighbour discovery and multicast membership, which the network itself
  needs.

## While the daemon is down

A port stays open when a lasting rule names its protocol and its number, and
nothing else but a source: the kernel lets the connection in, and nothing records
it. This holds after a boot too, when the
daemon does not start, because the unit loads the ports the daemon has saved in
`/var/lib/colony-firewall/inbound-open.nft`. Everything else is refused, the
programs you have allowed by name included. To close such a port, switch the
rule off; stopping the daemon does not. When the disk is too full to save the
ports again, a change that closes one of them is refused, and nothing changes.

These rules do not keep their port open while the daemon is down:

- one without a protocol (`--protocol tcp`);
- one that names a program, a user or a source port;
- one with a time limit, or until the next restart;
- one for a UDP port that is limited to the local network;
- one that is limited to the local network, for the part of it that a VPN has
  addresses of;
- one for a port that a refusal could be about too. A Block on a program of
  yours does this to the ports from 1024 up that no program of root holds, and a
  rule that refuses a program of root does it to every port. The tab and
  `cfc status` say so when the port is that of SSH.

A daemon that hangs closes these ports too, until systemd restarts it after 90
seconds at most.

When `/var/lib/colony-firewall` does not exist at a boot, because `/var/lib` is on a
disk that is missing and that the boot goes on without (`nofail`), nobody knows which
ports have to stay open and the daemon does not start. Incoming connections are then
**not filtered** at that boot, so that SSH is not closed. The journal of
`colony-firewall-nft-inbound` says so. Filtering is back at the next boot with the
disk, or after `sudo cfc inbound on` once the disk is mounted and the daemon runs.

A login over SSH can take two minutes then, with or without Colony Firewall Control:
`systemd-logind` keeps its own state under `/var/lib` and does not start, and
`pam_systemd` waits 120 seconds for it (seen with systemd 262).

## Floods

The kernel drops connections to ports where nothing listens and does not pass
them on: they raise no question and have no line in the log, only a count. For
the others it passes on 1,000 new connections a second from one address (one /64
network in IPv6), 5,000 to one port and 10,000 in all. Above that, a port that a
rule opens by its protocol and number still gets its connections, without a
record of who connected. Any other port is closed to everybody while the flood
lasts. `cfc status` shows how many packets were dropped, and how many were let
in without a record.

## Going back to 0.11.1

0.11.1 ignores a rule about incoming connections that names a program or a user,
and one with `local` in place of a network. What they allowed is closed, SSH
limited to the local network included. What they blocked is no longer blocked: a
program you had blocked is reachable again where another rule opens its port, so
switch that rule off before you go back. The rules stay in the database and
count again after the next upgrade.

If the filter is on, reload it once after the older version is installed:
`sudo systemctl reload colony-firewall-nft-inbound`.

What this filter does not protect against is in
[hardening](hardening.md#incoming-connections).
