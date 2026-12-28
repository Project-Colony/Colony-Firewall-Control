//! The list of what other machines can reach, and the machine the tests see.

use super::super::list_inbound::{Lists, Row};
use super::*;
use crate::reachable::tests::{listener, rule, seen, session};
use crate::reachable::{Kind, Listener, Machine, Port, Reachable, Tunnel};
use crate::ssh_ports::SshPorts;
use cfc_core::{Action, Protocol, Rule, SrcNet};
use cfc_proto::v1 as pb;
use cfc_proto::v1::InboundFrom::{Anywhere, LocalNetwork, Unspecified};
use Protocol::{Tcp, Udp};

/// A machine as the tests want it, which counts how often it was read.
#[derive(Clone, Default)]
pub(super) struct Stub(pub(super) Arc<Mutex<StubState>>);

#[derive(Default)]
pub(super) struct StubState {
    pub(super) seen: Option<Reachable>,
    pub(super) fails: bool,
    readings: usize,
    /// The next reading waits until the other end is dropped.
    pub(super) hold: Option<std::sync::mpsc::Receiver<()>>,
}

impl Machine for Stub {
    fn reachable(&self, _: u32) -> Reachable {
        let (found, hold) = {
            let mut state = self.0.lock();
            state.readings += 1;
            if state.fails {
                return Reachable::nothing("it takes too long".into());
            }
            (state.seen.clone(), state.hold.take())
        };
        if let Some(hold) = hold {
            let _ = hold.recv();
        }
        found.unwrap_or_else(|| seen(Vec::new()))
    }

    fn listeners(&self, _: u32) -> std::io::Result<Vec<Listener>> {
        let hold = self.0.lock().hold.take();
        if let Some(hold) = hold {
            let _ = hold.recv();
        }
        let state = self.0.lock();
        if state.fails {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        let found = state.seen.as_ref().map(|seen| seen.listeners.clone());
        Ok(found.unwrap_or_default())
    }

    fn ssh(&self) -> std::io::Result<SshPorts> {
        let state = self.0.lock();
        if state.fails {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        let found = state.seen.as_ref().map(|seen| seen.ssh.clone());
        Ok(found.unwrap_or_default())
    }
}

/// Makes `svc` see `reachable`.
pub(super) fn on_machine(svc: &mut FirewallService, reachable: Reachable) -> Stub {
    let stub = Stub::default();
    stub.0.lock().seen = Some(reachable);
    svc.inbound = Lists::new(Arc::new(stub.clone()));
    stub
}

/// It dies while it looks.
pub(super) struct Broken;
impl Machine for Broken {
    fn reachable(&self, _: u32) -> Reachable {
        panic!("on purpose")
    }
    fn listeners(&self, _: u32) -> std::io::Result<Vec<Listener>> {
        panic!("on purpose")
    }
    fn ssh(&self) -> std::io::Result<SshPorts> {
        panic!("on purpose")
    }
}

const LAN: &str = "192.168.1.20";
const STRANGER: &str = "203.0.113.9";

/// Puts a rule where an earlier answer or an administrator would have.
pub(super) fn has(svc: &FirewallService, rule: &Rule) {
    svc.store.upsert(rule).unwrap();
    svc.engine.upsert_rule(rule.clone());
}

async fn list(svc: &FirewallService, who: PeerId) -> ListInboundResponse {
    let listed = svc.list_inbound(request(ListInboundRequest {}, who)).await;
    listed.unwrap().into_inner()
}

const READER: PeerId = PeerId {
    uid: 1000,
    gid: GROUP_GID,
    pid: Some(5),
    starttime: None,
    sock_ino: None,
};
const OTHER: PeerId = PeerId {
    uid: 1001,
    ..READER
};

/// A desktop: two people, sshd, samba, names and a VPN.
fn desktop() -> Reachable {
    let with = |mut listener: Listener, service: Option<&str>| {
        listener.programs[0].service = service.map(str::to_string);
        listener.programs[0].package = Some("package 1-1".into());
        listener
    };
    let program = |uid, exe, ports: &[Port]| listener(Kind::Programs, uid, exe, ports);
    let mut seen = seen(vec![
        with(
            program(0, "/usr/bin/sshd", &[(Tcp, 22)]),
            Some("sshd.service"),
        ),
        with(
            program(0, "/usr/bin/smbd", &[(Tcp, 445), (Tcp, 139)]),
            Some("smb.service"),
        ),
        program(978, "/usr/bin/avahi", &[(Udp, 5353)]),
        program(1000, "/home/a/server", &[(Tcp, 8000), (Udp, 40_000)]),
        program(1001, "/home/b/secret", &[(Tcp, 8001), (Tcp, 8002)]),
        listener(Kind::Unknown, 1001, "", &[(Tcp, 8003)]),
        listener(Kind::Kernel, 0, "", &[(Udp, 51820)]),
    ]);
    seen.sessions = vec![
        session(LAN, 8000, 3),
        session(STRANGER, 22, 0),
        session(LAN, 8001, 4),
    ];
    seen.tunnels = vec![Tunnel {
        name: "wg0".into(),
        ports: vec![(Udp, 51820)],
        ..Tunnel::default()
    }];
    seen
}

/// The entry with this port.
fn on(listed: &ListInboundResponse, port: u32) -> pb::InboundListener {
    let has = |l: &&pb::InboundListener| l.ports.iter().any(|p| p.port == port);
    let mut found = listed.listeners.iter().filter(has);
    let one = found.next().expect("listed").clone();
    assert!(found.next().is_none(), "one entry for {port}");
    one
}

#[tokio::test]
async fn a_person_is_told_the_ports_of_others_and_nothing_else() {
    use pb::ListenerOwner::{None as Nobody, OtherUser, Self_, System};
    let mut svc = service(true);
    on_machine(&mut svc, desktop());
    let mine = list(&svc, READER).await;
    assert_eq!(mine.listeners.len(), 8, "{:#?}", mine.listeners);

    let own = on(&mine, 8000);
    assert_eq!(own.owner(), Self_);
    let process = own.process.as_ref().unwrap();
    assert_eq!((process.exe.as_str(), process.pid), ("/home/a/server", 77));
    assert_eq!(process.cmdline, ["/home/a/server", "--secret"]);
    let temporary: Vec<_> = own.ports.iter().map(|p| p.maybe_temporary).collect();
    assert_eq!(temporary, [false, true]);

    let samba = on(&mine, 445);
    assert_eq!((samba.owner(), samba.ports.len()), (System, 2));
    let shown = pb::ProcessInfo {
        exe: "/usr/bin/smbd".into(),
        uid: Some(0),
        service: "smb.service".into(),
        package: "package 1-1".into(),
        ..Default::default()
    };
    assert_eq!(samba.process, Some(shown));

    // An entry for each port: that two of them are one program is theirs to
    // know, and so is that one has no program. "Unknown" would tell the reader
    // that the search failed.
    let hidden = pb::ProcessInfo {
        uid: Some(1001),
        ..Default::default()
    };
    for port in [8001, 8002, 8003] {
        let theirs = on(&mine, port);
        assert_eq!(theirs.owner(), OtherUser);
        assert_eq!(theirs.process.as_ref(), Some(&hidden));
        assert_eq!(theirs.ports.len(), 1);
        assert!(theirs.by_port);
    }
    assert_eq!(on(&mine, 51820).owner(), Nobody);

    let theirs = list(&svc, OTHER).await;
    let same_port = on(&theirs, 8001);
    assert_eq!((same_port.owner(), same_port.ports.len()), (Self_, 2));
    assert!(!format!("{mine:?}").contains("/home/b/secret"));
    assert!(!format!("{theirs:?}").contains("/home/a/server"));

    let root = list(&svc, ROOT).await;
    assert_eq!(root.listeners.len(), 7);
    let secret = on(&root, 8001);
    assert_eq!(secret.owner(), OtherUser);
    assert_eq!(secret.process.unwrap().exe, "/home/b/secret");

    // The sessions of everybody: `/proc/net/tcp` shows them too.
    let sessions: Vec<_> = mine
        .sessions
        .iter()
        .map(|s| (s.peer_ip.as_str(), s.port, s.peer_is_local, &s.listener_id))
        .collect();
    assert_eq!(
        sessions,
        [
            (STRANGER, 22, false, &on(&mine, 22).id),
            (LAN, 8000, true, &on(&mine, 8000).id),
            (LAN, 8001, true, &on(&mine, 8001).id)
        ]
    );
    assert!(!mine.incomplete);
}

#[tokio::test]
async fn an_entry_says_how_it_can_be_kept_open_and_for_whom() {
    let mut svc = service(true);
    on_machine(&mut svc, desktop());
    let suggestions = |listed: &ListInboundResponse| {
        let mut found: Vec<_> = listed
            .listeners
            .iter()
            .filter(|l| l.suggested() != Unspecified)
            .map(|l| (l.ports[0].port, l.suggested(), l.by_port))
            .collect();
        found.sort_unstable_by_key(|(port, ..)| *port);
        found
    };
    let before = list(&svc, READER).await;
    let expected = [(22, Anywhere, true), (5353, LocalNetwork, true)];
    assert_eq!(suggestions(&before), expected);
    let allowed = |listed: &ListInboundResponse, port| on(listed, port).allowed_from();
    for port in [22, 445, 5353, 8000, 8001, 51820] {
        assert_eq!(allowed(&before, port), Unspecified);
    }
    // One rule about the program is enough only for a program of a person,
    // whose file an Allow can name. This one has no digest.
    assert!(on(&before, 445).by_port && on(&before, 8000).by_port);
    let mut machine = desktop();
    machine.listeners[3].programs[0].sha256 = Some("ab".repeat(32));
    machine.listeners[4].programs[0].sha256 = Some("ab".repeat(32));
    on_machine(&mut svc, machine);
    assert!(!on(&list(&svc, READER).await, 8000).by_port);
    assert!(on(&list(&svc, READER).await, 8001).by_port);
    assert!(
        !on(&list(&svc, ROOT).await, 8001).by_port,
        "root can name it"
    );

    let to_port = |protocol, port, src| {
        rule(Action::Allow, |scope| {
            scope.protocol = Some(protocol);
            scope.dst_port = Some(port);
            scope.src_net = src;
        })
    };
    has(&svc, &to_port(Tcp, 22, None));
    has(&svc, &to_port(Tcp, 445, Some(SrcNet::Local)));
    has(&svc, &to_port(Tcp, 8001, Some(SrcNet::Local)));
    has(
        &svc,
        &rule(Action::Allow, |scope| {
            scope.exe_path = Some("/home/a/server".into());
            scope.exe_sha256 = Some("ab".repeat(32));
            scope.uid = Some(1000);
            scope.src_net = Some(SrcNet::Any);
        }),
    );
    let after = list(&svc, READER).await;
    assert_eq!(allowed(&after, 22), Anywhere);
    assert_eq!(allowed(&after, 445), Unspecified, "139 is closed");
    assert_eq!(allowed(&after, 8000), Anywhere);
    assert_eq!(allowed(&after, 8001), LocalNetwork);
    assert_eq!(allowed(&after, 8002), Unspecified);
}

#[tokio::test]
async fn the_list_says_what_would_be_lost_with_what_it_proposes() {
    let mut svc = service(true);
    on_machine(&mut svc, desktop());
    let losses = list(&svc, READER).await.losses;
    // SSH is proposed for everyone, so nobody connected to it is lost. No rule
    // opens the port of the VPN.
    let tunnel = pb::InboundLoss {
        id: "tunnel-wg0".into(),
        kind: pb::InboundLossKind::Tunnel as i32,
        port: 0,
        interface: "wg0".into(),
        sessions: 0,
    };
    assert_eq!(losses, [tunnel]);
    let banned = rule(Action::Deny, |scope| {
        scope.protocol = Some(Tcp);
        scope.dst_port = Some(22);
        scope.src_net = Some("203.0.113.0/24".parse().unwrap());
    });
    has(&svc, &banned);
    let losses = list(&svc, READER).await.losses;
    let ids: Vec<_> = losses.iter().map(|l| (l.id.as_str(), l.port)).collect();
    assert_eq!(ids, [("ssh-22", 22), ("tunnel-wg0", 0)]);

    // SSH from anywhere was assumed beside a rule for an office, where nobody
    // proposes it: `cfc inbound` named no loss, and the switch refused for two.
    // The same for a rule that needs the daemon.
    let of_office = |port: Option<u16>, exe: Option<&str>| {
        rule(Action::Allow, |scope| {
            scope.protocol = port.map(|_| Tcp);
            scope.dst_port = port;
            scope.exe_path = exe.map(Into::into);
            scope.uid = exe.map(|_| 0);
            scope.src_net = Some("198.51.100.0/24".parse().unwrap());
        })
    };
    let wireguard = rule(Action::Allow, |scope| {
        scope.protocol = Some(Udp);
        scope.dst_port = Some(51820);
    });
    let by_name = of_office(None, Some("/usr/bin/sshd"));
    for (office, lost) in [(of_office(Some(22), None), 1), (by_name, 2)] {
        let mut svc = service(true);
        let mut seen = desktop();
        seen.tunnels[0].networks = vec!["10.8.0.0/24".parse().unwrap()];
        seen.sessions.push(session("198.51.100.7", 22, 0));
        on_machine(&mut svc, seen);
        has(&svc, &office);
        has(&svc, &wireguard);
        let losses = list(&svc, READER).await.losses;
        let ids: Vec<_> = losses.iter().map(|l| (&*l.id, l.sessions)).collect();
        assert_eq!(ids, [("ssh-22", lost), ("tunnel-wg0", 0)], "{office:?}");
    }
}

#[tokio::test]
async fn an_id_stands_for_the_program_and_its_lasting_ports() {
    let id_of = |svc: &FirewallService, machine: Reachable, port| {
        let mut svc = svc.clone();
        svc.inbound.machine = Arc::new({
            let stub = Stub::default();
            stub.0.lock().seen = Some(machine);
            stub
        });
        // A reading of its own, with the same secret.
        let lists = svc.inbound.clone();
        let rows = lists.rows(Viewer::Uid(1000), &cfc_core::RuleSet::default(), &{
            svc.inbound.machine.reachable(0)
        });
        let has = |row: &&Row| row.entry.ports.iter().any(|p| p.port == port);
        rows.iter().find(has).expect("listed").entry.id.clone()
    };
    let svc = service(true);
    let changed = |change: fn(&mut Listener)| {
        let mut machine = desktop();
        machine.listeners[3].programs[0].sha256 = Some("cd".repeat(32));
        change(&mut machine.listeners[3]);
        machine
    };
    let id = id_of(&svc, changed(|_| {}), 8000);
    assert_eq!(id.len(), 32);
    assert_eq!(id_of(&svc, changed(|_| {}), 8000), id);
    // Ports that come and go, another process, a program that was built again.
    let same = [
        changed(|l| l.ports = vec![(Tcp, 8000)]),
        changed(|l| l.ports = vec![(Udp, 40_001), (Tcp, 8000), (Udp, 50_000)]),
        changed(|l| {
            l.programs[0].pid = 78;
            l.programs[0].sha256 = Some("ab".repeat(32));
        }),
    ];
    for machine in same {
        assert_eq!(id_of(&svc, machine, 8000), id);
    }
    let other = [
        // Then no rule can name it, and keeping it opens its ports.
        changed(|l| l.programs[0].sha256 = None),
        changed(|l| l.programs[0].exe = "/home/a/other".into()),
        changed(|l| l.ports = vec![(Udp, 8000)]),
        changed(|l| l.ports = vec![(Tcp, 8000), (Tcp, 8005)]),
        changed(|l| {
            l.uid = 1001;
            l.programs[0].uid = Some(1001);
        }),
    ];
    for machine in other {
        assert_ne!(id_of(&svc, machine, 8000), id);
    }
    assert_ne!(
        id_of(&service(true), desktop(), 8000),
        id,
        "drawn at each start"
    );
}

/// One user with 60,000 sockets must not make the answer too large for
/// everybody else's client.
#[tokio::test]
async fn a_user_with_many_ports_has_few_entries() {
    let mut machine = seen(vec![]);
    for port in 1000..1064 {
        let hidden = listener(Kind::Unknown, 1001, "", &[(Tcp, port)]);
        machine.listeners.push(hidden);
    }
    for port in 40_000..40_100 {
        let hidden = listener(Kind::Unknown, 1001, "", &[(Udp, port)]);
        machine.listeners.push(hidden);
    }
    let mut svc = service(true);
    on_machine(&mut svc, machine.clone());
    let listed = list(&svc, READER).await.listeners;
    assert_eq!(
        listed.len(),
        65,
        "one for each port, one for all temporary ones"
    );
    let program = listener(Kind::Programs, 1001, "/home/b/x", &[(Tcp, 2000)]);
    machine.listeners.push(program);
    machine.sessions = (0..2000)
        .map(|n| session(LAN, 1000, if n == 1999 { 0 } else { 1 }))
        .collect();
    machine.sessions[1999].port = 22;
    on_machine(&mut svc, machine);
    let listed = list(&svc, READER).await;
    let sizes: Vec<_> = listed.listeners.iter().map(|l| l.ports.len()).collect();
    assert_eq!(sizes, [65, 100]);
    assert_eq!(listed.sessions.len(), 500);
    assert_eq!(listed.sessions[0].port, 22, "SSH first");
}

/// Something is proposed for the port of `.local` names, and for that of SSH.
/// A crowd of ports of the same user must not be opened with it.
#[tokio::test]
async fn what_is_proposed_for_one_port_is_not_said_of_a_crowd() {
    for (uid, port, from) in [(1001, (Udp, 5353), LocalNetwork), (0, (Tcp, 22), Anywhere)] {
        let mut machine = seen(vec![listener(Kind::Unknown, uid, "", &[port])]);
        for other in 2000..2070 {
            let crowd = listener(Kind::Unknown, uid, "", &[(port.0, other)]);
            machine.listeners.push(crowd);
        }
        // A range that begins below 5353, as on many servers.
        for temporary in [32768..=60999, 5000..=60999] {
            machine.temporary = temporary;
            let mut svc = service(true);
            on_machine(&mut svc, machine.clone());
            let listed = list(&svc, READER).await;
            let proposed = on(&listed, port.1.into());
            assert_eq!((proposed.ports.len(), proposed.suggested()), (1, from));
            assert!(!proposed.ports[0].maybe_temporary);
            let crowd = on(&listed, 2000);
            assert_eq!((crowd.ports.len(), crowd.suggested()), (70, Unspecified));
            assert_ne!(crowd.id, proposed.id);
        }
    }
}

#[tokio::test]
async fn a_machine_that_was_not_read_in_full_says_so() {
    let mut svc = service(true);
    let nothing = Reachable::nothing("no sock_diag".into());
    on_machine(&mut svc, nothing);
    let listed = list(&svc, READER).await;
    assert!(listed.incomplete && listed.listeners.is_empty());

    svc.inbound = Lists::new(Arc::new(Broken));
    assert!(list(&svc, READER).await.incomplete);
}

#[tokio::test(start_paused = true)]
async fn one_reading_serves_everybody_for_two_seconds() {
    let mut svc = service(true);
    let machine = on_machine(&mut svc, desktop());
    let readings = || machine.0.lock().readings;
    list(&svc, READER).await;
    list(&svc, OTHER).await;
    list(&svc, ROOT).await;
    assert_eq!(readings(), 1);
    tokio::time::advance(std::time::Duration::from_millis(1900)).await;
    list(&svc, READER).await;
    assert_eq!(readings(), 1);
    tokio::time::advance(std::time::Duration::from_millis(200)).await;
    list(&svc, READER).await;
    assert_eq!(readings(), 2);
}

#[tokio::test]
async fn a_uid_has_one_call_at_a_time_even_when_it_hangs_up() {
    let mut svc = service(true);
    let machine = on_machine(&mut svc, desktop());
    let (release, held) = std::sync::mpsc::channel::<()>();
    machine.0.lock().hold = Some(held);
    let ask = |who| {
        let svc = svc.clone();
        async move { svc.list_inbound(request(ListInboundRequest {}, who)).await }
    };
    let first = tokio::spawn(ask(READER));
    while machine.0.lock().readings == 0 {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    first.abort();
    let _ = first.await;
    let again = tokio::time::timeout(std::time::Duration::from_secs(10), ask(READER));
    let status = again.await.expect("refused at once").unwrap_err();
    assert_eq!(status.code(), tonic::Code::ResourceExhausted);
    // Others wait for the same reading.
    let (other, root) = (tokio::spawn(ask(OTHER)), tokio::spawn(ask(ROOT)));
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert!(!other.is_finished() && !root.is_finished());
    drop(release);
    other.await.unwrap().unwrap();
    root.await.unwrap().unwrap();
    assert_eq!(machine.0.lock().readings, 1);
    // The turn comes back once the abandoned call is through.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while ask(READER).await.is_err() {
        assert!(std::time::Instant::now() < deadline, "the turn was lost");
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
}
