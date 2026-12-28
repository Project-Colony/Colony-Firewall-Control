//! The first start on a computer that outlives its daemons: each step can
//! fail, and each can be the last one of a daemon or of the power.

use super::*;
use crate::inbound::switch::tests::{
    all_breaks, computer, ssh, web, Break, Computer, Fate, Fault, Files, Outside, World, KEPT,
};
use crate::inbound::testing::allow_port;
use crate::inbound::writer::tests::{daemon, Bench, Loaded, NEVER, Q};
use crate::inbound::Transport::{Tcp, Udp};
use crate::nfqueue::InboundSide;
use crate::reachable::tests::seen;
use crate::reachable::{Listener, Machine, Tunnel};
use std::collections::BTreeMap;
use std::sync::mpsc;

/// Long after the end of the boot, which was at 3 s.
const LONG_UP: Duration = Duration::from_secs(3600);

/// What stays when the daemon is gone.
#[derive(Debug, Clone, PartialEq)]
struct Left {
    rules: Vec<Rule>,
    loaded: Loaded,
    enabled: bool,
    /// The same after a power cut.
    enabled_on_disk: bool,
    files: BTreeMap<String, String>,
}

impl Left {
    /// By a package that has just been installed.
    fn new() -> Self {
        Self {
            rules: Vec::new(),
            loaded: Loaded::Missing,
            enabled: false,
            enabled_on_disk: false,
            files: BTreeMap::from([(MARKER.into(), String::new())]),
        }
    }

    fn has(&self, name: &str) -> bool {
        self.files.contains_key(name)
    }

    fn names(&self) -> Vec<&str> {
        let mut names: Vec<_> = self.rules.iter().map(|rule| &*rule.name).collect();
        names.sort_unstable();
        names
    }
}

/// [`Computer`], where looking is a step as well.
struct Watched(Computer, Fate);

impl Machine for Watched {
    fn reachable(&self, uid: u32) -> Reachable {
        match self.1.step("look at the computer") {
            Ok(()) => self.0.reachable(uid),
            Err(e) => Reachable::nothing(e.to_string()),
        }
    }
    fn listeners(&self, _: u32) -> io::Result<Vec<Listener>> {
        panic!("not needed")
    }
    fn ssh(&self) -> io::Result<SshPorts> {
        panic!("not needed")
    }
}

/// One run of the daemon.
struct Life {
    world: World,
    files: Files,
    fate: Fate,
}

impl Drop for Life {
    fn drop(&mut self) {
        self.fate.bury();
    }
}

impl Life {
    async fn new(left: &Left, seen: Reachable, fate: Fate) -> Self {
        Self::up_for(LONG_UP, left, seen, fate).await
    }

    async fn up_for(uptime: Duration, left: &Left, seen: Reachable, fate: Fate) -> Self {
        let life = Self::before_the_queues(uptime, left, seen, fate).await;
        life.world.switch.queues_are_open(InboundSide::for_test());
        life
    }

    async fn before_the_queues(uptime: Duration, left: &Left, seen: Reachable, fate: Fate) -> Self {
        let (policy, engine, store) = daemon(&left.rules);
        let router = PromptRouter::new(policy, crate::stats::Stats::new(), mpsc::channel().0);
        let bench = Bench::over(&engine, &store, left.loaded.clone(), NEVER);
        bench.writer().queue_bound();
        bench.writer().write().await.unwrap();
        let machine = Arc::new(Watched(
            Computer(parking_lot::Mutex::new(seen)),
            fate.clone(),
        ));
        let files = Files::with(left.files.clone(), &fate);
        let outside = Outside::new(&files, uptime);
        let filters = left.enabled;
        let world = World::around(bench, &engine, &store, router, machine, filters, outside);
        world.unit.lock().enabled_on_disk = left.enabled_on_disk;
        Self { world, files, fate }
    }

    /// Runs the first start to its end, or to the end of the daemon.
    async fn run(&self) {
        tokio::select! {
            () = self.world.switch.use_the_marker() => {}
            () = self.fate.death() => {}
        }
    }

    fn after_a_crash(&self) -> Left {
        let unit = self.world.unit.lock();
        Left {
            rules: self.world.engine().snapshot().rules,
            loaded: self.world.loaded(),
            enabled: unit.enabled,
            enabled_on_disk: unit.enabled_on_disk,
            files: self.files.now.lock().clone(),
        }
    }

    /// The unit has loaded its file at the next boot, or has not.
    fn after_a_power_cut(&self) -> Left {
        let enabled = self.world.unit.lock().enabled_on_disk;
        Left {
            loaded: match enabled {
                true => Loaded::Shipped(Q),
                false => Loaded::Missing,
            },
            enabled,
            files: self.files.on_disk.lock().clone(),
            ..self.after_a_crash()
        }
    }

    /// Nothing but to ask.
    fn did_nothing(&self) -> bool {
        self.world.unit.lock().did().is_empty()
    }

    fn reason(&self) -> Option<OffReason> {
        self.world.switch.off_reason()
    }
}

fn with_tunnels(names: &[&str]) -> Reachable {
    let tunnel = |name: &&str| Tunnel {
        name: name.to_string(),
        ports: vec![(cfc_core::Protocol::Udp, 51820)],
        ..Tunnel::default()
    };
    Reachable {
        tunnels: names.iter().map(tunnel).collect(),
        // A server that nobody is connected to at this second.
        sessions: Vec::new(),
        ..computer()
    }
}

/// The names of the stored rules, and whom they let in.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_computer_filters_and_lets_ssh_and_names_in() {
    let life = Life::new(&Left::new(), computer(), Fate::default()).await;
    life.run().await;
    assert!(life.world.is_on());
    let mut rules = life.world.engine().snapshot().rules;
    rules.sort_by(|a, b| a.name.cmp(&b.name));
    let scopes: Vec<_> = rules.into_iter().map(|r| (r.name, r.scope)).collect();
    let expected = [
        (
            KEPT[0].to_string(),
            allow_port(Udp, 5353, Some("local")).scope,
        ),
        (KEPT[1].to_string(), allow_port(Tcp, 22, None).scope),
    ];
    assert_eq!(scopes, expected);
    let left = life.after_a_power_cut();
    assert!(left.enabled && left.files.is_empty(), "{left:?}");
    assert_eq!(life.reason(), None);

    // The next start finds no marker, whatever the user has done since.
    let next = Left {
        rules: Vec::new(),
        enabled: false,
        enabled_on_disk: false,
        loaded: Loaded::Missing,
        ..left
    };
    let life = Life::new(&next, computer(), Fate::default()).await;
    life.run().await;
    assert!(life.did_nothing() && life.world.is_off());
    assert!(life.world.rules().is_empty() && life.fate.steps().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn every_port_of_ssh_gets_a_rule_and_no_ssh_none() {
    let mut two = computer();
    two.ssh.ports = [22, 2222].into();
    // A desktop with a VPN: nobody reaches it over SSH.
    let mut desktop = with_tunnels(&["tailscale0"]);
    desktop.ssh.ports.clear();
    let both = ["inbound-mdns", "inbound-ssh-22", "inbound-ssh-2222"];
    for (seen, expected) in [(two, &both[..]), (desktop, &both[..1])] {
        let life = Life::new(&Left::new(), seen, Fate::default()).await;
        life.run().await;
        assert!(life.world.is_on());
        assert_eq!(life.world.rules(), expected);
    }
}

/// An image with the package and the unit enabled in it. Nobody is connected,
/// so the table loads, and SSH was closed at this boot and at every later one.
#[tokio::test(flavor = "multi_thread")]
async fn a_unit_enabled_before_the_first_start_gets_the_rules_too() {
    let image = || Left {
        loaded: Loaded::Shipped(Q),
        enabled: true,
        enabled_on_disk: true,
        ..Left::new()
    };
    let nobody = |change: fn(&mut Reachable)| {
        let mut seen = computer();
        seen.sessions.clear();
        change(&mut seen);
        seen
    };
    let own = || Rule {
        name: "ours".into(),
        ..allow_port(Tcp, 22, Some("203.0.113.0/24"))
    };
    let with_vpn = |seen: &mut Reachable| seen.tunnels = with_tunnels(&["wg0"]).tunnels;
    let hidden = |seen: &mut Reachable| {
        seen.ssh.ports.clear();
        seen.ssh.unknown = true;
    };
    let named = |seen: &mut Reachable| seen.ssh.ports = [22, 2222].into();
    let until_restart = Rule {
        duration: cfc_core::Duration::UntilRestart,
        name: "for now".into(),
        ..ssh()
    };
    let cases: [(Vec<Rule>, Reachable, &[&str]); 6] = [
        (vec![], nobody(|_| {}), &KEPT),
        (vec![], nobody(with_vpn), &KEPT),
        (vec![], nobody(hidden), &KEPT[..1]),
        (
            vec![until_restart],
            nobody(|_| {}),
            &["for now", KEPT[0], KEPT[1]],
        ),
        // The one that is there stays all there is.
        (vec![own()], nobody(|_| {}), &[KEPT[0], "ours"]),
        // Written off by hand, which says nothing about the other port.
        (
            vec![Rule {
                enabled: false,
                ..ssh()
            }],
            nobody(named),
            &[KEPT[0], KEPT[1], "inbound-ssh-2222"],
        ),
    ];
    for (rules, seen, expected) in cases {
        // To everyone, by the rule of this name.
        let is_off = rules.iter().any(|rule| !rule.enabled);
        let opens = expected.contains(&KEPT[1]) && !is_off;
        let left = Left { rules, ..image() };
        let life = Life::new(&left, seen, Fate::default()).await;
        life.run().await;
        assert_eq!(life.world.rules(), expected);
        life.world.bench.quiet().await;
        assert!(life.world.is_on() && life.reason().is_none());
        assert!(life.did_nothing(), "the unit is as it was");
        assert_eq!(life.world.bench.kernel_opens(22), opens, "{expected:?}");
        assert_eq!(life.world.bench.next_boot_opens(22), opens);
        assert!(!life.after_a_power_cut().has(MARKER));
    }
}

/// Something could not be read at the first start of such an image. The rules
/// were stored and the marker stayed: at a later start SSH was open again to
/// everybody after its rule had been deleted, and the filter back on after
/// `systemctl disable`.
#[tokio::test(flavor = "multi_thread")]
async fn a_first_start_that_has_stored_its_rules_does_not_come_back() {
    let image = Left {
        loaded: Loaded::Shipped(Q),
        enabled: true,
        enabled_on_disk: true,
        ..Left::new()
    };
    let mut seen = computer();
    seen.sessions.clear();
    seen.problems = vec!["no list of interfaces".into()];
    let life = Life::new(&image, seen.clone(), Fate::default()).await;
    life.run().await;
    assert_eq!(life.world.rules(), KEPT);
    assert!(life.world.is_on() && !life.after_a_power_cut().has(MARKER));

    // Without the ports of SSH nothing is stored, and the next start begins
    // again. Not on a computer without SSH.
    let mut desktop = seen.clone();
    desktop.ssh.ports.clear();
    let life = Life::new(&image, desktop, Fate::default()).await;
    life.run().await;
    assert_eq!(life.world.rules(), KEPT[..1]);
    assert!(!life.after_a_power_cut().has(MARKER));
    let nothing = Reachable::nothing("no list of processes".into());
    let life = Life::new(&image, nothing, Fate::default()).await;
    life.run().await;
    let left = life.after_a_power_cut();
    assert!(life.world.is_on() && left.has(MARKER) && left.rules.is_empty());
    let life = Life::new(&left, seen, Fate::default()).await;
    life.run().await;
    assert_eq!(life.world.rules(), KEPT);
}

/// A script has stored "SSH from the office" before the first start: by the
/// name of sshd, for an hour, or with a refusal of the first addresses of that
/// network. The rule beside it was for everybody, for good. The same where
/// systemd holds the port until somebody logs in.
#[tokio::test(flavor = "multi_thread")]
async fn ssh_is_opened_to_nobody_whom_the_rules_leave_out() {
    use crate::reachable::tests::{program, rule};
    const OFFICE: &str = "203.0.113.0/24";
    const HOME: &str = "198.51.100.7/32";
    let of = |exe: &str, from: &str| {
        rule(Action::Allow, |scope| {
            scope.exe_path = Some(exe.into());
            scope.uid = Some(0);
            scope.src_net = Some(from.parse().unwrap());
        })
    };
    let of_sshd = |from| of("/usr/bin/sshd", from);
    let for_an_hour = |from: Option<&str>| Rule {
        duration: cfc_core::Duration::Seconds(3600),
        ..allow_port(Tcp, 22, from)
    };
    let refuse = |net: &str| Rule {
        name: format!("not {net}"),
        action: Action::Deny,
        ..allow_port(Tcp, 22, Some(net))
    };
    let of_campus = || allow_port(Tcp, 22, Some("10.0.0.0/16"));
    let is_off = Rule {
        enabled: false,
        ..of_campus()
    };
    let is_over = Rule {
        created_at: chrono::Utc::now() - chrono::TimeDelta::hours(2),
        ..for_an_hour(Some(OFFICE))
    };
    // The rules, whether nobody is on the local network, and whom the new ones
    // let in to SSH.
    let cases: [(Vec<Rule>, bool, &[&str]); 13] = [
        (vec![of_sshd(OFFICE)], false, &[OFFICE]),
        (vec![for_an_hour(Some(OFFICE))], false, &[OFFICE]),
        (vec![of_sshd(OFFICE), for_an_hour(None)], false, &[OFFICE]),
        (
            vec![of_sshd(OFFICE), of_sshd(HOME), of_sshd(OFFICE)],
            false,
            &[OFFICE, HOME],
        ),
        (
            vec![of_sshd("any"), for_an_hour(Some(HOME))],
            false,
            &["any"],
        ),
        (vec![of_sshd("local")], false, &["local"]),
        // The first address of the larger network gets in to SSH as well.
        (
            vec![of_sshd("203.0.0.0/24"), of("/usr/bin/x", "203.0.0.0/8")],
            false,
            &["203.0.0.0/24"],
        ),
        // Written as the guide has it: that one is enough.
        (vec![allow_port(Tcp, 22, Some("any"))], false, &[]),
        (vec![of_campus(), refuse("10.0.0.0/24")], false, &[]),
        (
            vec![allow_port(Tcp, 22, Some("local")), refuse("169.254.0.0/16")],
            false,
            &[],
        ),
        // Rules that are off, or over, say nothing.
        (vec![is_off, is_over], false, &["any"]),
        // Nobody gets in, and that is for the user to change.
        (vec![allow_port(Tcp, 22, Some("local"))], true, &[]),
        // The same in the eyes of the daemon, which asks about both ends.
        (
            vec![of_campus(), refuse("10.0.0.0/24"), refuse("10.0.255.0/24")],
            true,
            &[],
        ),
    ];
    let holders = ["/usr/bin/sshd", "/usr/lib/systemd/systemd"];
    for ((rules, nobody_near, expected), held_by) in cases
        .iter()
        .flat_map(|case| holders.map(|holder| (case.clone(), holder)))
    {
        for enabled in [false, true] {
            let left = Left {
                rules: rules.clone(),
                loaded: if enabled {
                    Loaded::Shipped(Q)
                } else {
                    Loaded::Missing
                },
                enabled,
                enabled_on_disk: enabled,
                ..Left::new()
            };
            let mut seen = computer();
            seen.sessions.clear();
            seen.ssh.nobody_near = nobody_near;
            let holder = cfc_core::Process {
                uid: Some(0),
                ..program(held_by)
            };
            seen.ssh.programs = [(22, vec![holder])].into();
            let life = Life::new(&left, seen, Fate::default()).await;
            life.run().await;
            let stored = life.world.engine().snapshot().rules;
            let new = stored.iter().filter(|rule| rule.name == KEPT[1]);
            let from = new.map(|rule| {
                rule.scope
                    .src_net
                    .map_or("any".into(), |net| net.to_string())
            });
            let mut from: Vec<String> = from.collect();
            from.sort_by_key(|from| expected.iter().position(|expected| expected == from));
            assert_eq!(from, expected, "{held_by}: {rules:?}");
            assert_eq!(life.world.is_on(), enabled || !nobody_near);
            if life.world.is_off() {
                let why = "sshd listens on port 22 and no rule lets it in";
                assert_eq!(life.reason(), Some(OffReason::Failed(why.into())));
            }
        }
    }
}

/// Everything that leaves filtering off, with the reason the user reads. The
/// computer is as it was, and the next start does not try again.
#[tokio::test(flavor = "multi_thread")]
async fn filtering_stays_off_where_it_could_lock_somebody_out() {
    let mut unknown = computer();
    unknown.ssh.unknown = true;
    let mut unread = computer();
    unread.problems = vec!["the open connections could not be read: x".into()];
    let refuses_ssh = Rule {
        name: "no ssh".into(),
        action: Action::Deny,
        ..allow_port(Tcp, 22, Some("203.0.113.0/24"))
    };
    let no_longer = Rule {
        enabled: false,
        ..ssh()
    };
    let nobody = || Reachable {
        sessions: Vec::new(),
        ..computer()
    };
    let failed = |why: &str| OffReason::Failed(why.into());
    let cases = [
        (unknown, None, OffReason::SshPortUnknown),
        (
            with_tunnels(&["wg0"]),
            None,
            OffReason::Tunnel("wg0".into()),
        ),
        (
            with_tunnels(&["wg0", "IPsec"]),
            None,
            OffReason::Tunnel("wg0, IPsec".into()),
        ),
        (
            unread,
            None,
            failed("the open connections could not be read: x"),
        ),
        (
            computer(),
            Some(refuses_ssh),
            failed("a rule keeps somebody out who is connected over SSH now"),
        ),
        // Somebody wants it closed, or has a database from before.
        (
            nobody(),
            Some(no_longer),
            failed("sshd listens on port 22 and no rule lets it in"),
        ),
    ];
    for (seen, rule, reason) in cases {
        let mut left = Left::new();
        left.rules.extend(rule);
        let before = left.names().join(" ");
        let life = Life::new(&left, seen.clone(), Fate::default()).await;
        life.run().await;
        assert_eq!(life.reason(), Some(reason.clone()));
        assert!(life.world.is_off() && life.did_nothing(), "{reason:?}");
        assert_eq!(life.world.rules().join(" "), before);
        let left = life.after_a_power_cut();
        assert!(!left.has(MARKER));

        let life = Life::new(&left, seen, Fate::default()).await;
        life.run().await;
        assert_eq!(life.reason(), Some(reason));
        assert!(life.world.is_off() && life.fate.steps().is_empty());
    }
}

/// Nobody could be asked about a server, and nobody would learn of it.
#[tokio::test(flavor = "multi_thread")]
async fn a_daemon_that_cannot_ask_leaves_filtering_off() {
    let (_, engine, store) = daemon(&[]);
    let router = {
        let (policy, ..) = daemon(&[]);
        PromptRouter::new(policy, crate::stats::Stats::new(), mpsc::channel().0)
    };
    let bench = Bench::over(&engine, &store, Loaded::Missing, NEVER);
    bench.writer().queue_failed();
    let files = Files::with(Left::new().files, &Fate::default());
    let outside = Outside::new(&files, LONG_UP);
    let machine = Arc::new(Computer(parking_lot::Mutex::new(computer())));
    let world = World::around(bench, &engine, &store, router, machine, false, outside);
    let nothing_bound = crate::nfqueue::NfqHandles::inert(tokio::spawn(async { Ok(()) }));
    world.switch.queues_are_open(nothing_bound.inbound.clone());
    world.switch.use_the_marker().await;
    let Some(OffReason::Failed(why)) = world.switch.off_reason() else {
        panic!("{:?}", world.switch.off_reason());
    };
    assert!(why.contains("could be asked about incoming connections: no queue is bound"));
    assert!(world.is_off() && world.rules().is_empty());
    assert!(!files.now.lock().contains_key(MARKER));
}

/// On a computer that has been up for long, the first start comes when the
/// daemon has only just begun to look for programs.
#[tokio::test(flavor = "multi_thread")]
async fn the_search_for_programs_may_take_a_moment_to_work() {
    let life = Life::before_the_queues(LONG_UP, &Left::new(), computer(), Fate::default()).await;
    let opens = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(life.did_nothing() && life.reason().is_none());
        life.world.switch.queues_are_open(InboundSide::for_test());
    };
    tokio::join!(life.run(), opens);
    assert!(life.world.is_on(), "{:?}", life.reason());
}

/// It does not work at all.
#[tokio::test(start_paused = true)]
async fn a_search_that_does_not_work_is_a_reason() {
    let switch = switch_that_waits(LONG_UP, |_| says("7"));
    let started = Instant::now();
    let why = switch.cannot_ask_for_long().await.unwrap();
    assert!(why.contains("still starting"), "{why}");
    assert_eq!(started.elapsed(), SEARCH_LIMIT);
}

/// Each way for the switch to fail, as in its own tests.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_that_fails_is_a_reason() {
    for Break { what, breaks, says } in all_breaks() {
        let life = Life::new(&Left::new(), computer(), Fate::default()).await;
        breaks(&life.world);
        life.run().await;
        let Some(OffReason::Failed(why)) = life.reason() else {
            panic!("{what}: {:?}", life.reason());
        };
        assert!(why.contains(says), "{what}: {why}");
        assert!(
            life.world.is_off() && life.world.rules().is_empty(),
            "{what}"
        );
        let left = life.after_a_power_cut();
        assert!(!left.has(MARKER) && left.has(REASON), "{what}");
    }
}

/// The two ends of a first start, and what each comes to in the end.
fn ends() -> [(&'static str, Reachable); 2] {
    [("on", computer()), ("off", with_tunnels(&["wg0"]))]
}

fn is_complete(end: &str, left: &Left) -> bool {
    let reason = left.files.get(REASON).map(String::as_str);
    match end {
        "on" => left.enabled && left.names() == KEPT && reason.is_none(),
        _ => {
            !left.enabled
                && left.loaded == Loaded::Missing
                && left.rules.is_empty()
                && reason == Some("TUNNEL wg0\n")
        }
    }
}

/// The daemon dies at every step in turn, or the power goes. As long as
/// something is missing the marker is there, and the next start does the rest.
#[tokio::test(flavor = "multi_thread")]
async fn a_crash_at_any_step_is_made_good_by_the_next_start() {
    for (end, seen) in ends() {
        let life = Life::new(&Left::new(), seen.clone(), Fate::default()).await;
        life.run().await;
        let steps = life.fate.steps();
        assert!(steps.len() >= 7, "{steps:?}");
        let deaths = (0..steps.len()).map(|at| {
            let (seen, what) = (seen.clone(), format!("{end}, dead at {}", steps[at]));
            tokio::spawn(async move {
                let life = Life::new(&Left::new(), seen.clone(), Fate::dies_at(at)).await;
                life.run().await;
                assert_eq!(life.fate.steps().len(), at + 1, "{what}");
                for left in [life.after_a_crash(), life.after_a_power_cut()] {
                    let is_done = is_complete(end, &left);
                    assert!(left.has(MARKER) || is_done, "{what}: {left:?}");
                    let next = Life::new(&left, seen.clone(), Fate::default()).await;
                    next.run().await;
                    let left = next.after_a_power_cut();
                    assert!(is_complete(end, &left), "{what}: {left:?}");
                    assert!(!left.has(MARKER), "{what}");
                    assert_eq!(next.world.is_on(), end == "on", "{what}");
                    assert_eq!(next.reason().is_some(), end == "off", "{what}");
                }
            })
        });
        for death in futures::future::join_all(deaths).await {
            death.unwrap();
        }
    }
}

/// Every step fails once, before it has done anything or after. Also on a
/// computer where somebody has loaded the table by hand, without the next
/// boots.
#[tokio::test(flavor = "multi_thread")]
async fn an_error_at_any_step_ends_on_or_off_and_never_in_between() {
    let loaded = Left {
        loaded: Loaded::Shipped(Q),
        ..Left::new()
    };
    let starts = [Left::new(), loaded];
    let starts = starts.iter().flat_map(|left| ends().map(|end| (left, end)));
    for (left, (end, seen)) in starts {
        let life = Life::new(left, seen.clone(), Fate::default()).await;
        life.run().await;
        let steps = life.fate.steps();
        let errors = (0..steps.len()).map(|at| {
            let (left, seen, step) = (left.clone(), seen.clone(), steps[at].clone());
            tokio::spawn(async move {
                let life = Life::new(&left, seen, Fate::fails_at(at)).await;
                life.run().await;
                let what = format!("{end}, {step} fails, {:?} before", left.loaded);
                let left = life.after_a_crash();
                assert_eq!(left.has(MARKER), step == "delete new-install", "{what}");
                match life.reason() {
                    None => {
                        assert!(end == "on" && life.world.is_on(), "{what}");
                        assert_eq!(left.names(), KEPT, "{what}");
                    }
                    Some(reason) => {
                        assert!(life.world.is_off(), "{what}: {left:?}");
                        assert!(left.rules.is_empty(), "{what}");
                        let is_written = left.files.get(REASON) == Some(&reason.to_text());
                        assert_eq!(is_written, !step.starts_with("write "), "{what}");
                        if end == "on" {
                            let says = reason.to_text();
                            assert!(says.contains("no luck"), "{what}: {says}");
                        }
                    }
                }
            })
        });
        for error in futures::future::join_all(errors).await {
            error.unwrap();
        }
    }
}

/// systemd enables the unit and answers nobody after that. The table is there
/// and will be, so SSH keeps its rule.
#[tokio::test(flavor = "multi_thread")]
async fn a_first_start_that_cannot_go_back_leaves_ssh_open() {
    let left = Left {
        loaded: Loaded::Shipped(Q),
        ..Left::new()
    };
    let life = Life::new(&left, computer(), Fate::default()).await;
    life.world.fault("enable", Fault::HangsAndDoes);
    life.world.fault("disable", Fault::Hangs);
    life.run().await;
    assert!(life.world.is_on() && life.world.rules() == KEPT);
    let Some(OffReason::Failed(why)) = life.reason() else {
        panic!("{:?}", life.reason());
    };
    assert!(why.contains("the rules it had added stay"), "{why}");
    assert!(!life.after_a_crash().has(MARKER));
}

/// Loaded and not enabled is what a crash leaves. When the next start finds a
/// VPN that was not there before, the table must not stay in its way.
#[tokio::test(flavor = "multi_thread")]
async fn half_a_switch_is_completed_or_ended() {
    let half = Left {
        rules: vec![ssh()],
        loaded: Loaded::Shipped(Q),
        ..Left::new()
    };
    let life = Life::new(&half, computer(), Fate::default()).await;
    life.run().await;
    assert!(life.world.is_on() && life.world.rules() == KEPT);

    let life = Life::new(&half, with_tunnels(&["wg0"]), Fate::default()).await;
    life.run().await;
    assert!(life.world.is_off());
    assert_eq!(life.reason(), Some(OffReason::Tunnel("wg0".into())));
}

/// A rule with one of the names, or with that of a button's for the port, is
/// somebody's decision, whatever they have made of it since.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_that_is_there_is_not_stored_again() {
    let names_blocked = Rule {
        name: "button-in-udp-5353".into(),
        action: Action::Deny,
        ..allow_port(Udp, 5353, None)
    };
    for name in [KEPT[1], "button-in-tcp-22"] {
        let from_the_lan = Rule {
            name: name.into(),
            ..allow_port(Tcp, 22, Some("192.168.1.0/24"))
        };
        let left = Left {
            rules: vec![from_the_lan, names_blocked.clone(), web()],
            ..Left::new()
        };
        let mut seen = computer();
        seen.sessions.clear();
        let life = Life::new(&left, seen, Fate::default()).await;
        life.run().await;
        assert!(life.world.is_on());
        let ids = |mut rules: Vec<Rule>| {
            rules.sort_by_key(|rule| rule.id);
            rules.into_iter().map(|rule| rule.id).collect::<Vec<_>>()
        };
        let after = life.world.engine().snapshot().rules;
        assert_eq!(ids(after), ids(left.rules));
    }
}

/// The package says that deleting the marker keeps everything open, and the
/// switch can be turned during the wait for the boot.
#[tokio::test(flavor = "multi_thread")]
async fn whoever_decides_during_the_wait_has_the_last_word() {
    let not_yet = Duration::from_secs(62);
    for decision in ["delete", "off", "on"] {
        // A second is left of the minute after the boot.
        let life = Life::up_for(not_yet, &Left::new(), computer(), Fate::default()).await;
        let decide = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(life.did_nothing(), "it is not over");
            let switch = &life.world.switch;
            match decision {
                "delete" => life.files.now.lock().clear(),
                "off" => switch.off().await.unwrap(),
                _ => drop(
                    switch
                        .on(0, |_| Ok(vec![ssh()]), Agreed::default())
                        .await
                        .unwrap(),
                ),
            }
            assert!(!life.files.now.lock().contains_key(MARKER));
        };
        tokio::join!(life.run(), decide);
        assert_eq!(life.world.is_on(), decision == "on", "{decision}");
        let rules = life.world.rules();
        assert_eq!(rules.is_empty(), decision != "on", "{decision}");
        assert_eq!(life.reason(), None);
    }
}

/// The table stays, and the decision counts all the same: once the table is
/// gone, nothing may bring it back.
#[tokio::test(flavor = "multi_thread")]
async fn an_off_that_fails_has_decided_about_the_first_start_too() {
    let left = Left {
        loaded: Loaded::Shipped(Q),
        ..Left::new()
    };
    let life = Life::new(&left, computer(), Fate::default()).await;
    life.world.fault("disable", Fault::Refuses);
    life.world.unit.lock().stuck = true;
    let why = life.world.switch.off().await.unwrap_err();
    assert!(why.contains("Device or resource busy"), "{why}");
    let left = life.after_a_power_cut();
    assert!(left.files.is_empty(), "{left:?}");
}

/// Whoever stops the daemon has decided nothing. The writer goes first, and
/// what fails because of that is no reason.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_in_the_middle_leaves_the_marker() {
    let life = Life::new(&Left::new(), computer(), Fate::default()).await;
    let hold = life.world.hold_the_next_load();
    let stop = async {
        life.world.is_loading().await;
        life.world.switch.daemon_stops();
        life.world.bench.writer().stop().await;
        drop(hold);
    };
    tokio::join!(life.run(), stop);
    let left = life.after_a_crash();
    assert!(left.has(MARKER) && !left.has(REASON) && life.reason().is_none());
    let life = Life::new(&left, computer(), Fate::default()).await;
    life.run().await;
    assert!(life.world.is_on() && life.world.rules() == KEPT);
}

/// `systemctl enable --now colony-firewalld && reboot` on a computer that has
/// been up for long. systemd refuses the load, long before it stops the daemon.
#[tokio::test(flavor = "multi_thread")]
async fn a_reboot_in_the_middle_leaves_the_marker() {
    for (state, begins_again) in [("stopping", true), ("degraded", false)] {
        let life = Life::new(&Left::new(), computer(), Fate::default()).await;
        life.world.fault("reload-or-restart", Fault::Refuses);
        life.world.unit.lock().system_state = state;
        life.run().await;
        assert!(life.world.is_off());
        let left = life.after_a_power_cut();
        assert_eq!(left.has(MARKER), begins_again, "{state}");
        assert_eq!(left.has(REASON), !begins_again, "{state}");
        let life = Life::new(&left, computer(), Fate::default()).await;
        life.run().await;
        assert_eq!(life.world.is_on(), begins_again, "{state}");
    }
}

/// `main` drops the runtime when the daemon is told to stop, and waits for the
/// threads it has started.
#[test]
fn a_stop_during_the_wait_takes_no_time() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let life = runtime.block_on(async {
        let life = Life::new(&Left::new(), computer(), Fate::default()).await;
        life.world.unit.lock().finished = "0";
        tokio::spawn(life.world.switch.clone().finish_installation());
        tokio::time::sleep(Duration::from_millis(300)).await;
        life
    });
    let started = std::time::Instant::now();
    life.world.switch.daemon_stops();
    runtime.shutdown_timeout(Duration::from_secs(20));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(life.after_a_crash().has(MARKER) && life.did_nothing());
}

/// A daemon started by hand can have its rules somewhere else. SSH would be
/// closed for the one of the unit.
#[tokio::test(flavor = "multi_thread")]
async fn a_daemon_started_by_hand_leaves_the_marker_alone() {
    let files = Files::with(Left::new().files, &Fate::default());
    let by_hand = Installation::new(Box::new(files.clone()), false);
    assert!(!by_hand.is_new());
    assert!(files.fate.steps().is_empty() && files.now.lock().contains_key(MARKER));
    assert!(Installation::new(Box::new(files), true).is_new());
}

/// Otherwise nothing would ever happen, and nobody would be told.
#[test]
fn the_daemon_of_the_unit_is_told_from_one_started_by_hand() {
    let unit = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/systemd/colony-firewalld.service"
    );
    let unit = std::fs::read_to_string(unit).unwrap();
    let folder = unit.lines().find_map(|l| l.strip_prefix("StateDirectory="));
    let folder = format!("/var/lib/{}", folder.unwrap());
    assert!(is_service(&folder) && is_service(&format!("/var/lib/mine:{folder}")));
    assert!(!is_service("") && !is_service("/var/lib/mine"));
}

// ---- The wait ----

/// systemctl as `answers` has it after so many seconds, and the clock of the
/// kernel, `ahead` of the test's.
fn switch_that_waits(
    ahead: Duration,
    answers: impl Fn(u64) -> anyhow::Result<systemctl::Answer> + Send + Sync + 'static,
) -> Switch {
    let (policy, engine, store) = daemon(&[]);
    let router = PromptRouter::new(policy, crate::stats::Stats::new(), mpsc::channel().0);
    let started = Instant::now();
    let tools = Tools {
        systemctl: Box::new(move |args| {
            assert_eq!(args, FINISHED);
            answers(started.elapsed().as_secs())
        }),
        nft: Box::new(|_, _| panic!("asked nft")),
        checked: PathBuf::new(),
        sync_links: Box::new(|| panic!("wrote to disk")),
        monotonic: Box::new(move || ahead + started.elapsed()),
        installation: Installation::new(Box::new(Files::default()), true),
    };
    let machine = Arc::new(Computer(parking_lot::Mutex::new(seen(Vec::new()))));
    Switch::with(engine, store, router, Q, machine, tools)
}

fn says(out: &str) -> anyhow::Result<systemctl::Answer> {
    Ok((Some(0), format!("{out}\n"), String::new()))
}

#[tokio::test(start_paused = true)]
async fn the_wait_ends_a_minute_after_the_boot() {
    let up = Duration::from_secs;
    // The daemon starts 5 s after the kernel, and the boot ends at 12 s. The
    // last case is a computer that was up for an hour when CFC came to it.
    for (ahead, ends_at, waits) in [(5, 12, 67), (5, 3, 58), (3600, 12, 0)] {
        let switch = switch_that_waits(up(ahead), move |elapsed| {
            says(&match ahead + elapsed < ends_at {
                true => "0".to_string(),
                false => (ends_at * 1_000_000).to_string(),
            })
        });
        let started = Instant::now();
        assert_eq!(switch.wait_for_the_boot().await, Ok(()));
        assert_eq!(started.elapsed().as_secs(), waits);
    }
}

#[tokio::test(start_paused = true)]
async fn the_wait_gives_up_after_five_minutes() {
    let switch = switch_that_waits(Duration::ZERO, |_| says("0"));
    let started = Instant::now();
    let waited = switch.wait_for_the_boot().await;
    assert_eq!(waited, Err(OffReason::BootNotFinished));
    assert_eq!(started.elapsed(), BOOT_LIMIT);

    // systemd did not answer, which says nothing about the boot.
    let refusals: [fn(u64) -> anyhow::Result<systemctl::Answer>; 2] = [
        |_| Ok((Some(1), String::new(), "Failed to connect\nto bus".into())),
        |_| anyhow::bail!("systemctl did not answer within 20s"),
    ];
    for (refusal, why) in refusals
        .into_iter()
        .zip(["Failed to connect", "within 20s"])
    {
        let switch = switch_that_waits(Duration::ZERO, refusal);
        let Err(OffReason::Failed(error)) = switch.wait_for_the_boot().await else {
            panic!("it is not over");
        };
        assert!(error.ends_with(why), "{error}");
    }
    // For a while only.
    let switch = switch_that_waits(LONG_UP, |elapsed| match elapsed {
        0..30 => anyhow::bail!("systemctl did not answer within 20s"),
        _ => says("7"),
    });
    assert_eq!(switch.wait_for_the_boot().await, Ok(()));
}

#[test]
fn the_clock_is_the_one_of_systemd() {
    let (before, now) = (monotonic(), monotonic());
    assert!(Duration::ZERO < before && before <= now);
    // Without the time the computer was asleep, unlike /proc/uptime.
    let uptime = std::fs::read_to_string("/proc/uptime").unwrap();
    let uptime: f64 = uptime.split(' ').next().unwrap().parse().unwrap();
    assert!(before.as_secs_f64() < uptime + 1.0);
}

// ---- The reason ----

#[test]
fn a_reason_is_read_as_it_was_written() {
    for (reason, text) in [
        (OffReason::SshPortUnknown, "SSH_PORT_UNKNOWN\n"),
        (OffReason::Tunnel("wg0, tun0".into()), "TUNNEL wg0, tun0\n"),
        (OffReason::BootNotFinished, "BOOT_NOT_FINISHED\n"),
        (OffReason::Failed("a: b c".into()), "FAILED a: b c\n"),
    ] {
        assert_eq!(reason.to_text(), text);
        assert_eq!(OffReason::parse(text), Some(reason));
    }
    let long = OffReason::Failed("first\nsecond".into());
    assert_eq!(long.to_text(), "FAILED first second\n");
    for text in ["", "\n", "tunnel wg0", "SOMETHING NEW"] {
        assert_eq!(OffReason::parse(text), None, "{text:?}");
    }
}

/// Switched on by the user, by hand, or off again: the installation has
/// nothing to do with it any more.
#[tokio::test(flavor = "multi_thread")]
async fn the_reason_goes_once_somebody_turns_the_switch() {
    let mut left = Left::new();
    left.files = BTreeMap::from([(REASON.into(), "TUNNEL wg0\n".into())]);
    let reason = Some(OffReason::Tunnel("wg0".into()));
    let forgotten =
        |life: &Life| life.reason().is_none() && life.after_a_power_cut().files.is_empty();
    for on in [true, false] {
        let life = Life::new(&left, computer(), Fate::default()).await;
        assert_eq!(life.reason(), reason);
        let switch = &life.world.switch;
        if on {
            // Not by one that fails, although it is on for a moment.
            life.world.fault("enable", Fault::Refuses);
            switch
                .on(0, |_| Ok(vec![ssh()]), Agreed::default())
                .await
                .unwrap_err();
            let forget = switch.forget_the_reason_once_on();
            let _ = tokio::time::timeout(Duration::from_millis(50), forget).await;
            assert_eq!(life.reason(), reason);
            life.world.unit.lock().faults.clear();
            switch
                .on(0, |_| Ok(vec![ssh()]), Agreed::default())
                .await
                .unwrap();
        } else {
            switch.off().await.unwrap();
        }
        assert!(forgotten(&life));
    }

    let by_hand = Left {
        loaded: Loaded::Shipped(Q),
        ..left
    };
    let life = Life::new(&by_hand, computer(), Fate::default()).await;
    assert_eq!(life.reason(), reason);
    life.world.bench.writer().look().await.unwrap();
    tokio::spawn(life.world.switch.clone().finish_installation());
    let gone = |_: &Bench| forgotten(&life);
    life.world.bench.wait_for("the reason to go", gone).await;
    assert!(life.did_nothing());
}

/// The files themselves.
#[test]
fn the_state_folder_keeps_a_reason_and_loses_the_marker() {
    use std::os::unix::fs::PermissionsExt as _;
    let folder = tempfile::tempdir().unwrap();
    let path = |name| folder.path().join(name);
    std::fs::write(path(MARKER), "").unwrap();
    let start = || Installation::new(Box::new(folder.path().to_path_buf()), true);
    let first = start();
    assert!(first.is_new());
    first.settle(Some(OffReason::BootNotFinished));
    assert!(!path(MARKER).exists());
    let mode = std::fs::metadata(path(REASON)).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o600);
    let second = start();
    assert!(!second.is_new());
    let reason = second.reason.lock().clone();
    assert_eq!(reason, Some(OffReason::BootNotFinished));
    second.settle(None);
    assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 0);
    // A folder that cannot be read switches nothing on.
    std::fs::create_dir(path(MARKER)).unwrap();
    assert!(!start().is_new());
}
