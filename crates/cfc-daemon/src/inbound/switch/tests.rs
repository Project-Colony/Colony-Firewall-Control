//! The switch against a stand-in for the unit, over the stand-in for nft of
//! the writer's tests. Each step can be made to fail, hang or do nothing.

use super::first_start::Folder;
use super::*;
use crate::inbound::testing::allow_port;
use crate::inbound::writer::tests::{daemon, fill_the_disk, Bench, Loaded, N, NEVER, Q};
use crate::inbound::Transport::{Tcp, Udp};
use crate::question::{PromptOutcome, PromptRequest, RouterMessage};
use crate::reachable::tests::{self, rule, seen, session};
use crate::reachable::{Listener, LossKind};
use crate::ssh_ports::SshPorts;
use cfc_core::{Direction, Protocol, SrcNet};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

/// What goes wrong with one command.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Fault {
    /// It fails and changes nothing.
    Refuses,
    /// It is given up, and nothing happens later either.
    Hangs,
    /// It is given up, and the service manager goes on with it.
    HangsAndDoes,
    /// It says that all went well.
    Lies,
}

/// What was there when the unit was told to load the table.
#[derive(Debug, Clone, PartialEq)]
struct AtLoad {
    checked: bool,
    file: bool,
    rules: Vec<String>,
}

pub(crate) struct Unit {
    pub(crate) enabled: bool,
    /// The same after a power cut.
    pub(super) enabled_on_disk: bool,
    /// When the boot was over, as systemctl says it.
    pub(super) finished: &'static str,
    /// What systemd is doing, as systemctl says it.
    pub(super) system_state: &'static str,
    /// The queue in the file it loads; `None` for a local copy that lacks the
    /// chain `judge`.
    pub(crate) sends_to: Option<u16>,
    pub(crate) faults: HashMap<&'static str, Fault>,
    /// Without those that only read.
    commands: Vec<String>,
    loads: Vec<AtLoad>,
    /// The next load waits until the other end is dropped.
    gate: Option<mpsc::Receiver<()>>,
    /// The line nft has against the file.
    complaint: Option<&'static str>,
    /// nft cannot delete the table.
    pub(crate) stuck: bool,
    /// The answer to `nft -j -t list ruleset`.
    pub(crate) ruleset: String,
}

impl Unit {
    /// Every command so far that changes something.
    pub(super) fn did(&self) -> Vec<&str> {
        let verb = |command: &String| command.split(' ').next().unwrap().to_string();
        assert!(
            self.commands.iter().all(|c| verb(c) != "stop"),
            "takes the network down"
        );
        self.commands.iter().map(String::as_str).collect()
    }
}

/// What becomes of the daemon: it can die at one of its steps, or that step
/// can fail. Each thing it does to the computer is two of them, before and
/// after.
#[derive(Clone, Default)]
pub(crate) struct Fate(Arc<FateState>);

#[derive(Default)]
struct FateState {
    steps: Mutex<Vec<String>>,
    dies_at: Option<usize>,
    fails_at: Option<usize>,
    dead: AtomicBool,
    buried: AtomicBool,
}

impl Fate {
    pub(super) fn dies_at(step: usize) -> Self {
        Self(Arc::new(FateState {
            dies_at: Some(step),
            ..Default::default()
        }))
    }

    pub(super) fn fails_at(step: usize) -> Self {
        Self(Arc::new(FateState {
            fails_at: Some(step),
            ..Default::default()
        }))
    }

    /// The daemon comes to `what`. Does not return once it is dead.
    pub(super) fn step(&self, what: &str) -> std::io::Result<()> {
        let state = &self.0;
        let at = {
            let mut steps = state.steps.lock();
            steps.push(what.into());
            steps.len() - 1
        };
        if state.dies_at == Some(at) {
            state.dead.store(true, Ordering::SeqCst);
        }
        while state.dead.load(Ordering::SeqCst) && !state.buried.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(2));
        }
        match state.fails_at {
            Some(step) if step == at => Err(std::io::Error::other(format!("{what}: no luck"))),
            _ => Ok(()),
        }
    }

    pub(super) fn steps(&self) -> Vec<String> {
        self.0.steps.lock().clone()
    }

    pub(super) async fn death(&self) {
        while !self.0.dead.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    /// Lets the threads of a dead daemon end, for the end of the test.
    pub(super) fn bury(&self) {
        self.0.buried.store(true, Ordering::SeqCst);
    }
}

/// The state folder, and what a power cut leaves of it.
#[derive(Clone, Default)]
pub(super) struct Files {
    pub(super) now: Arc<Mutex<BTreeMap<String, String>>>,
    pub(super) on_disk: Arc<Mutex<BTreeMap<String, String>>>,
    pub(super) fate: Fate,
}

impl Files {
    pub(super) fn with(files: BTreeMap<String, String>, fate: &Fate) -> Self {
        Self {
            now: Arc::new(Mutex::new(files.clone())),
            on_disk: Arc::new(Mutex::new(files)),
            fate: fate.clone(),
        }
    }
}

impl Folder for Files {
    fn read(&self, name: &str) -> std::io::Result<Option<String>> {
        Ok(self.now.lock().get(name).cloned())
    }
    fn write(&self, name: &str, text: &str) -> std::io::Result<()> {
        self.fate.step(&format!("write {name}"))?;
        for files in [&self.now, &self.on_disk] {
            files.lock().insert(name.into(), text.into());
        }
        self.fate.step(&format!("wrote {name}"))
    }
    fn delete(&self, name: &str) -> std::io::Result<()> {
        self.fate.step(&format!("delete {name}"))?;
        self.now.lock().remove(name);
        self.fate.step(&format!("deleted {name}"))
    }
    fn sync(&self) -> std::io::Result<()> {
        self.fate.step("sync the state folder")?;
        *self.on_disk.lock() = self.now.lock().clone();
        self.fate.step("synced the state folder")
    }
}

/// The rest of the computer: [`Files`], and a clock that stands still.
pub(super) struct Outside {
    pub(super) installation: Installation,
    pub(super) monotonic: Duration,
    pub(super) fate: Fate,
}

impl Outside {
    pub(super) fn new(files: &Files, monotonic: Duration) -> Self {
        Self {
            installation: Installation::new(Box::new(files.clone()), true),
            monotonic,
            fate: files.fate.clone(),
        }
    }
}

/// What other machines can reach, as the tests want it.
pub(super) struct Computer(pub(super) Mutex<Reachable>);

impl Machine for Computer {
    fn reachable(&self, _: u32) -> Reachable {
        self.0.lock().clone()
    }
    fn listeners(&self, _: u32) -> std::io::Result<Vec<Listener>> {
        Ok(Vec::new())
    }
    fn ssh(&self) -> std::io::Result<SshPorts> {
        Ok(self.0.lock().ssh.clone())
    }
}

pub(crate) struct World {
    pub(crate) bench: Bench,
    pub(crate) unit: Arc<Mutex<Unit>>,
    pub(crate) switch: Switch,
    folder: tempfile::TempDir,
}

fn wrong(line: &str) -> Failed {
    use std::os::unix::process::ExitStatusExt as _;
    Failed::Nft {
        status: ExitStatus::from_raw(1 << 8),
        stderr: format!("{line}\nexpected any of: a long list\n"),
    }
}

impl World {
    /// The switch of a daemon with these parts, which filters already or not.
    pub(crate) async fn over(
        engine: &Engine,
        store: &RuleStore,
        router: PromptRouter,
        machine: Arc<dyn Machine>,
        filters: bool,
    ) -> Self {
        let loaded = match filters {
            true => Loaded::Shipped(Q),
            false => Loaded::Missing,
        };
        let bench = Bench::over(engine, store, loaded, NEVER);
        bench.writer().queue_bound();
        bench.writer().write().await.unwrap();
        let outside = Outside::new(&Files::default(), Duration::ZERO);
        Self::around(bench, engine, store, router, machine, filters, outside)
    }

    /// The same with this writer and its nft.
    pub(super) fn around(
        bench: Bench,
        engine: &Engine,
        store: &RuleStore,
        router: PromptRouter,
        machine: Arc<dyn Machine>,
        filters: bool,
        outside: Outside,
    ) -> Self {
        let Outside {
            installation,
            monotonic,
            fate,
        } = outside;
        let folder = tempfile::tempdir().unwrap();
        let checked = folder.path().join("inbound-checked");
        let unit = Arc::new(Mutex::new(Unit {
            enabled: filters,
            enabled_on_disk: filters,
            finished: "3000000",
            system_state: "running",
            sends_to: Some(Q),
            faults: HashMap::new(),
            commands: Vec::new(),
            loads: Vec::new(),
            gate: None,
            complaint: None,
            stuck: false,
            ruleset: r#"{"nftables": []}"#.into(),
        }));
        let kernel = bench.fake.clone();
        let systemctl = {
            let (unit, kernel, checked) = (unit.clone(), kernel.clone(), checked.clone());
            let (file, store, fate) = (bench.file(), store.clone(), fate.clone());
            move |args: &[&str]| {
                assert!(systemctl::is_known(args), "{args:?}");
                let verb = args[0];
                // Reading changes nothing, and what follows has a step.
                let changes = !["is-enabled", "show"].contains(&verb);
                if changes {
                    fate.step(&format!("systemctl {verb}"))?;
                }
                let loads = verb == "reload-or-restart";
                let mut state = unit.lock();
                if changes {
                    state.commands.push(args.join(" "));
                }
                let fault = state.faults.get(verb).copied();
                let open_file = std::fs::read_to_string(&file).ok();
                if loads {
                    let mut rules: Vec<String> = store
                        .snapshot()?
                        .rules
                        .into_iter()
                        .map(|r| r.name)
                        .collect();
                    rules.sort();
                    state.loads.push(AtLoad {
                        checked: checked.is_file(),
                        file: open_file.is_some(),
                        rules,
                    });
                    if let Some(gate) = state.gate.take() {
                        drop(state);
                        let _ = gate.recv();
                        state = unit.lock();
                    }
                }
                if matches!(fault, None | Some(Fault::HangsAndDoes)) {
                    match verb {
                        "reload-or-restart" => {
                            // The unit loads the file for the next boot on top.
                            kernel.lock().loaded = match (open_file, state.sends_to) {
                                (Some(text), _) => Loaded::Short(Q, text),
                                (None, Some(queue)) => Loaded::Shipped(queue),
                                (None, None) => Loaded::Copy,
                            };
                        }
                        "enable" => state.enabled = true,
                        "disable" => {
                            state.enabled = false;
                            if args[1] == "--now" {
                                kernel.lock().loaded = Loaded::Missing;
                            }
                        }
                        _ => {}
                    }
                }
                if changes {
                    drop(state);
                    fate.step(&format!("systemctl {verb} has ended"))?;
                    state = unit.lock();
                }
                let answer = |code, out: &str, err: &str| Ok((Some(code), out.into(), err.into()));
                match fault {
                    Some(Fault::Refuses) => answer(1, "", "Job failed.\nSee the journal.\n"),
                    Some(Fault::Hangs | Fault::HangsAndDoes) => {
                        anyhow::bail!("systemctl did not answer within 20s")
                    }
                    Some(Fault::Lies) => answer(0, "", ""),
                    None if verb == "is-enabled" && state.enabled => answer(0, "enabled\n", ""),
                    None if verb == "is-enabled" => answer(1, "disabled\n", ""),
                    None if args == first_start::FINISHED => answer(0, state.finished, ""),
                    None if args == first_start::SYSTEM_STATE => answer(0, state.system_state, ""),
                    None if verb == "show" => panic!("something new: {args:?}"),
                    None => answer(0, "", ""),
                }
            }
        };
        let nft = {
            let unit = unit.clone();
            move |args: &[&str], _: &str| {
                let state = unit.lock();
                match args {
                    ["-c", "-f", RULES_FILE] => match state.complaint {
                        Some(line) => Err(wrong(line)),
                        None => Ok(String::new()),
                    },
                    ["add table inet colony_firewall_inbound; delete table inet colony_firewall_inbound"] =>
                    {
                        if state.stuck {
                            return Err(wrong("Error: Device or resource busy"));
                        }
                        kernel.lock().loaded = Loaded::Missing;
                        Ok(String::new())
                    }
                    ["-j", "-t", "list", "ruleset"] => Ok(state.ruleset.clone()),
                    other => panic!("nft was asked something new: {other:?}"),
                }
            }
        };
        let sync_links = {
            let (unit, folder) = (unit.clone(), folder.path().to_path_buf());
            move || {
                fate.step("sync the links")?;
                sync_file_system(&folder)?;
                {
                    let mut unit = unit.lock();
                    unit.enabled_on_disk = unit.enabled;
                }
                fate.step("synced the links")
            }
        };
        let tools = Tools {
            systemctl: Box::new(systemctl),
            nft: Box::new(nft),
            checked,
            sync_links: Box::new(sync_links),
            monotonic: Box::new(move || monotonic),
            installation,
        };
        let switch = Switch::with(engine.clone(), store.clone(), router, Q, machine, tools);
        Self {
            bench,
            unit,
            switch,
            folder,
        }
    }

    /// A daemon with these rules on a computer with sshd, reached from here.
    async fn with(rules: &[Rule], filters: bool) -> Self {
        Self::on_computer(rules, filters, computer()).await
    }

    async fn on_computer(rules: &[Rule], filters: bool, seen: Reachable) -> Self {
        let (policy, engine, store) = daemon(rules);
        let router = PromptRouter::new(policy, crate::stats::Stats::new(), mpsc::channel().0);
        let machine = Arc::new(Computer(Mutex::new(seen)));
        Self::over(&engine, &store, router, machine, filters).await
    }

    pub(super) fn engine(&self) -> &Engine {
        &self.switch.0.engine
    }

    /// The names of the rules, which the store and the engine agree on.
    pub(super) fn rules(&self) -> Vec<String> {
        let names = |rules: Vec<Rule>| {
            let mut names: Vec<_> = rules.into_iter().map(|r| r.name).collect();
            names.sort();
            names
        };
        let stored = names(self.switch.0.store.snapshot().unwrap().rules);
        assert_eq!(stored, names(self.engine().snapshot().rules));
        stored
    }

    pub(super) fn loaded(&self) -> Loaded {
        self.bench.fake.lock().loaded.clone()
    }

    pub(super) fn fault(&self, verb: &'static str, fault: Fault) {
        self.unit.lock().faults.insert(verb, fault);
    }

    fn checked(&self) -> PathBuf {
        self.folder.path().join("inbound-checked")
    }

    /// Has the next load wait until the result is dropped.
    pub(crate) fn hold_the_next_load(&self) -> mpsc::Sender<()> {
        let (hold, gate) = mpsc::channel();
        self.unit.lock().gate = Some(gate);
        hold
    }

    /// Waits until the unit has been told to load.
    pub(crate) async fn is_loading(&self) {
        let is_told = |_: &Bench| !self.unit.lock().loads.is_empty();
        self.bench.wait_for("the load", is_told).await;
    }

    /// Keeps `rules` and accepts nothing.
    async fn on(&self, rules: &[Rule]) -> Result<Vec<String>, NotOn> {
        let rules = rules.to_vec();
        let added = self
            .switch
            .on(1000, move |_| Ok(rules), Agreed::default())
            .await?;
        Ok(added.into_iter().map(|rule| rule.name).collect())
    }

    /// The reason why it was not switched on.
    async fn fails(&self, rules: &[Rule]) -> String {
        match self.on(rules).await {
            Err(NotOn::Failed(why) | NotOn::Refused(why)) => why,
            other => panic!("{other:?}"),
        }
    }

    /// Filters now, by this daemon's own queue, and at the next boot.
    pub(super) fn is_on(&self) -> bool {
        matches!(self.loaded(), Loaded::Long(N, _)) && self.unit.lock().enabled
    }

    pub(super) fn is_off(&self) -> bool {
        self.loaded() == Loaded::Missing && !self.unit.lock().enabled
    }
}

/// sshd on 22, and somebody connected to it from the local network and from
/// far away.
pub(super) fn computer() -> Reachable {
    Reachable {
        sessions: vec![
            session("192.168.1.20", 22, 0),
            session("203.0.113.9", 22, 0),
        ],
        ..seen(Vec::new())
    }
}

pub(super) fn ssh() -> Rule {
    Rule {
        name: "inbound-ssh-22".into(),
        ..allow_port(Tcp, 22, None)
    }
}

fn names() -> Rule {
    Rule {
        name: "inbound-mdns".into(),
        ..allow_port(Udp, 5353, Some("local"))
    }
}

pub(super) fn web() -> Rule {
    Rule {
        name: "web".into(),
        ..allow_port(Tcp, 8080, None)
    }
}

pub(super) const KEPT: [&str; 2] = ["inbound-mdns", "inbound-ssh-22"];

#[tokio::test(flavor = "multi_thread")]
async fn on_stores_the_rules_then_loads_then_enables() {
    let world = World::with(&[web()], false).await;
    assert!(world.bench.next_boot_opens(8080) && !world.bench.next_boot_opens(22));
    let added = world.on(&[ssh(), names()]).await.unwrap();
    assert_eq!(added, ["inbound-ssh-22", "inbound-mdns"]);
    assert!(world.is_on());
    assert_eq!(world.rules(), [KEPT[0], KEPT[1], "web"]);
    assert!(world.bench.kernel_opens(22) && world.bench.next_boot_opens(22));
    let unit = world.unit.lock();
    let at_load = AtLoad {
        checked: true,
        file: false,
        rules: [KEPT[0], KEPT[1], "web"].map(String::from).into(),
    };
    assert_eq!(unit.loads, [at_load]);
    let expected = [
        "reload-or-restart colony-firewall-nft-inbound.service",
        "enable colony-firewall-nft-inbound.service",
    ];
    assert_eq!(unit.did(), expected);
    assert!(!world.checked().exists(), "a reload does not take it");
}

#[tokio::test(flavor = "multi_thread")]
async fn on_over_a_table_that_filters_loads_it_again() {
    let world = World::with(&[ssh()], true).await;
    assert!(world.is_on());
    assert_eq!(world.on(&[ssh(), web()]).await.unwrap(), ["web"]);
    assert!(world.is_on() && world.bench.kernel_opens(8080));
    // Nothing new at all.
    assert!(world.on(&[]).await.unwrap().is_empty());
    assert!(world.is_on());
    assert_eq!(world.rules(), ["inbound-ssh-22", "web"]);
}

/// A rule of the same name that lets nobody in tomorrow is not the one that
/// was asked for. Nobody is connected, so nothing else would notice.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_that_is_off_or_ends_is_not_the_one_to_keep() {
    let off = Rule {
        enabled: false,
        ..ssh()
    };
    let for_an_hour = Rule {
        duration: cfc_core::Duration::Seconds(3600),
        ..ssh()
    };
    for earlier in [off, for_an_hour] {
        let mut seen = computer();
        seen.sessions.clear();
        let world = World::on_computer(&[earlier], false, seen).await;
        assert_eq!(world.on(&[ssh()]).await.unwrap(), ["inbound-ssh-22"]);
        let rules = world.engine().snapshot().rules;
        assert_eq!(rules.len(), 1);
        assert!(rules[0].enabled && rules[0].duration == cfc_core::Duration::Always);
        assert!(world.bench.kernel_opens(22));
    }
}

/// By a daemon that was killed during a switch.
#[tokio::test(flavor = "multi_thread")]
async fn a_note_to_the_guard_that_was_left_does_not_block_the_switch() {
    let world = World::with(&[], false).await;
    std::fs::write(world.checked(), "").unwrap();
    world.on(&[ssh()]).await.unwrap();
    assert!(world.is_on() && !world.checked().exists());
}

/// Everything that can keep the switch from being tried. Nothing was changed.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_that_is_refused_has_changed_nothing() {
    for filters in [false, true] {
        let untouched = |world: &World| {
            assert_eq!(world.rules(), ["web"]);
            assert!(world.unit.lock().commands.is_empty());
            assert!(world.bench.next_boot_opens(8080));
            assert_eq!(world.is_on(), filters);
        };
        let mut unread = computer();
        unread.problems = vec!["the open connections could not be read: x".into()];
        let world = World::on_computer(&[web()], filters, unread).await;
        let why = world.fails(&[ssh()]).await;
        assert!(why.contains("connections could not be read"), "{why}");
        untouched(&world);

        // SSH would be lost, and so would a VPN that may carry it.
        let mut seen = computer();
        seen.tunnels = vec![crate::reachable::Tunnel {
            name: "wg0".into(),
            ports: vec![(Protocol::Udp, 51820)],
            ..Default::default()
        }];
        let world = World::on_computer(&[web()], filters, seen).await;
        let losses = |refused| match refused {
            Err(NotOn::Losses(losses)) => losses
                .iter()
                .map(|l| (l.id(), l.sessions))
                .collect::<Vec<_>>(),
            other => panic!("{other:?}"),
        };
        let both = [("ssh-22".to_string(), 2), ("tunnel-wg0".to_string(), 0)];
        assert_eq!(losses(world.on(&[]).await), both);
        // The local network alone still loses the one from far away, and
        // whoever comes through the VPN.
        let local = Rule {
            name: "local".into(),
            ..allow_port(Tcp, 22, Some("local"))
        };
        let wg = allow_port(Udp, 51820, None);
        let lost = losses(world.on(&[local, wg]).await);
        assert_eq!(lost, [("ssh-22".into(), 1), ("tunnel-wg0".into(), 0)]);
        let on = |ids: &[&str]| world.switch.on(0, |_| Ok(vec![ssh()]), accept(ids));
        assert_eq!(
            losses(on(&["ssh-22", "tunnel-wg1"]).await.map(|_| vec![])),
            both[1..]
        );
        untouched(&world);
        let agreed = on(&["tunnel-wg0"]).await.unwrap();
        assert!(agreed.len() == 1 && world.is_on());

        // Whoever asks has changed their mind.
        let world = World::with(&[web()], filters).await;
        let gone = world
            .switch
            .on(0, |_| Err("gone".into()), Agreed::default())
            .await;
        assert!(matches!(gone, Err(NotOn::Refused(why)) if why == "gone"));
        untouched(&world);

        // The kernel does not say what is loaded, or systemd what is enabled.
        world.bench.fake.lock().deaf = true;
        let why = world.fails(&[ssh()]).await;
        assert!(why.contains("could not be read"), "{why}");
        world.bench.fake.lock().deaf = false;
        untouched(&world);
        for silent in [Fault::Hangs, Fault::Refuses] {
            world.fault("is-enabled", silent);
            let why = world.fails(&[ssh()]).await;
            assert!(why.contains("whether the next boot filters"), "{why}");
        }
        world.unit.lock().faults.clear();
        untouched(&world);

        // The store takes no rule about a host name.
        let mut named = names();
        named.scope.dst_host = Some("example.org".into());
        let why = world.fails(&[ssh(), named]).await;
        assert!(why.contains("could not be stored"), "{why}");
        world.bench.quiet().await;
        untouched(&world);
    }
}

/// Somebody is connected to an sshd that nobody vouches for, or sshd is
/// enabled and was not seen at all. Neither may close without a word.
#[tokio::test(flavor = "multi_thread")]
async fn ssh_on_a_port_nobody_is_sure_of_has_to_be_accepted() {
    let mut by_hand = computer();
    by_hand.ssh = SshPorts {
        suspected: [2222].into(),
        unknown: true,
        ..Default::default()
    };
    by_hand.sessions = vec![session("203.0.113.9", 2222, 0)];
    let mut silent = by_hand.clone();
    silent.ssh.suspected.clear();
    for (seen, id) in [(by_hand, "ssh-2222"), (silent, "ssh-unknown")] {
        let world = World::on_computer(&[], false, seen).await;
        let Err(NotOn::Losses(losses)) = world.on(&[]).await else {
            panic!("{id} is lost");
        };
        assert_eq!(losses.iter().map(|l| l.id()).collect::<Vec<_>>(), [id]);
        assert!(world.is_off());
        let agreed = world.switch.on(0, |_| Ok(vec![]), accept(&[id])).await;
        assert!(agreed.is_ok() && world.is_on());
    }
}

/// The answer of somebody who has seen no list.
fn accept(ids: &[&str]) -> Agreed {
    Agreed {
        losses: ids.iter().map(|id| id.to_string()).collect(),
        ..Agreed::default()
    }
}

/// `cfc inbound; systemctl start sshd; cfc inbound on --yes`: nobody was
/// connected, so SSH closed to everybody without a word.
#[tokio::test(flavor = "multi_thread")]
async fn a_port_of_ssh_that_nobody_was_shown_is_not_closed_without_a_word() {
    let mut started = computer();
    started.sessions.clear();
    started.tunnels.clear();
    let world = World::on_computer(&[], false, started).await;
    let on = |shown: &[u16], kept: Vec<Rule>, losses: &[&str]| {
        let agreed = Agreed {
            shown: shown.to_vec(),
            ..accept(losses)
        };
        world.switch.on(0, |_| Ok(kept), agreed)
    };
    for shown in [&[][..], &[80, 2222]] {
        let Err(NotOn::Losses(lost)) = on(shown, vec![web()], &[]).await else {
            panic!("closed without a word");
        };
        let lost: Vec<_> = lost.iter().map(|loss| (loss.id(), loss.sessions)).collect();
        assert_eq!(lost, [("ssh-22".to_string(), 0)]);
        assert!(world.is_off() && world.rules().is_empty());
    }
    // Shown and left out, accepted, or kept.
    for (shown, kept, losses) in [
        (&[22][..], vec![], &[][..]),
        (&[], vec![], &["ssh-22"]),
        (&[], vec![ssh()], &[]),
    ] {
        on(shown, kept, losses).await.unwrap();
        assert!(world.is_on());
        world.switch.off().await.unwrap();
    }
}

/// The kernel cannot open a port for one program, so SSH would close with the
/// daemon, and at once where nobody can look for programs.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_that_names_sshd_does_not_keep_ssh_open() {
    let named = rule(Action::Allow, |scope| {
        scope.exe_path = Some("/usr/bin/sshd".into());
        scope.uid = Some(0);
        scope.src_net = Some(SrcNet::Any);
    });
    let mut seen = computer();
    let sshd = cfc_core::Process {
        uid: Some(0),
        ..tests::program("/usr/bin/sshd")
    };
    seen.ssh.programs = [(22, vec![sshd])].into();
    let world = World::on_computer(&[named], false, seen).await;
    let Err(NotOn::Losses(losses)) = world.on(&[]).await else {
        panic!("SSH is lost");
    };
    assert_eq!(losses[0].id(), "ssh-22");
    assert_eq!(world.on(&[ssh()]).await.unwrap(), ["inbound-ssh-22"]);
    assert!(world.bench.kernel_opens(22) && world.bench.next_boot_opens(22));
}

/// One way for a step after the store to fail.
pub(super) struct Break {
    pub(super) what: &'static str,
    pub(super) breaks: fn(&World),
    /// In the reason the user reads.
    pub(super) says: &'static str,
}

pub(super) fn all_breaks() -> Vec<Break> {
    fn unit(world: &World, verb: &'static str, fault: Fault) {
        world.fault(verb, fault);
    }
    let case = |what, breaks, says| Break { what, breaks, says };
    const LOAD: &str = "reload-or-restart";
    vec![
        case(
            "no room for the note to the guard",
            |w| std::fs::create_dir(w.checked()).unwrap(),
            "inbound-checked could not be written",
        ),
        case(
            "a file with a mistake",
            |w| {
                unit(w, LOAD, Fault::Refuses);
                w.unit.lock().complaint =
                    Some("nftables-inbound.conf:122:9-9: Error: syntax error");
            },
            "nftables-inbound.conf:122:9-9: Error: syntax error",
        ),
        case(
            "a masked unit",
            |w| unit(w, LOAD, Fault::Refuses),
            "systemctl reload-or-restart failed: Job failed.",
        ),
        case(
            "a load that hangs",
            |w| unit(w, LOAD, Fault::Hangs),
            "systemctl did not answer",
        ),
        case(
            "a load that ends after it was given up",
            |w| unit(w, LOAD, Fault::HangsAndDoes),
            "systemctl did not answer",
        ),
        case(
            "a queue number for another daemon",
            |w| w.unit.lock().sends_to = Some(7),
            "do not send new connections to queue 0",
        ),
        case(
            "the number this daemon writes itself, which no other reads",
            |w| w.unit.lock().sends_to = Some(N),
            "do not send new connections to queue 0",
        ),
        case(
            "a disk without room for the file of the next boot",
            |w| fill_the_disk(&w.bench),
            "without it every port, SSH included",
        ),
        case(
            "links that cannot be written",
            |w| unit(w, "enable", Fault::Refuses),
            "systemctl enable failed",
        ),
        case(
            "links that hang",
            |w| unit(w, "enable", Fault::HangsAndDoes),
            "systemctl did not answer",
        ),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn a_switch_that_fails_from_off_leaves_everything_off() {
    for Break { what, breaks, says } in all_breaks() {
        let world = World::with(&[web()], false).await;
        breaks(&world);
        let why = world.fails(&[ssh(), names()]).await;
        assert!(why.contains(says), "{what}: {why}");
        assert!(world.is_off(), "{what}: {:?}", world.loaded());
        assert_eq!(world.rules(), ["web"], "{what}");
        let commands = world.unit.lock().did().join("; ");
        let undone = "disable --now colony-firewall-nft-inbound.service; \
                      reset-failed colony-firewall-nft-inbound.service";
        assert!(commands.ends_with(undone), "{what}: {commands}");
        assert!(!world.checked().is_file(), "{what}");
        assert!(world.bench.next_boot_opens(8080), "{what}");
        assert!(!world.bench.next_boot_opens(22), "{what}");
    }
}

/// The reload has put the shipped text into the table by then, and the file for
/// the next boot was set aside.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_that_fails_over_a_table_that_filters_puts_it_back() {
    for Break { what, breaks, says } in all_breaks() {
        let world = World::with(&[web()], true).await;
        breaks(&world);
        let why = world.fails(&[ssh(), names()]).await;
        assert!(why.contains(says), "{what}: {why}");
        assert!(world.is_on(), "{what}: {:?}", world.loaded());
        assert_eq!(world.rules(), ["web"], "{what}");
        assert!(
            world.bench.kernel_opens(8080) && !world.bench.kernel_opens(22),
            "{what}"
        );
        let commands = world.unit.lock().did().join("; ");
        assert!(!commands.contains("disable"), "{what}: {commands}");
        assert!(world.bench.next_boot_opens(8080), "{what}");
        assert!(!world.bench.next_boot_opens(22), "{what}");
    }
}

/// systemctl says that all is well, and the kernel says something else.
#[tokio::test(flavor = "multi_thread")]
async fn success_is_what_the_kernel_shows() {
    let world = World::with(&[web()], false).await;
    world.fault("reload-or-restart", Fault::Lies);
    let why = world.fails(&[ssh()]).await;
    assert!(why.contains("its rules filter nothing"), "{why}");
    assert!(world.is_off());
    assert_eq!(world.rules(), ["web"]);
}

/// Between the look at the table and the first text of the daemon.
#[tokio::test(flavor = "multi_thread")]
async fn a_table_that_somebody_deletes_after_the_load_is_no_success() {
    let world = World::with(&[web()], false).await;
    world.bench.fake.lock().vanishes = true;
    let why = world.fails(&[ssh()]).await;
    assert!(why.contains("the table was removed meanwhile"), "{why}");
    assert!(world.is_off() && world.rules() == ["web"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_folder_of_the_links_has_to_reach_the_disk() {
    for filters in [false, true] {
        let world = World::with(&[web()], filters).await;
        // Gone once the note for the guard is deleted.
        let hold = world.hold_the_next_load();
        let folder = world.folder.path().to_path_buf();
        let kept = [ssh()];
        let switched = world.on(&kept);
        let remove = async {
            world.is_loading().await;
            std::fs::remove_dir_all(&folder).unwrap();
            drop(hold);
        };
        let (switched, ()) = tokio::join!(switched, remove);
        let Err(NotOn::Failed(why)) = switched else {
            panic!("{switched:?}");
        };
        assert!(why.contains("could not be written to disk"), "{why}");
        // The same is true of the way back. After a power cut the unit may be
        // enabled, and SSH must have its rule then.
        let warned = why.contains("may be filtered again at the next boot");
        assert_eq!(warned, !filters, "{why}");
        assert_eq!((world.is_on(), world.is_off()), (filters, !filters));
        let with_ssh = ["inbound-ssh-22", "web"];
        assert_eq!(world.rules(), with_ssh[usize::from(filters)..]);
    }
}

/// nft refuses every text. Rules that may be the only way in stay as long as
/// the table does.
#[tokio::test(flavor = "multi_thread")]
async fn a_kernel_that_takes_no_text_keeps_the_rules_beside_its_table() {
    let world = World::with(&[web()], false).await;
    world.bench.refuse(true);
    let why = world.fails(&[ssh()]).await;
    assert!(
        why.starts_with("the kernel refused the inbound rules"),
        "{why}"
    );
    assert!(world.is_off());
    assert_eq!(world.rules(), ["web"]);

    let world = World::with(&[web()], true).await;
    world.bench.refuse(true);
    let why = world.fails(&[ssh()]).await;
    let (reason, rest) = why.split_once("; ").unwrap();
    let nft = reason.strip_prefix("the kernel refused the inbound rules: nft ");
    assert!(nft.unwrap().contains("No such file or directory"), "{why}");
    assert_eq!(
        rest,
        "the rules it had added stay; the kernel refused the rules of before too"
    );
    // Judged by the rules on the first queue until nft works again.
    assert_eq!(world.loaded(), Loaded::Shipped(Q));
    assert_eq!(world.rules(), ["inbound-ssh-22", "web"]);
}

/// systemd has enabled the unit and does not get to anything else. The next
/// boot filters, and nobody would come in over SSH without the rule.
#[tokio::test(flavor = "multi_thread")]
async fn a_unit_that_stays_enabled_keeps_the_rules() {
    for (filters, faults) in [
        (false, [Fault::HangsAndDoes, Fault::Hangs]),
        (false, [Fault::HangsAndDoes, Fault::Refuses]),
        (true, [Fault::HangsAndDoes, Fault::Hangs]),
    ] {
        let world = World::with(&[web()], filters).await;
        // By hand, without the next boots.
        world.unit.lock().enabled = false;
        world.fault("enable", faults[0]);
        world.fault("disable", faults[1]);
        let why = world.fails(&[ssh()]).await;
        for part in [
            "systemctl did not answer",
            "may be filtered again at the next boot: systemctl disable failed",
            "the rules it had added stay: the next boot may filter",
        ] {
            assert!(why.contains(part), "{part}: {why}");
        }
        assert!(world.unit.lock().enabled && world.bench.next_boot_opens(22));
        assert_eq!(world.loaded() == Loaded::Missing, !filters);
        assert_eq!(world.rules(), ["inbound-ssh-22", "web"]);
    }
}

/// Somebody has loaded the table and has not enabled the unit. A step that
/// fails late leaves it so.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_that_fails_over_a_table_without_a_next_boot_leaves_it_without() {
    for Break { what, breaks, says } in all_breaks() {
        let world = World::with(&[web()], true).await;
        world.unit.lock().enabled = false;
        breaks(&world);
        let why = world.fails(&[ssh(), names()]).await;
        assert!(why.contains(says), "{what}: {why}");
        assert!(matches!(world.loaded(), Loaded::Long(N, _)), "{what}");
        assert!(!world.unit.lock().enabled, "{what}");
        assert_eq!(world.rules(), ["web"], "{what}");
    }
}

/// The unit is enabled and its table is gone, after a restart of
/// nftables.service for example. The next boot would have filtered, and still
/// does. With the rules that were to be there, whatever has failed.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_that_fails_leaves_the_setting_for_the_next_boot() {
    for Break { what, breaks, says } in all_breaks() {
        let world = World::with(&[web()], false).await;
        world.unit.lock().enabled = true;
        breaks(&world);
        let why = world.fails(&[ssh()]).await;
        assert!(why.contains(says), "{what}: {why}");
        assert_eq!(world.loaded(), Loaded::Missing, "{what}");
        assert_eq!(world.rules(), ["inbound-ssh-22", "web"], "{what}");
        let enabled = world.unit.lock().enabled;
        let lost = why.contains("the next boot may not filter any more, as it would have");
        assert!(enabled || lost, "{what}: {why}");
        assert_eq!(lost, what.starts_with("links"), "{what}: {why}");
        let stay = "the rules it had added stay: the next boot ";
        assert!(why.contains(stay), "{what}: {why}");
    }
}

/// Nobody can tell whether the table is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_table_that_cannot_be_read_keeps_the_rules() {
    let world = World::with(&[web()], false).await;
    let hold = world.hold_the_next_load();
    let kept = [ssh()];
    let deafen = async {
        world.is_loading().await;
        world.bench.fake.lock().deaf = true;
        drop(hold);
    };
    let (why, ()) = tokio::join!(world.fails(&kept), deafen);
    assert!(why.contains("could not be read"), "{why}");
    assert!(why.contains("the rules it had added stay"), "{why}");
    assert!(world.is_off(), "the unit is disabled all the same");
    assert_eq!(world.rules(), ["inbound-ssh-22", "web"]);
}

/// On a read-only /etc `disable --now` stops nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_table_the_unit_leaves_behind_is_deleted() {
    let world = World::with(&[web()], false).await;
    world.fault("enable", Fault::Refuses);
    world.fault("disable", Fault::Refuses);
    let why = world.fails(&[ssh()]).await;
    assert_eq!(world.loaded(), Loaded::Missing);
    assert_eq!(world.rules(), ["inbound-ssh-22", "web"]);
    assert!(
        why.contains("again at the next boot: systemctl disable failed"),
        "{why}"
    );

    // And when nft cannot do it either, SSH keeps its rule.
    let world = World::with(&[web()], false).await;
    world.fault("enable", Fault::Refuses);
    world.fault("disable", Fault::Refuses);
    world.unit.lock().stuck = true;
    let why = world.fails(&[ssh()]).await;
    assert!(why.contains("Device or resource busy"), "{why}");
    assert_eq!(world.rules(), ["inbound-ssh-22", "web"]);
    assert!(world.bench.kernel_opens(22));
}

/// The administrator changed `queue_num` and gave the unit a file of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_copy_without_the_chain_is_enough() {
    let world = World::with(&[], false).await;
    world.unit.lock().sends_to = None;
    world.on(&[ssh()]).await.unwrap();
    assert_eq!(world.loaded(), Loaded::Copy);
    assert!(world.unit.lock().enabled && world.bench.next_boot_opens(22));
}

/// The control socket is there a moment before the queues.
#[tokio::test(flavor = "multi_thread")]
async fn a_daemon_that_is_still_starting_does_not_switch() {
    let (policy, engine, store) = daemon(&[web()]);
    let router = PromptRouter::new(policy, crate::stats::Stats::new(), mpsc::channel().0);
    let machine = Arc::new(Computer(Mutex::new(computer())));
    let bench = Bench::over(&engine, &store, Loaded::Missing, NEVER);
    let outside = Outside::new(&Files::default(), Duration::ZERO);
    let world = World::around(bench, &engine, &store, router, machine, false, outside);
    let why = world.fails(&[ssh()]).await;
    assert!(why.contains("still starting"), "{why}");
    assert!(world.is_off() && world.rules() == ["web"]);
    let why = world.switch.cannot_ask(false).unwrap();
    assert!(why.contains("still starting"), "{why}");
}

/// Nothing writes the kernel rules, so nothing is tried.
#[tokio::test]
async fn a_daemon_that_filters_nothing_has_no_switch() {
    let (policy, engine, store) = daemon(&[web()]);
    let router = PromptRouter::new(policy, crate::stats::Stats::new(), mpsc::channel().0);
    let switch = Switch::with(
        engine,
        store,
        router,
        Q,
        Arc::new(Computer(Mutex::new(computer()))),
        Tools {
            systemctl: Box::new(|_| panic!("asked systemctl")),
            nft: Box::new(|_, _| panic!("asked nft")),
            checked: PathBuf::new(),
            sync_links: Box::new(|| panic!("wrote to disk")),
            monotonic: Box::new(|| panic!("looked at the clock")),
            installation: Installation::new(Box::new(Files::default()), true),
        },
    );
    let refused = switch.on(0, |_| Ok(vec![ssh()]), Agreed::default()).await;
    assert!(matches!(refused, Err(NotOn::Refused(why)) if why.contains("--dry-run")));
}

/// Two calls at once, and one whose caller has gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_switch_runs_to_its_end_and_alone() {
    let world = World::with(&[web()], false).await;
    let hold = world.hold_the_next_load();
    let loads = |n| {
        let unit = world.unit.clone();
        let done = move |_: &Bench| unit.lock().loads.len() == n;
        world.bench.wait_for("a load", done)
    };
    // The client hangs up while systemctl runs.
    let switch = world.switch.clone();
    let first =
        tokio::spawn(async move { switch.on(0, |_| Ok(vec![ssh()]), Agreed::default()).await });
    loads(1).await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    // One that gives up before its turn has done nothing.
    let waiting = tokio::time::timeout(Duration::from_millis(50), world.switch.off());
    assert!(waiting.await.is_err());
    let switch = world.switch.clone();
    let second = tokio::spawn(async move { switch.off().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(world.unit.lock().did().len(), 1, "they take turns");
    drop(hold);
    second.await.unwrap().unwrap();
    let unit = world.unit.lock();
    let verbs: Vec<_> = unit
        .did()
        .iter()
        .map(|c| c.split(' ').next().unwrap())
        .collect();
    assert_eq!(
        verbs,
        ["reload-or-restart", "enable", "disable", "reset-failed"]
    );
    drop(unit);
    // The rules are the user's now: Off leaves them.
    assert!(world.is_off());
    assert_eq!(world.rules(), ["inbound-ssh-22", "web"]);
}

/// Somebody else edits the rules while systemctl runs.
#[tokio::test(flavor = "multi_thread")]
async fn other_changes_of_the_rules_do_not_wait_for_a_switch() {
    let world = World::with(&[web()], true).await;
    let hold = world.hold_the_next_load();
    let kept = [ssh()];
    let others = async {
        world.is_loading().await;
        let started = std::time::Instant::now();
        let web = world.engine().snapshot().rules.into_iter();
        let web = web
            .filter(|r| r.name == "web")
            .map(|r| r.id)
            .next()
            .unwrap();
        let closes = world.bench.change(Change::Delete(web)).await.unwrap_err();
        assert!(format!("{closes:#}").contains("switching on"), "{closes:#}");
        let opens = Change::Upsert(vec![names()]);
        world.bench.change(opens).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(4));
        // A reload of the policy writes the kernel rules again, and must not
        // hide the number in the file from the check.
        world.unit.lock().sends_to = Some(7);
        world.bench.writer().rewrite();
        world.bench.writer().arrived_on_first_queue();
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(hold);
    };
    let (why, ()) = tokio::join!(world.fails(&kept), others);
    assert!(why.contains("queue 0"), "{why}");
    // What the others did stays, and only the rule of this switch goes.
    assert_eq!(world.rules(), ["inbound-mdns", "web"]);
    assert!(world.is_on());
}

/// The rules are checked as they are when the new ones are stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_that_goes_before_the_store_is_missed() {
    let world = World::with(&[ssh()], false).await;
    let (engine, store) = (world.engine().clone(), world.switch.0.store.clone());
    let meanwhile = move |_: &Reachable| {
        let _mutation = engine.lock_mutations();
        let id = engine.snapshot().rules[0].id;
        apply(&engine, &store, Change::Delete(id)).unwrap();
        Ok(vec![web()])
    };
    let refused = world.switch.on(0, meanwhile, Agreed::default()).await;
    let Err(NotOn::Losses(losses)) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(losses[0].kind, LossKind::SshPort(22));
    assert!(world.rules().is_empty() && world.unit.lock().commands.is_empty());
}

/// The daemon is stopped while systemctl runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_in_the_middle_leaves_the_file_for_the_next_boot() {
    let world = World::with(&[web()], false).await;
    let hold = world.hold_the_next_load();
    let kept = [ssh()];
    let stop = async {
        world.is_loading().await;
        assert!(!world.bench.file().exists());
        world.bench.writer().stop().await;
        assert!(world.bench.next_boot_opens(22) && world.bench.next_boot_opens(8080));
        drop(hold);
    };
    let (why, ()) = tokio::join!(world.fails(&kept), stop);
    assert!(why.contains(WRITER_GONE), "{why}");
    // Off again, and SSH keeps a rule nobody could take back.
    assert!(!world.unit.lock().enabled);
    assert_eq!(world.rules(), ["inbound-ssh-22", "web"]);
}

fn program(name: &str, action: Action, from: Option<SrcNet>) -> Rule {
    let rule = rule(action, |scope| {
        scope.exe_path = Some("/home/u/game".into());
        scope.uid = Some(1000);
        scope.src_net = from;
    });
    Rule {
        name: name.into(),
        ..rule
    }
}

/// A listener that is kept open gets the rule of a button, which takes the
/// place of the last answer about the same program.
#[tokio::test(flavor = "multi_thread")]
async fn earlier_answers_go_and_come_back_with_the_switch() {
    let block = program("block", Action::Deny, None);
    let old = program("old", Action::Allow, Some(SrcNet::Local));
    let allow = program("new", Action::Allow, Some(SrcNet::Any));
    let blocked_port = Rule {
        name: "button-in-tcp-22".into(),
        action: Action::Deny,
        ..ssh()
    };
    let before = [block, old, blocked_port, web()];
    let world = World::with(&before, false).await;
    world.on(&[allow.clone(), ssh()]).await.unwrap();
    assert_eq!(world.rules(), ["inbound-ssh-22", "new", "web"]);

    let world = World::with(&before, false).await;
    world.fault("enable", Fault::Refuses);
    world.fails(&[allow.clone(), ssh()]).await;
    assert_eq!(world.rules(), ["block", "button-in-tcp-22", "old", "web"]);

    // Somebody blocks the program meanwhile. The old Allow stays away.
    let without_ssh = Reachable {
        ssh: SshPorts::default(),
        ..seen(Vec::new())
    };
    let world = World::on_computer(&before[1..3], false, without_ssh).await;
    let hold = world.hold_the_next_load();
    world.fault("enable", Fault::Refuses);
    let kept = [allow];
    let blocks = async {
        world.is_loading().await;
        let block = Change::Upsert(vec![program("fresh block", Action::Deny, None)]);
        world.bench.change(block).await.unwrap();
        drop(hold);
    };
    tokio::join!(world.fails(&kept), blocks);
    assert_eq!(world.rules(), ["button-in-tcp-22", "fresh block"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn off_takes_the_table_out_and_leaves_the_rules() {
    let world = World::with(&[], false).await;
    world.on(&[ssh()]).await.unwrap();
    // What the switch has done is known, also when systemctl says nothing.
    world.fault("is-enabled", Fault::Hangs);
    assert!(world.switch.facts().await.at_boot);
    world.switch.off().await.unwrap();
    assert!(!world.switch.facts().await.at_boot);
    assert!(world.is_off());
    assert_eq!(world.rules(), ["inbound-ssh-22"]);
    assert!(world.bench.next_boot_opens(22));
    // Off already.
    world.switch.off().await.unwrap();

    // The setting stays, and the caller learns of it. When systemctl does not
    // say anything any more, the setting is not taken for gone.
    for fault in [Fault::Refuses, Fault::Hangs] {
        for says_nothing in [false, true] {
            let world = World::with(&[ssh()], true).await;
            world.fault("disable", fault);
            if says_nothing {
                world.fault("is-enabled", fault);
            }
            let why = world.switch.off().await.unwrap_err();
            let reason = why.strip_prefix(cfc_proto::OFF_UNTIL_BOOT);
            let reason = reason.expect("the clients look for it");
            assert!(reason.starts_with("systemctl disable failed"), "{why}");
            assert_eq!(world.loaded(), Loaded::Missing);
            let facts = world.switch.facts().await;
            assert!(facts.at_boot && facts.report.unwrap().state == State::Off);
        }
    }

    // The table stays, or nobody can tell.
    let world = World::with(&[ssh()], true).await;
    world.fault("disable", Fault::Lies);
    world.unit.lock().stuck = true;
    let why = world.switch.off().await.unwrap_err();
    assert!(why.contains("Device or resource busy"), "{why}");
    let world = World::with(&[ssh()], true).await;
    world.bench.fake.lock().deaf = true;
    let why = world.switch.off().await.unwrap_err();
    assert!(why.contains("could not be read"), "{why}");
}

/// The kernel has dropped the connections that waited, so nobody needs to be
/// asked about them.
#[tokio::test(flavor = "multi_thread")]
async fn off_ends_the_questions_about_incoming_connections() {
    let (policy, engine, store) = daemon(&[]);
    let (worker, outcomes) = mpsc::channel();
    let router = PromptRouter::new(policy, crate::stats::Stats::new(), worker);
    let shows_inbound = cfc_proto::v1::SubscribeRequest {
        inbound: true,
        ..Default::default()
    };
    let _ui = router.subscribe_as(1000, true, shows_inbound);
    let pump = router.spawn_inbound_pump();
    for (id, direction) in [(1, Direction::Inbound), (2, Direction::Outbound)] {
        let mut conn = crate::blocked::tests::call("192.168.1.20", Protocol::Tcp, 8000, Some(1000));
        conn.direction = direction;
        let program = crate::blocked::tests::tool(1000, id as usize);
        let question = PromptRequest::new(id, conn, program, None);
        pump.send(question).await.unwrap();
    }
    let machine = Arc::new(Computer(Mutex::new(computer())));
    let world = World::over(&engine, &store, router.clone(), machine, true).await;
    world
        .bench
        .wait_for("the questions", |_| {
            router.is_pending(1) && router.is_pending(2)
        })
        .await;

    // Not while the table is still there.
    world.fault("disable", Fault::Lies);
    world.unit.lock().stuck = true;
    world.switch.off().await.unwrap_err();
    assert!(router.is_pending(1));

    world.unit.lock().stuck = false;
    world.switch.off().await.unwrap();
    assert!(!router.is_pending(1) && router.is_pending(2));
    let ended = outcomes.try_recv().unwrap();
    let refused = PromptOutcome::RefuseAll {
        verdict: cfc_core::Verdict::from_policy(Action::Deny),
        quiet: false,
    };
    let expected = RouterMessage::Outcome {
        prompt_id: 1,
        outcome: refused,
    };
    assert_eq!(ended, expected);
    assert!(outcomes.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_facts_come_from_the_kernel_and_the_unit() {
    let world = World::with(&[], true).await;
    world.unit.lock().ruleset = r#"{"nftables": [{"chain": {"family": "inet",
        "table": "firewalld", "name": "i", "hook": "input", "policy": "drop"}}]}"#
        .into();
    let facts = world.switch.facts().await;
    assert!(facts.at_boot && facts.other_firewalls == ["firewalld"]);
    let report = facts.report.unwrap();
    assert!(report.state == State::On && report.kernel_filter);

    // Nobody answers: no old answer in place of one, except for what only the
    // switch and an administrator change.
    world.fault("is-enabled", Fault::Hangs);
    world.unit.lock().ruleset = "Error".into();
    world.bench.fake.lock().deaf = true;
    let facts = world.switch.facts().await;
    assert!(facts.at_boot && facts.other_firewalls.is_empty());
    assert!(matches!(facts.report.unwrap().state, State::Unknown(_)));
}
