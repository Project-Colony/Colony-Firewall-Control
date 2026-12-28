//! The writer against a stand-in for nft that keeps a table, answers in the
//! JSON of nft and can be told to refuse, hang or die.

use super::*;
use crate::config::DefaultPolicy;
use crate::inbound::table::tests as listing;
use crate::inbound::testing::{allow_port, deny, socket};
use crate::inbound::Transport::{Tcp, Udp};
use crate::rule_change::{apply, Change, Changed};
use crate::storage::{EventRow, RuleStore};
use cfc_core::{Protocol, RuleSet};
use ipnet::IpNet;
use serde_json::{json, Value};
use std::process::ExitStatus;

pub(crate) const Q: u16 = 0;
pub(crate) const N: u16 = 3324;

/// A look that never comes by itself after the one at the start.
pub(crate) const NEVER: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Loaded {
    Missing,
    /// A local copy of the shipped file, without the chain `judge`.
    Copy,
    Shipped(u16),
    Long(u16, String),
    Short(u16, String),
}

/// One text that nft was given, with what was true at that moment.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    at: std::time::Instant,
    text: String,
    /// The file for the next boot.
    file: Option<String>,
    /// The names of the stored rules.
    stored: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct Fake {
    pub(crate) loaded: Loaded,
    refuse_long: bool,
    pub(crate) refuse_all: bool,
    hang: bool,
    /// How long each command takes.
    takes: Duration,
    /// How many of the next commands die of a signal.
    signals: u32,
    pub(crate) open_excess: u64,
    /// Whether nft can list anything.
    pub(crate) deaf: bool,
    /// Whether nft lists the tables and cannot list ours.
    pub(crate) deaf_to_ours: bool,
    /// Somebody deletes the table that the unit has loaded, right before the
    /// next write.
    pub(crate) vanishes: bool,
    /// Listed in place of `loaded`, until the next write.
    listed: Option<String>,
    writes: Vec<Seen>,
    /// Nothing adds UDP callers at the moment.
    seen_is_empty: bool,
    /// How many texts came while something did.
    streams_left: usize,
}

fn refused(line: &str) -> Failed {
    Failed::Nft {
        status: ExitStatus::from_raw(1 << 8),
        stderr: format!("/dev/stdin:1:1-2: Error: {line}\nflush chain\n^^\n"),
    }
}

/// The elements of one set in a text, as nft lists them.
fn elements(text: &str, set: &str) -> Value {
    let start = format!("add element inet {TABLE} {set} {{ ");
    let line = text.lines().find_map(|line| line.strip_prefix(&start));
    let list = line.map_or(Vec::new(), |line| {
        let list = line.strip_suffix(" }").unwrap();
        list.split(", ").collect()
    });
    let element = |element: &str| {
        let parts: Vec<&str> = element.split(" . ").collect();
        let mut key = vec![json!(parts[0]), json!(parts[1].parse::<u16>().unwrap())];
        if let Some(net) = parts.get(2) {
            let net: IpNet = net.parse().unwrap();
            key.push(if net.prefix_len() == net.max_prefix_len() {
                json!(net.addr())
            } else {
                json!({"prefix": {"addr": net.network(), "len": net.prefix_len()}})
            });
        }
        json!({ "concat": key })
    };
    list.into_iter().map(element).collect()
}

impl Fake {
    fn run(&mut self, args: &[&str], input: &str, seen: Seen) -> Result<String, Failed> {
        let is_write = args == ["-f", "-"];
        if is_write {
            self.writes.push(seen);
        }
        if self.signals > 0 {
            self.signals -= 1;
            return Err(Failed::Nft {
                status: ExitStatus::from_raw(15),
                stderr: String::new(),
            });
        }
        if self.hang {
            return Err(Failed::Run(anyhow::anyhow!("nft did not finish")));
        }
        if is_write && self.vanishes && matches!(self.loaded, Loaded::Shipped(_)) {
            self.loaded = Loaded::Missing;
        }
        let missing = matches!(self.loaded, Loaded::Missing);
        if args == ["flush", "chain", "inet", TABLE, "seen"] {
            self.seen_is_empty = matches!(self.loaded, Loaded::Long(..));
            return match self.seen_is_empty {
                true => Ok(String::new()),
                false => Err(refused("No such file or directory")),
            };
        }
        if is_write {
            let adds = matches!(self.loaded, Loaded::Long(..)) && !self.seen_is_empty;
            self.streams_left += usize::from(adds);
            let long = input.contains("chain excess {");
            if missing || self.loaded == Loaded::Copy {
                return Err(refused("Could not process rule: No such file or directory"));
            }
            if self.refuse_all || long && self.refuse_long {
                // What a missing module looks like.
                return Err(refused("Could not process rule: No such file or directory"));
            }
            self.listed = None;
            self.seen_is_empty = false;
            let last = input.rsplit_once("queue num ").unwrap().1;
            let queue = last.split_whitespace().next().unwrap().parse().unwrap();
            self.loaded = if long {
                Loaded::Long(queue, input.into())
            } else {
                Loaded::Short(queue, input.into())
            };
            return Ok(String::new());
        }
        if self.deaf {
            return Err(refused("Operation not permitted"));
        }
        match args {
            ["-j", "-t", "list", "table", "inet", TABLE] if self.deaf_to_ours => {
                Err(refused("Could not process rule: Invalid argument"))
            }
            ["-j", "-t", "list", "table", "inet", TABLE] if self.listed.is_some() => {
                Ok(self.listed.clone().unwrap())
            }
            ["-j", "-t", "list", "table", "inet", TABLE] => match &self.loaded {
                Loaded::Missing => Err(refused("No such file or directory")),
                Loaded::Copy => Ok(listing::shipped(Q).replace("judge", "mine")),
                Loaded::Shipped(queue) => Ok(listing::shipped(*queue)),
                Loaded::Long(queue, _) => Ok(listing::full(*queue, self.open_excess)),
                Loaded::Short(queue, _) => Ok(listing::short(*queue)),
            },
            ["-j", "-t", "list", "tables"] => Ok(listing::tables(if missing {
                &["colony_firewall"]
            } else {
                &["colony_firewall", TABLE]
            })),
            ["-j", "list", "set", "inet", TABLE, set] => match &self.loaded {
                Loaded::Long(_, text) | Loaded::Short(_, text) => {
                    Ok(listing::set_listing(set, elements(text, set)))
                }
                _ => Err(refused("No such file or directory")),
            },
            other => panic!("nft was asked something new: {other:?}"),
        }
    }
}

pub(crate) struct Bench {
    folder: tempfile::TempDir,
    engine: Engine,
    store: RuleStore,
    pub(crate) fake: Arc<Mutex<Fake>>,
    pub(crate) host: Arc<Mutex<Host>>,
    events: tokio::sync::mpsc::Receiver<EventRow>,
    task: tokio::task::JoinHandle<()>,
}

/// A policy, and an engine and a store with these rules.
pub(crate) fn daemon(rules: &[Rule]) -> (crate::decision::SharedPolicy, Engine, RuleStore) {
    let store = RuleStore::open_in_memory().unwrap();
    store.apply_rules(rules, false).unwrap();
    let policy = Arc::new(parking_lot::RwLock::new(DefaultPolicy::default()));
    let rules = RuleSet {
        rules: rules.to_vec(),
    };
    (policy.clone(), Engine::new(rules, policy), store)
}

impl Bench {
    /// A daemon with these rules over this table.
    fn new(rules: &[Rule], loaded: Loaded, look_every: Duration) -> Self {
        let (_, engine, store) = daemon(rules);
        Self::over(&engine, &store, loaded, look_every)
    }

    /// The writer of a daemon that has these already.
    pub(crate) fn over(
        engine: &Engine,
        store: &RuleStore,
        loaded: Loaded,
        look_every: Duration,
    ) -> Self {
        Self::prepared(engine, store, loaded, look_every, |_, _| {})
    }

    /// The same, after `prepare` has had a look at the computer.
    fn prepared(
        engine: &Engine,
        store: &RuleStore,
        loaded: Loaded,
        look_every: Duration,
        prepare: impl FnOnce(&mut Tools, &mut Host),
    ) -> Self {
        let folder = tempfile::tempdir().unwrap();
        let fake = Arc::new(Mutex::new(Fake {
            loaded,
            refuse_long: false,
            refuse_all: false,
            hang: false,
            takes: Duration::ZERO,
            signals: 0,
            open_excess: 0,
            deaf: false,
            deaf_to_ours: false,
            vanishes: false,
            listed: None,
            writes: Vec::new(),
            seen_is_empty: false,
            streams_left: 0,
        }));
        let host = Arc::new(Mutex::new(Host {
            networks: vec!["192.168.1.0/24".parse().unwrap()],
            sockets: Some(vec![socket(Tcp, 22, 0)]),
            unprivileged_from: 1024,
            ephemeral: (32768, 60999),
            ..Host::default()
        }));
        let file = folder.path().join("inbound-open.nft");
        let nft = {
            let (fake, store, file) = (fake.clone(), store.clone(), file.clone());
            move |args: &[&str], input: &str| {
                let takes = fake.lock().takes;
                std::thread::sleep(takes);
                let stored = store.snapshot().unwrap().rules.into_iter();
                let mut stored: Vec<String> = stored.map(|r| r.name).collect();
                stored.sort();
                let seen = Seen {
                    at: std::time::Instant::now(),
                    text: input.into(),
                    file: std::fs::read_to_string(&file).ok(),
                    stored,
                };
                fake.lock().run(args, input, seen)
            }
        };
        let mut tools = Tools {
            nft: Box::new(nft),
            host: Box::new({
                let host = host.clone();
                move || host.lock().clone()
            }),
            file,
            first_looks: Vec::new(),
            look_every,
        };
        prepare(&mut tools, &mut host.lock());
        let (sink, events) = EventSink::channel(8);
        let task = spawn_with(engine, Q, sink, tools);
        Self {
            folder,
            engine: engine.clone(),
            store: store.clone(),
            fake,
            host,
            events,
            task,
        }
    }

    /// The same, with the inbound queue bound and the first text written.
    async fn wired(rules: &[Rule]) -> Self {
        let (_, engine, store) = daemon(rules);
        Self::wired_over(&engine, &store).await
    }

    pub(crate) async fn wired_over(engine: &Engine, store: &RuleStore) -> Self {
        let bench = Self::over(engine, store, Loaded::Shipped(Q), NEVER);
        bench.writer().queue_bound();
        assert_eq!(bench.write().await.kernel, KernelWrite::Full);
        // The look at the start may still be running.
        bench.quiet().await;
        bench
    }

    /// `systemctl reload colony-firewall-nft-inbound`, without its file for
    /// the next boot.
    pub(crate) fn load_the_shipped_file(&self) {
        self.fake.lock().loaded = Loaded::Shipped(Q);
    }

    pub(crate) fn sends_to_the_inbound_queue(&self) -> bool {
        matches!(
            self.fake.lock().loaded,
            Loaded::Long(N, _) | Loaded::Short(N, _)
        )
    }

    /// Whether the kernel lets everyone reach this TCP port by itself when
    /// the daemon cannot answer.
    pub(crate) fn kernel_opens(&self, port: u16) -> bool {
        match &self.fake.lock().loaded {
            Loaded::Long(_, text) | Loaded::Short(_, text) => opens(text, port),
            _ => false,
        }
    }

    /// The same for a start in which the daemon fails.
    pub(crate) fn next_boot_opens(&self, port: u16) -> bool {
        opens(&self.file_text(), port)
    }

    /// Has nft refuse every text, or not any more.
    pub(crate) fn refuse(&self, yes: bool) {
        self.fake.lock().refuse_all = yes;
    }

    pub(crate) fn writer(&self) -> &Writer {
        self.engine.inbound_writer().unwrap()
    }

    async fn write(&self) -> Written {
        self.writer().write().await.expect("the task is gone")
    }

    /// As an RPC does it.
    pub(crate) async fn change(&self, change: Change) -> anyhow::Result<Changed> {
        let (engine, store) = (self.engine.clone(), self.store.clone());
        tokio::task::spawn_blocking(move || {
            let _mutation = engine.lock_mutations();
            apply(&engine, &store, change)
        })
        .await
        .unwrap()
    }

    pub(crate) fn file(&self) -> PathBuf {
        self.folder.path().join("inbound-open.nft")
    }

    pub(crate) fn file_text(&self) -> String {
        std::fs::read_to_string(self.file()).unwrap_or_default()
    }

    fn writes(&self) -> Vec<Seen> {
        self.fake.lock().writes.clone()
    }

    fn stored(&self) -> Vec<String> {
        let rules = self.store.snapshot().unwrap().rules;
        let mut names: Vec<String> = rules.into_iter().map(|r| r.name).collect();
        names.sort();
        names
    }

    pub(crate) async fn wait_for(&self, what: &str, mut done: impl FnMut(&Self) -> bool) {
        for _ in 0..1000 {
            if done(self) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{what}: {:#?}", self.fake.lock());
    }

    /// Waits until nothing has been written for longer than a write can be put
    /// off: the fifth of a second waits until that second is over.
    pub(crate) async fn quiet(&self) -> Vec<Seen> {
        loop {
            let before = self.writes().len();
            tokio::time::sleep(Duration::from_millis(1300)).await;
            if self.writes().len() == before {
                return self.writes();
            }
        }
    }
}

/// Whether a text, or the file, opens this port to everyone.
fn opens(text: &str, port: u16) -> bool {
    let listed = elements(text, "open");
    let wanted = json!({"concat": ["tcp", port]});
    listed.as_array().unwrap().contains(&wanted)
}

fn ssh() -> Rule {
    allow_port(Tcp, 22, None)
}

fn web() -> Rule {
    allow_port(Tcp, 8080, None)
}

/// "Block" for a program of a user.
fn block() -> Rule {
    let mut rule = deny();
    rule.scope.exe_path = Some("/home/u/game".into());
    rule.scope.uid = Some(1000);
    rule
}

/// Until the packet side says where inbound connections can go, the daemon
/// leaves the kernel as 0.11 did. The file is written all the same: it is for
/// the next boot.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_reaches_the_kernel_before_a_queue_is_announced() {
    let bench = Bench::new(
        &[ssh(), web()],
        Loaded::Shipped(Q),
        Duration::from_millis(50),
    );
    assert_eq!(bench.write().await.kernel, KernelWrite::Idle);
    bench.writer().arrived_on_first_queue();
    bench.writer().rewrite();
    let id = bench.engine.snapshot().rules[1].id;
    let done = bench.change(Change::Delete(id)).await.unwrap();
    assert_eq!((done.removed, done.note.as_str()), (1, ""));
    bench.writer().stop().await;
    assert!(bench.writes().is_empty());
    assert_eq!(bench.fake.lock().loaded, Loaded::Shipped(Q));
    assert!(opens(&bench.file_text(), 22) && !opens(&bench.file_text(), 8080));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bound_queue_gets_the_long_text_once() {
    use std::os::unix::fs::PermissionsExt as _;
    let bench = Bench::new(&[ssh()], Loaded::Shipped(Q), Duration::from_millis(50));
    bench.writer().queue_bound();
    bench
        .wait_for(
            "the long text",
            |b| matches!(&b.fake.lock().loaded, Loaded::Long(N, text) if opens(text, 22)),
        )
        .await;
    // Ten looks later: what nft lists equals what was written.
    assert_eq!(bench.quiet().await.len(), 1);
    let report = bench.writer().look().await.unwrap();
    assert_eq!(report.state, State::On);
    assert_eq!(report.judge, [Some(N)].into());
    assert!(report.kernel_filter);
    assert!(report.sets.open.contains(&(Tcp, 22)));
    // The file is for a start without a daemon, so it names the first queue.
    let file = bench.file_text();
    assert!(file.contains("queue num 0\n") && !file.contains("3324"));
    let mode = std::fs::metadata(bench.file()).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o600);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_look_repairs_the_table_and_the_file() {
    let bench = Bench::new(&[ssh()], Loaded::Shipped(Q), Duration::from_millis(100));
    bench.writer().queue_bound();
    let wired =
        |b: &Bench| matches!(&b.fake.lock().loaded, Loaded::Long(N, text) if opens(text, 22));
    bench.wait_for("the first text", wired).await;
    // Somebody reloaded the unit, or changed a set by hand.
    bench.fake.lock().loaded = Loaded::Shipped(Q);
    bench.wait_for("after a reload", wired).await;
    bench.fake.lock().loaded = Loaded::Long(N, String::new());
    bench.wait_for("after a change of a set", wired).await;
    bench.fake.lock().loaded = Loaded::Long(7, String::new());
    bench.wait_for("after another queue", wired).await;
    std::fs::remove_file(bench.file()).unwrap();
    bench
        .wait_for("the file", |b| opens(&b.file_text(), 22))
        .await;
}

/// A reload of the unit empties the chains and keeps the sets, and an
/// administrator can change one rule alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_look_checks_each_chain_that_queues() {
    let bench = Bench::wired(&[ssh()]).await;
    let queues_to_0 = |chain: &str| {
        let mut table: Value = serde_json::from_str(&listing::full(N, 0)).unwrap();
        for object in table["nftables"].as_array_mut().unwrap() {
            if object["rule"]["chain"] != chain {
                continue;
            }
            for statement in object["rule"]["expr"].as_array_mut().unwrap() {
                if statement["queue"].is_object() {
                    statement["queue"]["num"] = json!(0);
                }
            }
        }
        table.to_string()
    };
    for chain in ["judge", "ask"] {
        let before = bench.writes().len();
        bench.fake.lock().listed = Some(queues_to_0(chain));
        bench.writer().look().await.unwrap();
        assert_eq!(bench.quiet().await.len(), before + 1, "{chain}");
        bench.writer().look().await.unwrap();
        assert_eq!(bench.quiet().await.len(), before + 1, "{chain}");
    }
    // The short text over the long one: `ask` is still there, and nothing
    // leads to it.
    bench.fake.lock().refuse_long = true;
    assert!(matches!(bench.write().await.kernel, KernelWrite::Short(_)));
    {
        let mut fake = bench.fake.lock();
        (fake.refuse_long, fake.listed) = (false, Some(listing::full(N, 0)));
    }
    bench.writer().look().await.unwrap();
    bench.quiet().await;
    assert!(matches!(bench.fake.lock().loaded, Loaded::Long(N, _)));
}

/// The networks of this computer, and who listens on it, change without any
/// rule doing so.
#[tokio::test(flavor = "multi_thread")]
async fn a_look_follows_the_network() {
    let ssh = allow_port(Tcp, 22, Some("local"));
    let bench = Bench::new(&[ssh], Loaded::Shipped(Q), Duration::from_millis(100));
    bench.writer().queue_bound();
    bench
        .wait_for("the first network", |b| {
            b.file_text().contains("tcp . 22 . 192.168.1.0/24")
        })
        .await;
    bench.host.lock().networks = vec!["10.7.0.0/16".parse().unwrap()];
    bench
        .wait_for("the next one", |b| {
            matches!(&b.fake.lock().loaded, Loaded::Long(N, text)
                if text.contains("tcp . 22 . 10.7.0.0/16") && !text.contains("192.168.1.0"))
        })
        .await;
}

/// A reload of the unit puts the shipped file back, and everything arrives on
/// the first queue. One write puts it right; a table that cannot be written
/// gets no more than one try every five seconds.
#[tokio::test(flavor = "multi_thread")]
async fn a_packet_on_the_first_queue_asks_for_one_write() {
    let bench = Bench::wired(&[ssh()]).await;
    let before = bench.quiet().await.len();
    bench.fake.lock().loaded = Loaded::Shipped(Q);
    for _ in 0..50 {
        bench.writer().arrived_on_first_queue();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(bench.quiet().await.len(), before + 1);
    assert!(matches!(bench.fake.lock().loaded, Loaded::Long(N, _)));
}

/// Without the inbound queue they belong on the first one.
#[tokio::test(flavor = "multi_thread")]
async fn a_queue_that_could_not_be_bound_sends_everything_to_the_first() {
    let left_by_an_earlier_run = Loaded::Long(N, String::new());
    let bench = Bench::new(&[ssh()], left_by_an_earlier_run, Duration::from_millis(50));
    bench.writer().queue_failed();
    bench
        .wait_for(
            "the short text",
            |b| matches!(&b.fake.lock().loaded, Loaded::Short(Q, text) if opens(text, 22)),
        )
        .await;
    bench.writer().arrived_on_first_queue();
    assert_eq!(bench.quiet().await.len(), 1);
    let report = bench.writer().look().await.unwrap();
    assert_eq!(report.state, State::On);
    assert!(!report.kernel_filter);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kernel_without_the_modules_gets_the_short_text() {
    let bench = Bench::new(&[ssh()], Loaded::Shipped(Q), Duration::from_millis(100));
    bench.fake.lock().refuse_long = true;
    bench.writer().queue_bound();
    let written = bench.write().await;
    assert!(matches!(&written.kernel, KernelWrite::Short(why) if why.contains("Error:")));
    assert!(matches!(&bench.fake.lock().loaded, Loaded::Short(N, text) if opens(text, 22)));
    assert!(!bench.writer().look().await.unwrap().kernel_filter);
    // The long one is tried again, for a kernel whose lock was held.
    bench.fake.lock().refuse_long = false;
    bench
        .wait_for("the long text", |b| {
            matches!(b.fake.lock().loaded, Loaded::Long(N, _))
        })
        .await;
    assert!(bench.writer().look().await.unwrap().kernel_filter);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kernel_that_refuses_both_texts_keeps_its_table() {
    let bench = Bench::new(&[ssh()], Loaded::Shipped(Q), NEVER);
    bench.fake.lock().refuse_all = true;
    bench.writer().queue_bound();
    let written = bench.write().await;
    assert!(matches!(written.kernel, KernelWrite::Refused(_)));
    assert_eq!(bench.fake.lock().loaded, Loaded::Shipped(Q));
}

/// `systemctl kill` and a stop signal the children of the daemon as well.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_that_died_of_a_signal_is_run_once_more() {
    let bench = Bench::wired(&[ssh()]).await;
    bench.fake.lock().signals = 1;
    let before = bench.writes().len();
    assert_eq!(bench.write().await.kernel, KernelWrite::Full);
    assert_eq!(bench.writes().len(), before + 1);
    assert_eq!(bench.fake.lock().streams_left, 0, "emptied the second time");
    // The command that empties `seen` twice, and the first text once.
    bench.fake.lock().signals = 3;
    let before = bench.writes().len();
    assert_eq!(bench.write().await.kernel, KernelWrite::Full);
    assert_eq!(bench.writes().len(), before + 2);
    // Six deaths: twice for that command and for each text.
    bench.fake.lock().signals = 6;
    let before = bench.writes().len();
    assert!(matches!(
        bench.write().await.kernel,
        KernelWrite::Refused(_)
    ));
    assert_eq!(bench.writes().len(), before + 4);
}

/// The file, the kernel, the store, the kernel again.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_closes_a_port_reaches_the_kernel_before_the_store() {
    let web = web();
    let bench = Bench::wired(&[ssh(), web.clone()]).await;
    let before = bench.quiet().await.len();
    let done = bench.change(Change::Delete(web.id)).await.unwrap();
    assert_eq!((done.removed, done.note.as_str()), (1, ""));
    assert_eq!(bench.engine.rule_count(), 1);
    let writes = bench.quiet().await.split_off(before);
    assert_eq!(writes.len(), 2, "{writes:#?}");
    // The daemon still accepts by the old rules between the two.
    assert_eq!(bench.fake.lock().streams_left, 0, "each ends the streams");
    for write in &writes {
        assert!(opens(&write.text, 22) && !opens(&write.text, 8080));
        assert!(!opens(write.file.as_ref().unwrap(), 8080), "the file first");
    }
    assert_eq!(writes[0].stored.len(), 2, "the kernel before the store");
    assert_eq!(writes[1].stored.len(), 1, "and again after it");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_that_shuts_a_network_out_closes_too() {
    let bench = Bench::wired(&[ssh()]).await;
    let before = bench.quiet().await.len();
    let mut ban = deny();
    ban.scope.src_net = Some("203.0.113.0/24".parse().unwrap());
    ban.scope.dst_port = Some(22);
    bench.change(Change::Upsert(vec![ban])).await.unwrap();
    let writes = bench.quiet().await.split_off(before);
    assert_eq!(writes.len(), 2, "{writes:#?}");
    assert_eq!(writes[0].stored, ["open 22"]);
    assert!(writes[0]
        .text
        .contains("shut4 { tcp . 22 . 203.0.113.0/24 }"));
}

/// An Allow opens nothing that was not wanted, so it is stored first.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_opens_a_port_is_stored_first() {
    let bench = Bench::wired(&[ssh()]).await;
    let before = bench.quiet().await.len();
    bench.change(Change::Upsert(vec![web()])).await.unwrap();
    let writes = bench.quiet().await.split_off(before);
    assert_eq!(writes.len(), 1, "{writes:#?}");
    assert_eq!(writes[0].stored.len(), 2);
    assert!(opens(&writes[0].text, 8080));
}

/// The sets stay as they are, and the text is written all the same: emptying
/// `seen` is what ends a UDP stream that the program receives already.
#[tokio::test(flavor = "multi_thread")]
async fn every_change_of_an_inbound_rule_is_written() {
    let bench = Bench::wired(&[ssh()]).await;
    let before = bench.quiet().await.len();
    let mut rule = block();
    bench
        .change(Change::Upsert(vec![rule.clone()]))
        .await
        .unwrap();
    assert_eq!(bench.quiet().await.len(), before + 1);
    rule.enabled = false;
    bench
        .change(Change::Upsert(vec![rule.clone()]))
        .await
        .unwrap();
    assert_eq!(bench.quiet().await.len(), before + 2);
    // Also when somebody changes the engine without going through `apply`.
    bench.engine.remove_rule(rule.id);
    assert_eq!(bench.quiet().await.len(), before + 3);

    let mut outbound = deny();
    outbound.scope.direction = None;
    outbound.scope.dst_port = Some(22);
    bench
        .change(Change::Upsert(vec![outbound.clone()]))
        .await
        .unwrap();
    // A hit on an inbound rule is no change of it.
    bench.engine.count_hit(bench.engine.snapshot().rules[0].id);
    bench.change(Change::Delete(outbound.id)).await.unwrap();
    assert_eq!(bench.quiet().await.len(), before + 3, "outbound rules");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rule_whose_time_is_over_is_written_out() {
    let mut timed = web();
    timed.duration = cfc_core::Duration::Seconds(1);
    timed.created_at = chrono::Utc::now() - chrono::Duration::seconds(5);
    let bench = Bench::wired(&[ssh(), timed]).await;
    let before = bench.quiet().await.len();
    let done = bench.change(Change::Expire).await.unwrap();
    assert_eq!(done.removed, 1);
    assert_eq!(bench.stored(), ["open 22"]);
    assert_eq!(bench.quiet().await.len(), before + 1);
}

/// Import with "replace": what it drops closes, what it brings opens.
#[tokio::test(flavor = "multi_thread")]
async fn a_replacement_closes_what_it_leaves_out() {
    let bench = Bench::wired(&[ssh(), web()]).await;
    let before = bench.quiet().await.len();
    let dns = allow_port(Udp, 53, None);
    let change = Change::Replace(vec![ssh(), dns]);
    assert_eq!(bench.change(change).await.unwrap().removed, 2);
    let writes = bench.quiet().await.split_off(before);
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0].stored, ["open 22", "open 8080"]);
    assert!(!opens(&writes[0].text, 8080));
    assert_eq!(bench.stored(), ["open 22", "open 53"]);
}

/// The user must not read that a port is closed while the kernel keeps it
/// open.
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_the_kernel_refuses_is_refused() {
    let web = web();
    let bench = Bench::wired(&[ssh(), web.clone()]).await;
    for failure in ["refused", "hung"] {
        {
            let mut fake = bench.fake.lock();
            fake.refuse_all = failure == "refused";
            fake.hang = failure == "hung";
        }
        let error = bench.change(Change::Delete(web.id)).await.unwrap_err();
        let error = format!("{error:#}");
        assert!(error.starts_with("the kernel "), "{error}");
        assert_eq!(bench.stored().len(), 2, "{failure}");
        assert_eq!(bench.engine.rule_count(), 2, "{failure}");
        // The file goes back to the rules that stand.
        bench
            .wait_for("the file", |b| opens(&b.file_text(), 8080))
            .await;
    }
    // A change that opens a port is not held up by the kernel.
    bench
        .change(Change::Upsert(vec![allow_port(Tcp, 443, None)]))
        .await
        .unwrap();
    assert_eq!(bench.stored().len(), 3);
}

/// Another program keeps nf_tables busy, and every nft command runs into its
/// five seconds. The rules are locked for as long as one of them at most:
/// somebody may be answering a question about an outgoing connection, and that
/// gives up after ten.
#[tokio::test(flavor = "multi_thread")]
async fn a_hung_nft_holds_up_the_other_changes_for_five_seconds_only() {
    // The second time inbound filtering is off, and to find that out takes an
    // nft command as well.
    let runs = [Loaded::Shipped(Q), Loaded::Missing].map(|loaded| async move {
        let web = web();
        let bench = Bench::new(&[ssh(), web.clone()], loaded.clone(), NEVER);
        bench.writer().queue_bound();
        bench.write().await;
        {
            let mut fake = bench.fake.lock();
            (fake.hang, fake.takes) = (true, Duration::from_secs(5));
        }
        let start = std::time::Instant::now();
        let mut outbound = deny();
        outbound.scope.direction = None;
        let (look, removal, answer) = tokio::join!(
            bench.writer().look(),
            async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                bench.change(Change::Delete(web.id)).await
            },
            async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let done = bench.change(Change::Upsert(vec![outbound])).await;
                (done, start.elapsed())
            },
        );
        assert!(matches!(look.unwrap().state, State::Unknown(_)));
        let error = format!("{:#}", removal.unwrap_err());
        assert!(error.contains("within 5 seconds"), "{error}");
        answer.0.unwrap();
        assert!(answer.1 < Duration::from_secs(7), "{:?}", answer.1);
        assert_eq!(bench.engine.rule_count(), 3, "8080 is still open");

        // Nothing of the change that was given up stays behind.
        {
            let mut fake = bench.fake.lock();
            (fake.hang, fake.takes) = (false, Duration::ZERO);
        }
        let shipped = loaded != Loaded::Missing;
        bench
            .wait_for("the rules that stand", |b| {
                opens(&b.file_text(), 8080) && b.kernel_opens(8080) == shipped
            })
            .await;
        bench.quiet().await;
        assert!(opens(&bench.file_text(), 8080));
    });
    futures::future::join_all(runs).await;
}

/// The store refuses a hostname rule. The kernel has closed the port by then
/// and must open it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_the_store_refuses_is_undone_in_the_kernel() {
    let bench = Bench::wired(&[ssh()]).await;
    let before = bench.quiet().await.len();
    let mut named = deny();
    named.scope.dst_host = Some("example.org".into());
    named.scope.dst_port = Some(22);
    named.scope.protocol = Some(Protocol::Tcp);
    let error = bench.change(Change::Upsert(vec![named])).await.unwrap_err();
    assert!(format!("{error:#}").starts_with("storage: "), "{error:#}");
    let writes = bench.quiet().await.split_off(before);
    assert_eq!(writes.len(), 2);
    assert!(!opens(&writes[0].text, 22) && opens(&writes[1].text, 22));
    assert!(opens(&bench.file_text(), 22));
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_chain_to_write_to_a_removal_goes_on() {
    for loaded in [Loaded::Missing, Loaded::Copy] {
        let web = web();
        let bench = Bench::new(&[ssh(), web.clone()], loaded.clone(), NEVER);
        bench.writer().queue_bound();
        assert_eq!(bench.write().await.kernel, KernelWrite::NoChain);
        bench.change(Change::Delete(web.id)).await.unwrap();
        assert_eq!(bench.stored(), ["open 22"]);
        assert_eq!(bench.fake.lock().loaded, loaded);
        assert!(!opens(&bench.file_text(), 8080));
        let report = bench.writer().look().await.unwrap();
        let missing = loaded == Loaded::Missing;
        assert_eq!(report.state == State::Off, missing, "{report:?}");
        // Nobody can tell whether there is a chain, so there may be one.
        bench.fake.lock().deaf = true;
        let ssh = bench.engine.snapshot().rules[0].id;
        assert!(bench.change(Change::Delete(ssh)).await.is_err());
        let report = bench.writer().look().await.unwrap();
        assert!(matches!(report.state, State::Unknown(_)), "{report:?}");
    }
}

/// Makes every new file impossible while an old one can be renamed and deleted:
/// what a full disk does.
pub(crate) fn fill_the_disk(bench: &Bench) {
    fill_the_disk_beside(&bench.file());
}

pub(crate) fn fill_the_disk_beside(file: &Path) {
    let in_the_way = file.with_extension("nft.tmp");
    std::fs::create_dir(&in_the_way).unwrap();
    std::fs::write(in_the_way.join("full"), "").unwrap();
}

fn make_room(bench: &Bench) {
    std::fs::remove_dir_all(bench.file().with_extension("nft.tmp")).unwrap();
}

/// The old file is the only thing that keeps SSH open when the daemon fails at
/// the next start. It was deleted, so that it could not open the port again,
/// and a full btrfs has no room for a new one after that either.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_disk_refuses_what_closes_a_port_and_costs_no_file() {
    let web = web();
    let bench = Bench::wired(&[ssh(), web.clone()]).await;
    let before = bench.quiet().await.len();
    fill_the_disk(&bench);
    // One that opens a port is stored, and the old file stays.
    let done = bench.change(Change::Upsert(vec![allow_port(Tcp, 443, None)]));
    assert_eq!(done.await.unwrap().note, "");
    bench.quiet().await;
    let file = bench.file_text();
    assert!(opens(&file, 22) && opens(&file, 8080) && !opens(&file, 443));

    let mut off = web.clone();
    off.enabled = false;
    let stored = vec![deny()];
    let deleted = vec![web.id];
    for change in [
        Change::Delete(web.id),
        Change::Upsert(vec![off]),
        Change::Replace(vec![ssh()]),
        Change::Settle { stored, deleted },
    ] {
        let error = bench.change(change.clone()).await.unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("could not be written"), "{error}");
        assert_eq!(bench.stored(), ["open 22", "open 443", "open 8080"]);
        assert_eq!(bench.engine.rule_count(), 3, "{change:?}");
        assert_eq!(bench.file_text(), file, "{change:?}");
    }
    for write in &bench.quiet().await[before..] {
        assert!(opens(&write.text, 8080), "the kernel was not touched");
    }

    make_room(&bench);
    bench.change(Change::Delete(web.id)).await.unwrap();
    let file = bench.file_text();
    assert!(opens(&file, 22) && opens(&file, 443) && !opens(&file, 8080));
}

/// The same when nobody asks for it: the rules differ from those the file was
/// made from, and no change is there to refuse. A port too many until there is
/// room, and not SSH closed to everybody.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_disk_costs_no_file_without_a_user_either() {
    let web = web();
    let bench = Bench::wired(&[ssh(), web.clone()]).await;
    fill_the_disk(&bench);
    let file = bench.file_text();
    bench.engine.remove_rule(web.id);
    assert!(matches!(bench.write().await.file, FileWrite::Stale(_)));
    assert_eq!(bench.file_text(), file);
    assert!(!bench.kernel_opens(8080), "the table follows the rules");
    make_room(&bench);
    assert_eq!(bench.write().await.file, FileWrite::Written);
    assert!(bench.next_boot_opens(22) && !bench.next_boot_opens(8080));
}

/// There is room for the new file and then none for the database, as on a btrfs
/// that is full of data only. "Nothing was changed" has to be true of the file
/// as well, and it goes back without any room.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_the_store_refuses_on_a_full_disk_puts_the_file_back() {
    for is_lost in [false, true] {
        let (_, engine, store) = daemon(&[ssh()]);
        let bench = Bench::prepared(
            &engine,
            &store,
            Loaded::Shipped(Q),
            NEVER,
            move |tools, _| {
                let file = tools.file.clone();
                let nft = std::mem::replace(&mut tools.nft, Box::new(|_, _| unreachable!()));
                tools.nft = Box::new(move |args, input| {
                    let closes = args == ["-f", "-"] && !opens(input, 22);
                    if closes && !file.with_extension("nft.tmp").exists() {
                        fill_the_disk_beside(&file);
                        if is_lost {
                            std::fs::remove_file(aside(&file)).unwrap();
                        }
                    }
                    nft(args, input)
                });
            },
        );
        bench.writer().queue_bound();
        bench.write().await;
        let file = bench.file_text();
        assert!(opens(&file, 22));
        let mut named = deny();
        named.scope.dst_host = Some("example.org".into());
        named.scope.dst_port = Some(22);
        named.scope.protocol = Some(Protocol::Tcp);
        let error = bench.change(Change::Upsert(vec![named])).await.unwrap_err();
        let error = crate::rule_change::refusal(&error);
        let what = if is_lost { "no rule" } else { "nothing" };
        let start = format!("{what} was changed: storage: ");
        assert!(error.starts_with(&start), "{error}");
        // At once, and not some time after the answer.
        assert_eq!(bench.file_text() == file, !is_lost);
        assert_eq!(error.contains("could not be put back"), is_lost, "{error}");
        assert!(bench.kernel_opens(22));
        assert!(!aside(&bench.file()).exists() || is_lost);
    }
}

#[test]
fn a_full_disk_is_called_by_its_name() {
    let error = |code| why(&std::io::Error::from_raw_os_error(code));
    assert_eq!(error(libc::ENOSPC), "the disk is full");
    assert_eq!(error(libc::EDQUOT), "the disk is full");
    assert!(error(libc::EROFS).contains("ead-only file system"));
}

/// Loading the shipped file while the daemon runs: what it says must be
/// readable, whatever arrives meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_pause_leaves_the_shipped_file_to_be_read_back() {
    let bench = Bench::wired(&[ssh()]).await;
    let before = bench.writes().len();
    let paused = bench.writer().pause().await.unwrap();
    assert!(!bench.file().exists());
    // The unit, with a file for another daemon.
    bench.fake.lock().loaded = Loaded::Shipped(9);
    bench.writer().arrived_on_first_queue();
    bench.writer().rewrite();
    let report = bench.writer().look().await.unwrap();
    assert_eq!(bench.quiet().await.len(), before);
    assert_eq!(report.judge, [Some(9)].into());
    assert_eq!(report.state, State::DropsAll);
    assert_eq!(paused.write().await.unwrap().kernel, KernelWrite::Full);
    assert!(opens(&bench.file_text(), 22));

    // Given up in the middle.
    drop(bench.writer().pause().await.unwrap());
    bench
        .wait_for("the file", |b| opens(&b.file_text(), 22))
        .await;
    // A change that closes a port is refused at once, not after five seconds
    // with the rules locked, and stays refused once the pause is over.
    let paused = bench.writer().pause().await.unwrap();
    let id = bench.engine.snapshot().rules[0].id;
    let started = std::time::Instant::now();
    let refused = bench.change(Change::Delete(id)).await.unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(
        format!("{refused:#}").contains("switching on"),
        "{refused:#}"
    );
    bench.change(Change::Upsert(vec![web()])).await.unwrap();
    assert!(!bench.file().exists(), "written during the pause");
    assert_eq!(paused.write().await.unwrap().kernel, KernelWrite::Full);
    assert!(bench.kernel_opens(22) && bench.kernel_opens(8080));
    // Without room for a new file, the old one comes back.
    let file = bench.file_text();
    let paused = bench.writer().pause().await.unwrap();
    bench
        .change(Change::Upsert(vec![allow_port(Tcp, 443, None)]))
        .await
        .unwrap();
    fill_the_disk(&bench);
    let written = paused.write().await.unwrap().file;
    assert!(matches!(written, FileWrite::Kept(_)), "{written:?}");
    assert_eq!(bench.file_text(), file);
    // Nothing to read back while the file stays.
    bench.quiet().await;
    std::fs::create_dir_all(aside(&bench.file()).join("in the way")).unwrap();
    assert!(bench.writer().pause().await.is_err());
    assert_eq!(bench.write().await.kernel, KernelWrite::Full);
}

/// Each write gives the flood limits a fresh burst, at the moment the kernel
/// takes it. The first one here is held up on its way there.
#[tokio::test(flavor = "multi_thread")]
async fn there_are_four_writes_a_second_at_most() {
    let bench = Bench::wired(&[ssh()]).await;
    bench.fake.lock().takes = Duration::from_millis(300);
    for port in 1000..1030 {
        bench
            .change(Change::Upsert(vec![allow_port(Tcp, port, None)]))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        bench.fake.lock().takes = Duration::ZERO;
    }
    let writes = bench.quiet().await;
    assert!(opens(&writes.last().unwrap().text, 1029));
    assert!(writes.len() > 4, "{} writes", writes.len());
    for five in writes.windows(5) {
        let spread = five[4].at - five[0].at;
        assert!(spread >= Duration::from_secs(1), "{spread:?}");
    }
}

/// The table is there, and what it does cannot be told. "Off" would be the
/// worst guess.
#[tokio::test(flavor = "multi_thread")]
async fn a_table_that_is_there_and_cannot_be_read_is_not_a_missing_one() {
    let bench = Bench::wired(&[ssh()]).await;
    let state = async || bench.writer().look().await.unwrap().state;
    for answer in ["Error: syntax error", "{}"] {
        bench.fake.lock().listed = Some(answer.into());
        assert!(matches!(state().await, State::Unknown(_)), "{answer}");
        bench.quiet().await;
    }
    bench.fake.lock().deaf_to_ours = true;
    let State::Unknown(why) = state().await else {
        panic!("it was not read");
    };
    assert!(why.contains("Invalid argument"), "{why}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_clean_stop_leaves_the_first_queue_to_an_older_daemon() {
    let mut bench = Bench::wired(&[ssh()]).await;
    bench.fake.lock().signals = 1;
    // In the middle of a switch, which has deleted the file.
    let _paused = bench.writer().pause().await.unwrap();
    bench.writer().stop().await;
    assert!(opens(&bench.file_text(), 22));
    assert!(matches!(&bench.fake.lock().loaded, Loaded::Short(Q, text) if opens(text, 22)));
    (&mut bench.task).await.unwrap();
    // Nothing answers any more, and nobody waits for it.
    assert!(bench.writer().look().await.is_none());
    assert!(bench.writer().write().await.is_none());
    let ssh = bench.engine.snapshot().rules[0].id;
    let error = bench.change(Change::Delete(ssh)).await.unwrap_err();
    assert!(format!("{error:#}").contains("is gone"), "{error:#}");
}

/// SSH from the local network, sshd on a high port as well, and one click on
/// "Block".
fn ways_in() -> [Rule; 3] {
    let everyone = allow_port(Tcp, 2222, None);
    [allow_port(Tcp, 22, Some("local")), everyone, block()]
}

fn sshd_on_2222() -> Vec<crate::sock_diag::LocalSocket> {
    vec![socket(Tcp, 22, 0), socket(Tcp, 2222, 0)]
}

/// Whether the file lets SSH in on both ports when the daemon does not start.
fn opens_the_ways_in(file: &str) -> bool {
    file.contains("open4 { tcp . 22 . 192.168.1.0/24 }") && opens(file, 2222)
}

/// systemd stops sshd and the network before the daemon, one after the other,
/// and a look can come in between.
#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_leaves_the_file_as_it_was() {
    let (_, engine, store) = daemon(&ways_in());
    let bench = Bench::prepared(&engine, &store, Loaded::Shipped(Q), NEVER, |_, host| {
        host.sockets = Some(sshd_on_2222());
        // The bridge of the containers goes last.
        host.networks.push("172.17.0.0/16".parse().unwrap());
    });
    bench.writer().queue_bound();
    bench.write().await;
    let running = bench.file_text();
    assert!(running.contains("tcp . 22 . 192.168.1.0/24") && opens(&running, 2222));
    bench.host.lock().sockets = Some(vec![]);
    bench.host.lock().networks.remove(0);
    bench.writer().look().await.unwrap();
    bench.write().await;
    // The table follows: the daemon is there, and it judges.
    assert!(!bench.kernel_opens(2222));
    bench.host.lock().networks.clear();
    bench.writer().stop().await;
    assert_eq!(bench.file_text(), running);
}

/// A blocked program of a user is on the port of a root service, on another
/// address or with SO_REUSEPORT. Its session ends before the daemon does, and
/// the file must not open to it what was closed all the time.
#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_opens_nothing_to_a_blocked_program_that_shared_the_port() {
    let rules = [ssh(), web(), block()];
    let bench = Bench::wired(&rules).await;
    let of_root = vec![socket(Tcp, 22, 0), socket(Tcp, 8080, 0)];
    let shared = [of_root.clone(), vec![socket(Tcp, 8080, 1000)]].concat();
    for sockets in [shared, of_root, vec![]] {
        bench.host.lock().sockets = Some(sockets);
        bench.write().await;
        assert!(bench.next_boot_opens(22) && !bench.next_boot_opens(8080));
    }
    bench.writer().stop().await;
    assert!(bench.next_boot_opens(22) && !bench.next_boot_opens(8080));
}

/// SSH is open to the local network, which a VPN has a part of. The VPN was
/// down when the daemon stopped, and came back after it: its peers got in by the
/// table, which nobody corrected.
#[tokio::test(flavor = "multi_thread")]
async fn the_table_stays_closed_to_a_vpn_that_is_down() {
    let bench = Bench::wired(&[allow_port(Tcp, 22, Some("local"))]).await;
    let office: IpNet = "10.0.0.0/8".parse().unwrap();
    let opens = |office: IpNet| {
        let table = match &bench.fake.lock().loaded {
            Loaded::Long(_, text) | Loaded::Short(_, text) => text.clone(),
            other => panic!("{other:?}"),
        };
        [table, bench.file_text()].map(|text| {
            let sets = text.lines().filter(|line| line.starts_with("add element"));
            sets.filter(|set| set.contains(&format!(". {office} ")))
                .count()
        })
    };
    let is_on = |networks: Vec<IpNet>, shared: Vec<IpNet>| {
        let mut host = bench.host.lock();
        (host.networks, host.shared) = (networks, shared);
    };
    is_on(vec![office], vec![]);
    bench.write().await;
    assert_eq!(opens(office), [1, 1]);
    is_on(vec![office], vec![office]);
    bench.write().await;
    assert_eq!(opens(office), [0, 0]);
    is_on(vec![office], vec![]);
    bench.write().await;
    assert_eq!(opens(office), [0, 0]);
    // A look finds nothing to repair either.
    let report = bench.writer().look().await.unwrap();
    assert!(report.half_open.contains(&(Tcp, 22)) && report.sets.open_from.is_empty());
    bench.quiet().await;
    assert_eq!(opens(office), [0, 0]);
    // In another place, the VPN has nothing to do with it any more.
    let home: IpNet = "192.168.7.0/24".parse().unwrap();
    is_on(vec![home], vec![]);
    bench.write().await;
    assert_eq!(opens(home), [1, 1]);
    is_on(vec![office], vec![office]);
    bench.write().await;
    is_on(vec![office], vec![]);
    bench.writer().stop().await;
    assert_eq!(opens(office), [0, 0]);
}

/// Each look and each write started a thread. When the computer had none left for
/// a moment, the daemon ended, also where the filter was off.
#[tokio::test(flavor = "multi_thread")]
async fn one_thread_does_all_the_work() {
    let web = web();
    let (_, engine, store) = daemon(&[ssh(), web.clone()]);
    let threads = Arc::new(Mutex::new(std::collections::HashSet::new()));
    let seen = threads.clone();
    let bench = Bench::prepared(&engine, &store, Loaded::Shipped(Q), NEVER, |tools, host| {
        let host = host.clone();
        tools.host = Box::new(move || {
            seen.lock().insert(std::thread::current().id());
            host.clone()
        });
    });
    bench.writer().queue_bound();
    assert_eq!(bench.write().await.kernel, KernelWrite::Full);
    bench.writer().look().await.unwrap();
    bench.change(Change::Delete(web.id)).await.unwrap();
    bench.writer().stop().await;
    assert_eq!(threads.lock().len(), 1);
}

/// The file belongs to the rules all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_that_goes_during_a_shutdown_leaves_the_file() {
    let rules = ways_in();
    let bench = Bench::wired(&rules).await;
    bench.host.lock().sockets = Some(sshd_on_2222());
    bench.write().await;
    assert!(opens_the_ways_in(&bench.file_text()));
    bench.host.lock().sockets = Some(vec![]);
    bench.host.lock().networks.clear();
    bench.change(Change::Delete(rules[0].id)).await.unwrap();
    bench.writer().stop().await;
    let file = bench.file_text();
    let to_networks = "add element inet colony_firewall_inbound open4";
    assert!(opens(&file, 2222) && !file.contains(to_networks), "{file}");
}

/// The daemon starts before the network and before sshd. When it cannot start
/// the next time either, the file of the last run is what lets anybody in.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_before_the_network_keeps_the_file_of_the_last_run() {
    let rules = ways_in();
    let (_, engine, store) = daemon(&rules);
    let last_run = Bench::prepared(&engine, &store, Loaded::Missing, NEVER, |_, host| {
        host.sockets = Some(sshd_on_2222());
    });
    last_run.write().await;
    let file = last_run.file_text();
    assert!(opens_the_ways_in(&file));

    let start = |rules: &[Rule], networks: Vec<IpNet>, full: bool| {
        let (_, engine, store) = daemon(rules);
        let file = file.clone();
        Bench::prepared(
            &engine,
            &store,
            Loaded::Missing,
            NEVER,
            move |tools, host| {
                std::fs::write(&tools.file, file).unwrap();
                host.sockets = Some(vec![]);
                host.networks = networks;
                if full {
                    fill_the_disk_beside(&tools.file);
                }
            },
        )
    };
    let elsewhere: Vec<IpNet> = vec!["10.7.0.0/16".parse().unwrap()];
    for full in [false, true] {
        let bench = start(&rules, vec![], full);
        assert_eq!(bench.write().await.file, FileWrite::Written);
        bench.writer().stop().await;
        assert_eq!(bench.file_text(), file, "nothing to write: {full}");
    }
    // In another place.
    let bench = start(&rules, elsewhere.clone(), false);
    bench.write().await;
    let moved = bench.file_text();
    assert!(moved.contains("tcp . 22 . 10.7.0.0/16") && opens(&moved, 2222));
    assert!(!moved.contains("192.168.1.0"));
    // The same on a full disk, where a deleted file makes no room: port 2222
    // is not worth losing for a network.
    let bench = start(&rules, elsewhere, true);
    assert!(matches!(bench.write().await.file, FileWrite::Kept(_)));
    assert_eq!(bench.file_text(), file);
    // A rule that is gone is another matter, and the file still stays.
    let bench = start(&rules[..1], vec![], true);
    assert!(matches!(bench.write().await.file, FileWrite::Stale(_)));
    assert_eq!(bench.file_text(), file);
    // The daemon was killed while the file was set aside.
    for full in [false, true] {
        let (_, engine, store) = daemon(&rules);
        let aside_text = file.clone();
        let bench = Bench::prepared(&engine, &store, Loaded::Missing, NEVER, |tools, host| {
            std::fs::write(aside(&tools.file), aside_text).unwrap();
            (host.sockets, host.networks) = (Some(vec![]), vec![]);
            if full {
                fill_the_disk_beside(&tools.file);
            }
        });
        assert_eq!(bench.write().await.file, FileWrite::Written);
        assert_eq!(bench.file_text(), file, "{full}");
        assert!(!aside(&bench.file()).exists());
    }
}

/// The same while it runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_network_that_changes_on_a_full_disk_leaves_the_old_file() {
    let bench = Bench::wired(&[ssh(), allow_port(Tcp, 8080, Some("local"))]).await;
    fill_the_disk(&bench);
    let before = bench.file_text();
    bench.host.lock().networks = vec!["10.7.0.0/16".parse().unwrap()];
    assert!(matches!(bench.write().await.file, FileWrite::Kept(_)));
    assert_eq!(bench.file_text(), before);
}

/// Without waiting for the minute.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_is_followed_by_looks_soon_after() {
    let (_, engine, store) = daemon(&ways_in()[..1]);
    let soon = Duration::from_millis(300);
    let bench = Bench::prepared(&engine, &store, Loaded::Shipped(Q), NEVER, |tools, host| {
        tools.first_looks = vec![soon, 2 * soon];
        host.networks.clear();
    });
    bench.writer().queue_bound();
    let in_the_kernel = |bench: &Bench| match &bench.fake.lock().loaded {
        Loaded::Long(N, text) => text.contains("tcp . 22 . 192.168.1.0/24"),
        _ => false,
    };
    bench.write().await;
    assert!(!in_the_kernel(&bench));
    bench.host.lock().networks = vec!["192.168.1.0/24".parse().unwrap()];
    bench.wait_for("the network", in_the_kernel).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_reload_changes_the_answer_of_closed_ports() {
    let (policy, engine, store) = daemon(&[ssh()]);
    let bench = Bench::wired_over(&engine, &store).await;
    let resets = |text: &str| text.contains("reject with tcp reset");
    assert!(!resets(&bench.writes()[0].text));
    policy.write().inbound_action = cfc_core::Action::Reject;
    bench.writer().rewrite();
    bench
        .wait_for("the new policy", |b| {
            resets(&b.writes().last().unwrap().text)
        })
        .await;
}

/// The daemon never saw these connections, and whoever floods from his own
/// address must not log in without a trace.
#[tokio::test(flavor = "multi_thread")]
async fn what_the_kernel_let_in_unrecorded_leaves_one_row() {
    let mut bench = Bench::wired(&[ssh()]).await;
    // 40 is what an earlier daemon has reported.
    for (counted, row) in [(40, None), (40, None), (47, Some(7)), (3, None)] {
        bench.fake.lock().open_excess = counted;
        if counted == 40 {
            bench.writer().look().await.unwrap();
            while bench.events.try_recv().is_ok() {}
        }
        bench.writer().look().await.unwrap();
        let written = bench.events.try_recv().ok();
        assert_eq!(written.is_some(), row.is_some(), "{counted}: {written:?}");
        let (Some(written), Some(packets)) = (written, row) else {
            continue;
        };
        let event = convert::event_row_to_pb(&written);
        let text = format!("{packets} packets accepted without being recorded");
        assert_eq!(
            (event.dst_host.as_str(), event.src_ip.as_str()),
            (&*text, "")
        );
        assert_eq!(event.direction(), cfc_proto::v1::Direction::Inbound);
        // It says nothing about anybody's program, so everyone may read it.
        let mut shown = event.clone();
        convert::redact_event(&mut shown);
        assert_eq!(shown, event);
    }
}

#[test]
fn a_kernel_counter_is_compared_with_the_last_look() {
    assert_eq!(grown(None, 40), 0);
    assert_eq!(grown(Some(40), 47), 7);
    assert_eq!(grown(Some(40), 3), 0);
}

/// What this machine answers, as any user.
#[test]
fn this_host_can_be_described() {
    let host = this_host();
    assert!(host.ephemeral.0 <= host.ephemeral.1);
    assert!(host.networks.iter().all(|net| *net == net.trunc()));
    // None on most computers, so this says little.
    assert_eq!(host.shared, crate::local_net::shared_networks());
}
