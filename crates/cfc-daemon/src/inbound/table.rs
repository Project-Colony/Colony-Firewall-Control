//! Reads the inbound table back, from the JSON of `nft -j`.

use super::sets::{Sets, Transport};
use anyhow::{bail, Context as _};
use ipnet::IpNet;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

/// The names of the five sets in the table.
pub const SETS: [&str; 5] = ["open", "open4", "open6", "shut4", "shut6"];

/// What the kernel does with a new inbound connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// Nothing filters: every connection comes in.
    Off,
    /// The daemon judges every connection the kernel does not refuse itself.
    On,
    /// Every connection is dropped, except on the ports a rule opens by
    /// number: some of them go to a queue this daemon does not read.
    DropsAll,
    /// The kernel could not be asked, or the table is not one the daemon
    /// understands. Carries the reason.
    Unknown(String),
}

/// The kernel's own counters. A table that never held the long text has
/// none, which reads as 0, and they start again when the table is deleted:
/// a value that goes down is not an error.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Connections to ports where nothing listens.
    pub closed_ports: u64,
    /// Packets dropped by the flood limits.
    pub over_budget: u64,
    /// Packets over the limits that the kernel accepted on a port that a rule
    /// opens by number. The daemon never saw them.
    pub open_excess: u64,
}

/// One `queue` statement.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Queue {
    /// `None` for a number that depends on the packet.
    numbers: Option<(u16, u16)>,
    bypass: bool,
    /// Reached only by what is in one of the sets that a rule fills.
    behind_open_set: bool,
}

#[derive(Debug, Default)]
struct Chain {
    /// A base chain of the input hook that drops by default.
    filters_input: bool,
    queues: Vec<Queue>,
    leads_to: Vec<String>,
}

/// The inbound table as `nft -j -t list table` describes it.
#[derive(Debug, Default)]
pub struct Table {
    dormant: bool,
    chains: HashMap<String, Chain>,
    pub counters: Counters,
}

impl Table {
    pub fn parse(json: &str) -> anyhow::Result<Self> {
        let mut table = Self::default();
        for object in objects(json)? {
            let Some((kind, value)) = object.as_object().and_then(|o| o.iter().next()) else {
                continue;
            };
            let text = |key: &str| value[key].as_str().unwrap_or_default();
            match kind.as_str() {
                "table" => table.dormant = has_flag(value, "dormant"),
                "chain" => {
                    let filters_input = text("hook") == "input" && text("policy") == "drop";
                    let chain = table.chains.entry(text("name").into()).or_default();
                    chain.filters_input = filters_input;
                }
                "rule" => {
                    let chain = table.chains.entry(text("chain").into()).or_default();
                    let expr = value["expr"].as_array().context("a rule without `expr`")?;
                    chain.read_rule(expr);
                }
                "counter" => {
                    let packets = value["packets"].as_u64().unwrap_or(0);
                    match text("name") {
                        "closed_ports" => table.counters.closed_ports = packets,
                        "over_budget" => table.counters.over_budget = packets,
                        "open_excess" => table.counters.open_excess = packets,
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        Ok(table)
    }

    /// Whether the daemon can write into this table: a local copy of the
    /// shipped file can lack the chain.
    pub fn has_judge(&self) -> bool {
        self.chains.contains_key("judge")
    }

    /// The queue numbers that the chain `name` sends to by itself. `None`
    /// stands for a number that is not a plain one.
    pub fn queues(&self, name: &str) -> BTreeSet<Option<u16>> {
        let queues = self.chains.get(name).map_or(&[][..], |c| &c.queues);
        queues
            .iter()
            .map(|q| q.numbers.filter(|(a, b)| a == b).map(|(a, _)| a))
            .collect()
    }

    /// What the table does for a daemon that reads the queues `bound`.
    pub fn state(&self, bound: &[u16]) -> State {
        // A base chain that accepts by default, or a dormant table, lets in
        // what the rules do not name.
        let mut to_follow: Vec<&str> = self
            .chains
            .iter()
            .filter(|(_, chain)| chain.filters_input && !self.dormant)
            .map(|(name, _)| name.as_str())
            .collect();
        if to_follow.is_empty() {
            return State::Off;
        }
        let mut followed = BTreeSet::new();
        let mut queues = Vec::new();
        while let Some(name) = to_follow.pop() {
            if let Some(chain) = self.chains.get(name).filter(|_| followed.insert(name)) {
                queues.extend(&chain.queues);
                to_follow.extend(chain.leads_to.iter().map(String::as_str));
            }
        }
        // Accepts whatever arrives while nobody reads the queue, so neither
        // "judged" nor "dropped" would be true.
        if queues.iter().any(|q| q.bypass && !q.behind_open_set) {
            return State::Unknown(
                "the inbound table has a queue with `bypass` that no rule asked for".into(),
            );
        }
        let is_read = |queue: &&Queue| {
            let read = |number| bound.contains(&number);
            queue.numbers.is_some_and(|(a, b)| (a..=b).all(read))
        };
        if !queues.is_empty() && queues.iter().all(is_read) {
            State::On
        } else {
            State::DropsAll
        }
    }
}

impl Chain {
    fn read_rule(&mut self, expr: &[Value]) {
        let behind_open_set = expr.iter().any(|statement| {
            let test = &statement["match"];
            matches!(test["op"].as_str(), Some("==" | "in"))
                && matches!(test["right"].as_str(), Some("@open" | "@open4" | "@open6"))
        });
        for statement in expr {
            for verdict in ["jump", "goto"] {
                if let Some(target) = statement[verdict]["target"].as_str() {
                    self.leads_to.push(target.into());
                }
            }
            let Some(queue) = statement.get("queue") else {
                continue;
            };
            self.queues.push(Queue {
                numbers: queue_numbers(&queue["num"]),
                bypass: has_flag(queue, "bypass"),
                behind_open_set,
            });
        }
    }
}

/// `num` is a number or `{"range": [first, last]}`; nothing at all is 0.
fn queue_numbers(num: &Value) -> Option<(u16, u16)> {
    let number = |v: &Value| u16::try_from(v.as_u64()?).ok();
    match num {
        Value::Null => Some((0, 0)),
        Value::Number(_) => number(num).map(|n| (n, n)),
        _ => Some((number(&num["range"][0])?, number(&num["range"][1])?)),
    }
}

/// nft writes the flags of an object as a list, and one flag alone as a
/// string in some versions.
pub(super) fn has_flag(object: &Value, flag: &str) -> bool {
    match &object["flags"] {
        Value::Array(flags) => flags.iter().any(|f| f == flag),
        flags => flags == flag,
    }
}

pub(super) fn objects(json: &str) -> anyhow::Result<Vec<Value>> {
    let answer: Value = serde_json::from_str(json).context("nft did not answer in JSON")?;
    match answer.get("nftables") {
        Some(Value::Array(objects)) => Ok(objects.clone()),
        _ => bail!("nft answered without `nftables`"),
    }
}

/// Whether `nft -j -t list tables` names the inbound table.
pub fn is_listed(json: &str) -> anyhow::Result<bool> {
    Ok(objects(json)?
        .iter()
        .any(|o| o["table"]["family"] == "inet" && o["table"]["name"] == super::TABLE))
}

impl Sets {
    /// Adds the content of one of the five sets, from `nft -j list set`. The
    /// kernel gives back a network without its host bits and a single address
    /// without a prefix length, so what was written cannot be compared as
    /// text.
    pub fn read(&mut self, json: &str) -> anyhow::Result<()> {
        for object in objects(json)? {
            let set = &object["set"];
            let name = set["name"].as_str().unwrap_or_default();
            for element in set["elem"].as_array().into_iter().flatten() {
                self.read_element(name, element)
                    .with_context(|| format!("element {element} of the set {name}"))?;
            }
        }
        Ok(())
    }

    fn read_element(&mut self, set: &str, element: &Value) -> anyhow::Result<()> {
        let key = element["concat"].as_array().context("not a tuple")?;
        let transport = match key.first().and_then(Value::as_str) {
            Some("tcp") => Transport::Tcp,
            Some("udp") => Transport::Udp,
            _ => bail!("neither tcp nor udp"),
        };
        let port = key.get(1).and_then(Value::as_u64).context("no port")?;
        let port = u16::try_from(port)?;
        let list = match set {
            "open" => {
                self.open.insert((transport, port));
                return Ok(());
            }
            "open4" | "open6" => &mut self.open_from,
            "shut4" | "shut6" => &mut self.shut,
            _ => bail!("not a set of the daemon"),
        };
        let net = read_network(key.get(2).context("no network")?)?;
        list.insert((transport, port, net));
        Ok(())
    }
}

/// `"192.0.2.7"` or `{"prefix": {"addr": "192.0.2.0", "len": 24}}`.
fn read_network(value: &Value) -> anyhow::Result<IpNet> {
    if let Some(address) = value.as_str() {
        return Ok(address.parse::<IpAddr>()?.into());
    }
    let prefix = &value["prefix"];
    let address: IpAddr = prefix["addr"].as_str().context("no address")?.parse()?;
    let len = prefix["len"].as_u64().context("no prefix length")?;
    Ok(IpNet::new(address, u8::try_from(len)?)?.trunc())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::inbound::text;
    use cfc_core::Action;
    use serde_json::json;
    use Transport::{Tcp, Udp};

    type Rules = Vec<(&'static str, Vec<Value>)>;

    fn queue(num: u16) -> Value {
        json!({"queue": {"num": num}})
    }

    fn bypass(num: u16) -> Value {
        json!({"queue": {"num": num, "flags": ["bypass"]}})
    }

    fn goto(chain: &str) -> Value {
        json!({"goto": {"target": chain}})
    }

    fn jump(chain: &str) -> Value {
        json!({"jump": {"target": chain}})
    }

    /// `meta l4proto . th dport @open`, and with the source for the others.
    fn in_set(set: &str) -> Value {
        let mut left = vec![
            json!({"meta": {"key": "l4proto"}}),
            json!({"payload": {"protocol": "th", "field": "dport"}}),
        ];
        if set.ends_with('4') {
            left.push(json!({"payload": {"protocol": "ip", "field": "saddr"}}));
        } else if set.ends_with('6') {
            left.push(json!({"payload": {"protocol": "ip6", "field": "saddr"}}));
        }
        json!({"match": {"op": "==", "left": {"concat": left}, "right": format!("@{set}")}})
    }

    /// What nft 1.1.7 answers for a table with these rules. Written by hand
    /// after recorded output: the statements about queues, sets, counters and
    /// chains are verbatim, the objects around them follow a description.
    fn listing(rules: &Rules, counters: &[(&str, u64)]) -> String {
        let table = "colony_firewall_inbound";
        let mut objects = vec![
            json!({"metainfo": {"version": "1.1.7", "json_schema_version": 1}}),
            json!({"table": {"family": "inet", "name": table, "handle": 1}}),
            json!({"chain": {"family": "inet", "table": table, "name": "input", "handle": 2,
                "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}),
            json!({"chain": {"family": "inet", "table": table, "name": "seen", "handle": 9,
                "type": "filter", "hook": "input", "prio": 10, "policy": "accept"}}),
            json!({"chain": {"family": "inet", "table": table, "name": "judge", "handle": 3}}),
        ];
        for (chain, expr) in rules {
            objects.push(
                json!({"rule": {"family": "inet", "table": table, "chain": chain,
                "handle": 4, "expr": expr}}),
            );
        }
        for (name, packets) in counters {
            objects.push(
                json!({"counter": {"family": "inet", "name": name, "table": table,
                "handle": 5, "packets": packets, "bytes": 60 * packets}}),
            );
        }
        json!({ "nftables": objects }).to_string()
    }

    fn input() -> Rules {
        let state = |state: &str| json!({"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": state}});
        vec![
            ("input", vec![state("established"), json!({"accept": null})]),
            ("input", vec![state("related"), jump("judge")]),
            ("input", vec![state("new"), jump("judge")]),
        ]
    }

    fn with_judge(expr: Vec<Value>) -> String {
        let mut rules = input();
        rules.push(("judge", expr));
        listing(&rules, &[])
    }

    /// The table after the shipped file alone.
    pub(crate) fn shipped(num: u16) -> String {
        with_judge(vec![queue(num)])
    }

    fn short_rules(chain: &'static str, num: u16) -> Rules {
        vec![
            (chain, vec![in_set("shut4"), queue(num)]),
            (chain, vec![in_set("shut6"), queue(num)]),
            (chain, vec![in_set("open"), bypass(num)]),
            (chain, vec![in_set("open4"), bypass(num)]),
            (chain, vec![in_set("open6"), bypass(num)]),
            (chain, vec![queue(num)]),
        ]
    }

    /// The table after the short text.
    pub(crate) fn short(num: u16) -> String {
        let mut rules = input();
        rules.extend(short_rules("judge", num));
        listing(&rules, &[])
    }

    /// The table after the long text.
    pub(crate) fn full(num: u16, open_excess: u64) -> String {
        let counted = |name: &str| json!({ "counter": name });
        let accept = || json!({"accept": null});
        let drop = || json!({"drop": null});
        let mut rules = input();
        rules.extend([
            ("judge", vec![goto("ask")]),
            ("judge", vec![goto("closed")]),
            ("judge", vec![queue(num)]),
        ]);
        rules.extend(short_rules("ask", num));
        rules.extend([
            (
                "excess",
                vec![in_set("open"), counted("open_excess"), accept()],
            ),
            ("excess", vec![counted("over_budget"), drop()]),
            ("closed", vec![in_set("open"), goto("ask")]),
            ("closed", vec![counted("closed_ports")]),
            ("closed", vec![drop()]),
        ]);
        let counters = [
            ("closed_ports", 12),
            ("over_budget", 3),
            ("open_excess", open_excess),
        ];
        listing(&rules, &counters)
    }

    fn state(json: &str, bound: &[u16]) -> State {
        Table::parse(json).unwrap().state(bound)
    }

    #[test]
    fn on_means_that_every_path_leads_to_a_queue_this_daemon_reads() {
        for json in [full(3324, 0), short(3324)] {
            assert_eq!(state(&json, &[0, 3324]), State::On);
            assert_eq!(state(&json, &[0]), State::DropsAll);
        }
        for json in [shipped(0), short(0)] {
            assert_eq!(state(&json, &[0]), State::On);
            assert_eq!(state(&json, &[5, 3329]), State::DropsAll);
        }
        // The first queue for one path, somebody else's for another.
        let mut rules = input();
        rules.push(("input", vec![queue(7)]));
        rules.push(("judge", vec![queue(0)]));
        assert_eq!(state(&listing(&rules, &[]), &[0]), State::DropsAll);
        // Nothing in `judge`, and a loop.
        assert_eq!(state(&listing(&input(), &[]), &[0]), State::DropsAll);
        let looping = with_judge(vec![jump("input")]);
        assert_eq!(state(&looping, &[0]), State::DropsAll);
        // A chain nothing leads to.
        let mut rules = input();
        rules.push(("ask", vec![queue(0)]));
        assert_eq!(state(&listing(&rules, &[]), &[0]), State::DropsAll);
    }

    #[test]
    fn a_range_of_queues_counts_when_all_of_it_is_read() {
        let json = with_judge(vec![json!({"queue": {"num": {"range": [1, 2]}}})]);
        assert_eq!(state(&json, &[1, 2]), State::On);
        assert_eq!(state(&json, &[1]), State::DropsAll);
        assert_eq!(Table::parse(&json).unwrap().queues("judge"), [None].into());
    }

    #[test]
    fn bypass_is_for_the_ports_a_rule_opens_only() {
        for flags in [json!(["bypass"]), json!("bypass")] {
            let json = with_judge(vec![json!({"queue": {"num": 0, "flags": flags}})]);
            let found = state(&json, &[0]);
            assert!(matches!(found, State::Unknown(_)), "{found:?}");
        }
        let not_open = {
            let mut test = in_set("open");
            test["match"]["op"] = json!("!=");
            test
        };
        for (behind, is_on) in [
            (in_set("open"), true),
            (in_set("open4"), true),
            (in_set("open6"), true),
            (in_set("shut4"), false),
            (not_open, false),
        ] {
            let found = state(&with_judge(vec![behind.clone(), bypass(0)]), &[0]);
            assert_eq!(found == State::On, is_on, "{behind}");
            assert_eq!(matches!(found, State::Unknown(_)), !is_on, "{behind}");
        }
    }

    #[test]
    fn a_table_that_does_not_drop_by_default_filters_nothing() {
        let shipped = shipped(0);
        assert_eq!(state(&shipped, &[0]), State::On);
        let mut dormant: Value = serde_json::from_str(&shipped).unwrap();
        dormant["nftables"][1]["table"]["flags"] = json!(["dormant"]);
        assert_eq!(state(&dormant.to_string(), &[0]), State::Off);
        let mut accepts: Value = serde_json::from_str(&shipped).unwrap();
        accepts["nftables"][2]["chain"]["policy"] = json!("accept");
        assert_eq!(state(&accepts.to_string(), &[0]), State::Off);
        assert_eq!(state(r#"{"nftables": []}"#, &[0]), State::Off);
        for broken in ["", "Error: syntax error", "{}", "[]", r#"{"nftables": 1}"#] {
            assert!(Table::parse(broken).is_err(), "{broken}");
        }
    }

    #[test]
    fn the_queues_and_the_counters_are_read() {
        let table = Table::parse(&full(3324, 7)).unwrap();
        assert_eq!(table.queues("judge"), [Some(3324)].into());
        assert_eq!(table.queues("ask"), [Some(3324)].into());
        let expected = Counters {
            closed_ports: 12,
            over_budget: 3,
            open_excess: 7,
        };
        assert_eq!(table.counters, expected);
        let table = Table::parse(&short(0)).unwrap();
        assert!(table.has_judge() && table.queues("ask").is_empty());
        assert_eq!(table.counters, Counters::default());
        let copy = shipped(0).replace("judge", "other");
        assert!(!Table::parse(&copy).unwrap().has_judge());
    }

    /// The answer to `nft -j -t list tables`.
    pub(crate) fn tables(names: &[&str]) -> String {
        let named = |name| json!({"table": {"family": "inet", "name": name, "handle": 2}});
        let objects: Vec<Value> = names.iter().map(named).collect();
        json!({ "nftables": objects }).to_string()
    }

    #[test]
    fn a_missing_table_is_read_from_the_list_of_tables() {
        let ours = "colony_firewall_inbound";
        assert!(is_listed(&tables(&["colony_firewall", ours])).unwrap());
        assert!(!is_listed(&tables(&["colony_firewall", "firewalld"])).unwrap());
        assert!(is_listed("").is_err());
    }

    /// The answer to `nft -j list set` for a set with these elements.
    pub(crate) fn set_listing(name: &str, elem: Value) -> String {
        let mut set = json!({"family": "inet", "name": name, "table": "colony_firewall_inbound",
            "type": ["inet_proto", "inet_service"], "handle": 5});
        if elem.as_array().is_some_and(|e| !e.is_empty()) {
            set["elem"] = elem;
        }
        json!({"nftables": [{"metainfo": {"version": "1.1.7"}}, {"set": set}]}).to_string()
    }

    /// The elements are what nft 1.1.7 printed in a VM for a text with
    /// 192.168.7.9/32 and two neighbouring networks. Those of `shut4` and
    /// `shut6` are adapted: their key had no protocol and port then.
    #[test]
    fn what_nft_gives_back_equals_what_was_written() {
        let answers = [
            (
                "open",
                r#"[{"concat": ["tcp", 22]}, {"concat": ["udp", 5000]}]"#,
            ),
            (
                "open4",
                r#"[{"concat": ["tcp", 2201, {"prefix": {"addr": "10.0.0.0", "len": 25}}]},
                    {"concat": ["udp", 5002, {"prefix": {"addr": "10.0.0.0", "len": 25}}]},
                    {"concat": ["tcp", 2202, "192.168.7.9"]},
                    {"concat": ["tcp", 2202, {"prefix": {"addr": "10.0.0.0", "len": 25}}]},
                    {"concat": ["tcp", 2202, {"prefix": {"addr": "10.0.0.128", "len": 25}}]}]"#,
            ),
            (
                "open6",
                r#"[{"concat": ["tcp", 2201, {"prefix": {"addr": "fd00::", "len": 112}}]},
                    {"concat": ["udp", 5002, {"prefix": {"addr": "fd00::", "len": 112}}]}]"#,
            ),
            (
                "shut4",
                r#"[{"concat": ["tcp", 22, {"prefix": {"addr": "10.1.0.0", "len": 25}}]},
                    {"concat": ["tcp", 22, {"prefix": {"addr": "10.1.0.128", "len": 25}}]},
                    {"concat": ["tcp", 22, "203.0.113.9"]}]"#,
            ),
            (
                "shut6",
                r#"[{"concat": ["tcp", 22, "2001:db8::9"]},
                    {"concat": ["tcp", 22, {"prefix": {"addr": "fd00::ff:0", "len": 112}}]}]"#,
            ),
        ];
        let mut read = Sets::default();
        for (name, elements) in answers {
            let elements = serde_json::from_str(elements).unwrap();
            read.read(&set_listing(name, elements)).unwrap();
        }
        let nets = |list: &[(Transport, u16, &str)]| -> BTreeSet<_> {
            let net = |n: &str| n.parse::<IpNet>().unwrap();
            list.iter().map(|(t, p, n)| (*t, *p, net(n))).collect()
        };
        let written = Sets {
            open: [(Tcp, 22), (Udp, 5000)].into(),
            open_from: nets(&[
                (Tcp, 2201, "10.0.0.0/25"),
                (Udp, 5002, "10.0.0.0/25"),
                (Tcp, 2202, "192.168.7.9/32"),
                (Tcp, 2202, "10.0.0.0/25"),
                (Tcp, 2202, "10.0.0.128/25"),
                (Tcp, 2201, "fd00::/112"),
                (Udp, 5002, "fd00::/112"),
            ]),
            shut: nets(&[
                (Tcp, 22, "10.1.0.0/25"),
                (Tcp, 22, "10.1.0.128/25"),
                (Tcp, 22, "203.0.113.9/32"),
                (Tcp, 22, "2001:db8::9/128"),
                (Tcp, 22, "fd00::ff:0/112"),
            ]),
        };
        assert_eq!(read, written);
    }

    #[test]
    fn an_empty_set_has_no_elements_and_a_strange_one_is_an_error() {
        let mut sets = Sets::default();
        sets.read(&set_listing("open", json!([]))).unwrap();
        assert_eq!(sets, Sets::default());
        for strange in [
            json!([{"concat": ["sctp", 22]}]),
            json!([{"concat": ["tcp", 70000]}]),
            json!([{"concat": ["tcp"]}]),
            json!(["tcp"]),
        ] {
            let listing = set_listing("open", strange);
            assert!(sets.read(&listing).is_err(), "{listing}");
        }
        let range = json!([{"concat": ["tcp", 22, {"range": ["10.0.0.1", "10.0.0.9"]}]}]);
        assert!(sets.read(&set_listing("open4", range)).is_err());
    }

    /// The names the reader follows are the names the texts use.
    #[test]
    fn the_texts_use_the_names_that_are_read_back() {
        let long = text::full(3324, &Sets::default(), Action::Deny, (1, 2));
        for name in SETS {
            assert!(long.contains(&format!("set {name} {{")), "{name}");
        }
        for name in ["closed_ports", "over_budget", "open_excess"] {
            assert!(long.contains(&format!("counter {name} {{")), "{name}");
        }
        for name in ["judge", "ask"] {
            assert!(long.contains(&format!("chain {name} {{")), "{name}");
        }
    }
}
