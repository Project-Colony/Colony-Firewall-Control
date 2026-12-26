//! Other firewalls on this computer that refuse incoming connections.
//!
//! firewalld runs after the inbound table and refuses what the user has just
//! allowed here. So the clients name whoever may do that.
//!
//! Known limits: rules of `iptables-legacy` are not in the list of nft, and a
//! refusal on the prerouting hook is not looked for. firewalld is named with
//! its zone `trusted` as well, which lets everything in.

use super::table::{has_flag, objects};
use super::TABLE;
use anyhow::Context as _;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};

/// The table of `packaging/systemd/nftables-snippet.conf`.
const OUTBOUND: &str = "colony_firewall";

/// How many chains to follow from the last rule of a base chain.
const DEPTH: usize = 8;

/// A chain: its family, its table and its name.
type Name<'a> = (&'a str, &'a str, &'a str);

/// The names of the firewalls in the answer of `nft -j -t list ruleset`.
pub(super) fn names(json: &str) -> anyhow::Result<Vec<String>> {
    let objects = objects(json)?;
    let mut dormant = BTreeSet::new();
    let mut chains: Vec<(Name, &Value)> = Vec::new();
    let mut rules: HashMap<Name, Vec<&Vec<Value>>> = HashMap::new();
    for object in &objects {
        let Some((kind, value)) = object.as_object().and_then(|o| o.iter().next()) else {
            continue;
        };
        let text = |key: &str| value[key].as_str().unwrap_or_default();
        match kind.as_str() {
            "table" if has_flag(value, "dormant") => {
                dormant.insert((text("family"), text("name")));
            }
            "chain" => chains.push(((text("family"), text("table"), text("name")), value)),
            "rule" => {
                let expr = value["expr"].as_array().context("a rule without `expr`")?;
                let chain = (text("family"), text("table"), text("chain"));
                rules.entry(chain).or_default().push(expr);
            }
            _ => {}
        }
    }
    let mut found = BTreeSet::new();
    for (name @ (family, table, _), chain) in &chains {
        let ours = *family == "inet" && [TABLE, OUTBOUND].contains(table);
        let sees_incoming = chain["hook"] == "input" && ["inet", "ip", "ip6"].contains(family);
        if !sees_incoming || ours || dormant.contains(&(*family, *table)) {
            continue;
        }
        if chain["policy"] == "drop" || ends_in_a_refusal(&rules, *name) {
            let of_ufw = |other: &Name| {
                (other.0, other.1) == (*family, *table)
                    && (other.2.starts_with("ufw-") || other.2.starts_with("ufw6-"))
            };
            let is_ufw = ["ip", "ip6"].contains(family)
                && *table == "filter"
                && chains.iter().any(|(other, _)| of_ufw(other));
            found.insert(if is_ufw { "ufw" } else { *table }.to_string());
        }
    }
    Ok(found.into_iter().collect())
}

/// Whether the last rule of `chain` that does something refuses everything,
/// or goes on in a chain of which that is true.
fn ends_in_a_refusal<'a>(rules: &HashMap<Name<'a>, Vec<&'a Vec<Value>>>, chain: Name<'a>) -> bool {
    let is_note = |s: &&Value| {
        ["counter", "log", "comment"]
            .iter()
            .any(|n| s.get(n).is_some())
    };
    let mut chain = chain;
    for _ in 0..=DEPTH {
        let last = rules
            .get(&chain)
            .into_iter()
            .flatten()
            .rev()
            .map(|expr| expr.iter().filter(|s| !is_note(s)).collect::<Vec<_>>())
            .find(|deciding| !deciding.is_empty());
        let Some([only]) = last.as_deref() else {
            return false;
        };
        if only.get("drop").is_some() || only.get("reject").is_some() {
            return true;
        }
        let target = ["jump", "goto"]
            .iter()
            .find_map(|v| only[v]["target"].as_str());
        let Some(target) = target else {
            return false;
        };
        chain.2 = target;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn listing(objects: Vec<Value>) -> String {
        json!({ "nftables": objects }).to_string()
    }

    fn chain(family: &str, table: &str, name: &str, hook: Option<(&str, &str)>) -> Value {
        let mut chain = json!({"family": family, "table": table, "name": name, "handle": 1});
        if let Some((hook, policy)) = hook {
            chain["type"] = json!("filter");
            chain["hook"] = json!(hook);
            chain["prio"] = json!(0);
            chain["policy"] = json!(policy);
        }
        json!({ "chain": chain })
    }

    fn rule(family: &str, table: &str, chain: &str, expr: Value) -> Value {
        json!({"rule": {"family": family, "table": table, "chain": chain, "handle": 2,
            "expr": expr}})
    }

    /// firewalld 2.5.2 with its zone `public`, as `nft -j -t` of nftables
    /// 1.1.7 listed it in a VM: the table, its base chains and the rules of
    /// `filter_INPUT`, verbatim but for the handles.
    fn firewalld() -> Vec<Value> {
        let recorded = r#"
{"table": {"family": "inet", "name": "firewalld", "flags": ["owner", "persist"]}}
{"chain": {"family": "inet", "table": "firewalld", "name": "mangle_PREROUTING", "type": "filter", "hook": "prerouting", "prio": -140, "policy": "accept"}}
{"chain": {"family": "inet", "table": "firewalld", "name": "nat_PREROUTING", "type": "nat", "hook": "prerouting", "prio": -90, "policy": "accept"}}
{"chain": {"family": "inet", "table": "firewalld", "name": "nat_POSTROUTING", "type": "nat", "hook": "postrouting", "prio": 110, "policy": "accept"}}
{"chain": {"family": "inet", "table": "firewalld", "name": "nat_OUTPUT", "type": "nat", "hook": "output", "prio": -90, "policy": "accept"}}
{"chain": {"family": "inet", "table": "firewalld", "name": "filter_PREROUTING", "type": "filter", "hook": "prerouting", "prio": 10, "policy": "accept"}}
{"chain": {"family": "inet", "table": "firewalld", "name": "filter_INPUT", "type": "filter", "hook": "input", "prio": 10, "policy": "accept"}}
{"chain": {"family": "inet", "table": "firewalld", "name": "filter_FORWARD", "type": "filter", "hook": "forward", "prio": 10, "policy": "accept"}}
{"chain": {"family": "inet", "table": "firewalld", "name": "filter_OUTPUT", "type": "filter", "hook": "output", "prio": 10, "policy": "accept"}}
{"rule": {"family": "inet", "table": "firewalld", "chain": "filter_INPUT", "expr": [{"match": {"op": "==", "left": {"ct": {"key": "state"}}, "right": {"set": ["established", "related"]}}}, {"accept": null}]}}
{"rule": {"family": "inet", "table": "firewalld", "chain": "filter_INPUT", "expr": [{"match": {"op": "in", "left": {"ct": {"key": "status"}}, "right": "dnat"}}, {"accept": null}]}}
{"rule": {"family": "inet", "table": "firewalld", "chain": "filter_INPUT", "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}, {"accept": null}]}}
{"rule": {"family": "inet", "table": "firewalld", "chain": "filter_INPUT", "expr": [{"match": {"op": "in", "left": {"ct": {"key": "state"}}, "right": "invalid"}}, {"drop": null}]}}
{"rule": {"family": "inet", "table": "firewalld", "chain": "filter_INPUT", "expr": [{"jump": {"target": "filter_INPUT_dispatch"}}]}}
{"rule": {"family": "inet", "table": "firewalld", "chain": "filter_INPUT", "expr": [{"reject": {"type": "icmpx", "expr": "admin-prohibited"}}]}}
"#;
        let lines = recorded.lines().filter(|line| !line.is_empty());
        lines.map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    #[test]
    fn firewalld_is_named_as_long_as_its_table_is_awake() {
        assert_eq!(names(&listing(firewalld())).unwrap(), ["firewalld"]);
        let mut dormant = firewalld();
        dormant[0]["table"]["flags"] = json!(["owner", "dormant"]);
        assert!(names(&listing(dormant)).unwrap().is_empty());
        // Without its last rule, the packets that match nothing get in.
        let mut open = firewalld();
        open.pop();
        assert!(names(&listing(open)).unwrap().is_empty());
    }

    /// Written by hand after the rules these programs load. `iptables-nft`
    /// makes the tables of ufw and of libvirt; the `xt` match is a recorded
    /// one.
    #[test]
    fn ufw_is_named_and_what_only_adds_rules_is_not() {
        let conntrack = json!([{"xt": {"type": "match", "name": "conntrack"}},
            {"counter": {"packets": 0, "bytes": 0}}, {"accept": null}]);
        let mut ufw = Vec::new();
        for (family, prefix) in [("ip", "ufw"), ("ip6", "ufw6")] {
            let before = format!("{prefix}-before-input");
            ufw.push(json!({"table": {"family": family, "name": "filter", "handle": 1}}));
            ufw.push(chain(family, "filter", "INPUT", Some(("input", "drop"))));
            ufw.push(chain(family, "filter", &before, None));
            let jump =
                json!([{"counter": {"packets": 9, "bytes": 1}}, {"jump": {"target": before}}]);
            ufw.push(rule(family, "filter", "INPUT", jump));
            ufw.push(rule(family, "filter", &before, conntrack.clone()));
        }
        assert_eq!(names(&listing(ufw)).unwrap(), ["ufw"]);

        let libvirt = vec![
            chain("ip", "filter", "INPUT", Some(("input", "accept"))),
            chain("ip", "filter", "LIBVIRT_INP", None),
            rule(
                "ip",
                "filter",
                "INPUT",
                json!([{"counter": {}}, {"jump": {"target": "LIBVIRT_INP"}}]),
            ),
            rule(
                "ip",
                "filter",
                "LIBVIRT_INP",
                json!([{"match": {}}, {"accept": null}]),
            ),
            // Docker refuses on the forward hook only.
            chain(
                "ip",
                "docker-bridges",
                "filter-FORWARD",
                Some(("forward", "drop")),
            ),
        ];
        assert!(names(&listing(libvirt)).unwrap().is_empty());
        let fail2ban = vec![
            chain("inet", "f2b-table", "f2b-chain", Some(("input", "accept"))),
            rule(
                "inet",
                "f2b-table",
                "f2b-chain",
                json!([{"match": {}}, {"reject": {}}]),
            ),
        ];
        assert!(names(&listing(fail2ban)).unwrap().is_empty());
    }

    /// By hand.
    #[test]
    fn the_last_rule_that_decides_is_followed() {
        let input = |family, table, policy| chain(family, table, "input", Some(("input", policy)));
        let last = |expr: Value| {
            vec![
                input("inet", "mine", "accept"),
                rule("inet", "mine", "input", expr),
            ]
        };
        let mut noted = last(json!([{"counter": null}, {"drop": null}]));
        noted.push(rule("inet", "mine", "input", json!([{"counter": null}])));
        noted.push(rule(
            "inet",
            "mine",
            "input",
            json!([{"log": {"prefix": "x "}}]),
        ));
        assert_eq!(names(&listing(noted)).unwrap(), ["mine"]);

        // NixOS: the last rule jumps to a chain that refuses.
        let through = |verdict: &str, length: usize| {
            let mut objects = last(json!([{verdict: {"target": "c1"}}]));
            for n in 1..length {
                let next = format!("c{}", n + 1);
                objects.push(rule(
                    "inet",
                    "mine",
                    &format!("c{n}"),
                    json!([{verdict: {"target": next}}]),
                ));
            }
            let end = json!([{"log": null}, {"reject": null}]);
            objects.push(rule("inet", "mine", &format!("c{length}"), end));
            names(&listing(objects)).unwrap()
        };
        assert_eq!(through("jump", 1), ["mine"]);
        assert_eq!(through("goto", 8), ["mine"]);
        assert!(through("jump", 9).is_empty());
        let looping = last(json!([{"jump": {"target": "input"}}]));
        assert!(names(&listing(looping)).unwrap().is_empty());
        for harmless in [
            json!([{"match": {}}, {"drop": null}]),
            json!([{"match": {}}, {"jump": {"target": "input"}}]),
            json!([{"accept": null}]),
            json!([]),
        ] {
            assert!(names(&listing(last(harmless))).unwrap().is_empty());
        }

        // Which chains count.
        for (family, counts) in [
            ("ip", true),
            ("ip6", true),
            ("bridge", false),
            ("netdev", false),
        ] {
            let found = names(&listing(vec![input(family, "other", "drop")])).unwrap();
            assert_eq!(!found.is_empty(), counts, "{family}");
        }
        for ours in ["colony_firewall", "colony_firewall_inbound"] {
            assert!(names(&listing(vec![input("inet", ours, "drop")]))
                .unwrap()
                .is_empty());
        }
        let two = vec![
            input("inet", "b", "drop"),
            input("ip", "a", "drop"),
            input("ip6", "a", "drop"),
        ];
        assert_eq!(names(&listing(two)).unwrap(), ["a", "b"]);
        assert!(names("").is_err() && names("{}").is_err());
    }
}
