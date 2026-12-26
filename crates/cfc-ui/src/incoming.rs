//! The switch for incoming connections: what its state is called, and the
//! choices made before it is switched on.
//!
//! Every word about the state comes from what the daemon read in the kernel,
//! never from what was asked of it. With an older daemon, without one, or when
//! the kernel could not be read, the app says that it does not know.

use cfc_client::{convert, proto};
use proto::{InboundFrom, InboundListener, InboundOffReason, InboundSession, InboundState};
use std::collections::{HashMap, HashSet};

use crate::app::PROMPT_ARM_MS;
use crate::i18n::{t, t_fmt};
use cfc_client::incoming::{
    comes_back, filters, is_late, is_to_last, keep, proposed, shown_tcp_ports,
};
pub use cfc_client::incoming::{in_order, is_open_in_part, is_published, is_temporary};

/// Ports named for one program; the others are counted.
const PORTS_NAMED: usize = 6;

/// How good the news is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Fine,
    Warning,
    /// Not what the saved setting says, or nothing gets in.
    Alarm,
}

/// What happens to incoming connections, in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Headline {
    pub title: &'static str,
    pub text: String,
    pub tone: Tone,
}

/// `inbound` is what the daemon says, `None` when it predates the question.
/// `connected` is false while nobody answers at all.
pub fn headline(connected: bool, inbound: Option<&proto::InboundStatus>) -> Headline {
    let say = |title, text, tone| Headline {
        title: t(title),
        text: t(text).to_string(),
        tone,
    };
    let unknown = |text| say("in_unknown_title", text, Tone::Warning);
    if !connected {
        return unknown("in_not_connected");
    }
    let Some(inbound) = inbound else {
        return unknown("in_old_daemon");
    };
    match (inbound.state(), inbound.on_at_boot) {
        (InboundState::Unknown, _) => unknown("in_unknown_text"),
        (InboundState::Off, false) => say("in_off_title", "in_off_text", Tone::Warning),
        (InboundState::Off, true) => say("in_not_loaded_title", "in_not_loaded_text", Tone::Alarm),
        (InboundState::On, false) => {
            say("in_until_boot_title", "in_until_boot_text", Tone::Warning)
        }
        (InboundState::On, true) if inbound.can_ask => say("in_on_title", "in_on_text", Tone::Fine),
        (InboundState::On, true) => Headline {
            title: t("in_on_title"),
            text: cannot_ask(inbound),
            tone: Tone::Warning,
        },
        (InboundState::DropsAll, _) => say("in_drops_title", "in_drops_text", Tone::Alarm),
    }
}

fn cannot_ask(inbound: &proto::InboundStatus) -> String {
    let reason = convert::display_safe(&inbound.cannot_ask_reason);
    let reason = if reason.is_empty() {
        t("unknown").to_string()
    } else {
        reason
    };
    t_fmt("in_cannot_ask", &[("reason", &reason)])
}

/// What the user should know besides [`headline`].
pub fn warnings(paused: bool, inbound: &proto::InboundStatus) -> Vec<String> {
    let mut lines = Vec::new();
    let filters = filters(inbound);
    let detail = convert::display_safe(&inbound.off_detail);
    let left_off = match inbound.off_reason() {
        InboundOffReason::None => None,
        InboundOffReason::SshPortUnknown => Some("off_ssh_unknown"),
        InboundOffReason::Tunnel => Some("off_tunnel"),
        InboundOffReason::Failed => Some("off_failed"),
        InboundOffReason::BootNotFinished => Some("off_boot"),
    };
    // It says why the installation left it off, not whether it is off.
    if let Some(key) = left_off.filter(|_| inbound.state() == InboundState::Off) {
        lines.push(t_fmt(key, &[("interface", &detail), ("error", &detail)]));
        lines.push(t("off_end").into());
    }
    if inbound.state() == InboundState::DropsAll && !inbound.on_at_boot {
        lines.push(t("in_until_boot_text").into());
    }
    if inbound.state() == InboundState::On && !inbound.on_at_boot && !inbound.can_ask {
        lines.push(cannot_ask(inbound));
    }
    if filters && paused {
        lines.push(t("in_paused").into());
    }
    for name in &inbound.other_input_filters {
        let name = convert::display_safe(name);
        lines.push(t_fmt("incoming_other_firewall", &[("name", &name)]));
    }
    if filters {
        let about = |key, port: &u32| t_fmt(key, &[("port", &port.to_string())]);
        let closed = inbound.ssh_ports_without_rule.iter();
        lines.extend(closed.map(|port| about("incoming_sshd_no_rule", port)));
        let unprotected = inbound.ssh_ports_unprotected.iter();
        lines.extend(unprotected.map(|port| about("incoming_ssh_unprotected", port)));
    }
    lines
}

/// Whether it filters and is saved: there is nothing to switch on, and the panel
/// only opens more.
pub fn is_on(inbound: Option<&proto::InboundStatus>) -> bool {
    inbound.is_some_and(|i| i.state() == InboundState::On && i.on_at_boot)
}

/// Which buttons are there besides the one that opens the panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Buttons {
    pub off: bool,
    /// They are pale otherwise: nobody can say what they would do.
    pub usable: bool,
}

pub fn buttons(connected: bool, inbound: Option<&proto::InboundStatus>) -> Buttons {
    let known = inbound.filter(|i| connected && i.state() != InboundState::Unknown);
    let Some(inbound) = known else {
        return Buttons {
            off: true,
            usable: false,
        };
    };
    // Where the installation left it off, that says that it is meant to be.
    let left_off = inbound.off_reason() != InboundOffReason::None;
    Buttons {
        off: inbound.state() != InboundState::Off || inbound.on_at_boot || left_off,
        usable: true,
    }
}

/// `"22000 tcp, 21027 udp, +3"`: the ports that stay first.
pub fn ports_label(ports: &[proto::ListeningPort]) -> String {
    let mut ports: Vec<_> = ports.iter().collect();
    ports.sort_by_key(|p| (p.maybe_temporary, p.port, p.protocol));
    let mut named: Vec<String> = ports
        .iter()
        .take(PORTS_NAMED)
        .map(|p| format!("{} {}", p.port, convert::protocol_label(p.protocol)))
        .collect();
    let others = ports.len().saturating_sub(PORTS_NAMED);
    if others > 0 {
        named.push(format!("+{others}"));
    }
    named.join(", ")
}

/// Whether the row of `old` is that of `new` after the list was read again: the
/// same program of the same user, or the same port when the rule is about it.
/// The id does not tell. It changes with the ports of a program and with every
/// start of the daemon, and not when a port that may be temporary gives way to
/// another one.
fn same_row(old: &InboundListener, new: &InboundListener) -> bool {
    let owner = |l: &InboundListener| {
        let process = l.process.clone().unwrap_or_default();
        (process.exe, process.uid, process.service, l.owner)
    };
    // Those that stay, or all of them when none does.
    let ports = |l: &InboundListener| -> HashSet<(i32, u32)> {
        let all = is_temporary(l);
        let counted = l.ports.iter().filter(|p| all || !p.maybe_temporary);
        counted.map(|p| (p.protocol, p.port)).collect()
    };
    let is_same = !new.by_port || ports(old) == ports(new);
    owner(old) == owner(new) && old.by_port == new.by_port && is_same
}

/// The panel before switching on.
#[derive(Debug, Clone, Default)]
pub struct Setup {
    /// It was on when the panel opened. Nothing is proposed then: what is closed
    /// can be closed on purpose.
    pub was_on: bool,
    /// Who may reach each listener of the list, by its id.
    keep: HashMap<String, InboundFrom>,
    /// The ids of those that get a lasting rule in place of one that lets as
    /// many in for now only. SSH from the start, the others by a click.
    for_good: HashSet<String>,
    /// The ports of a row that came after the choice for it, by its id. They get
    /// no rule: the kernel may have handed them out for a moment.
    late: HashMap<String, Vec<proto::ListeningPort>>,
    /// What the daemon refused to switch on for.
    pub losses: Vec<proto::InboundLoss>,
    accepted: HashSet<String>,
    /// A choice or the list has changed since `losses` came: they may be
    /// answered by it.
    changed: bool,
    /// Why the last try failed.
    pub error: Option<String>,
    /// Wall clock before which nothing here can be clicked: it just appeared,
    /// or its rows did.
    pub armed_at_ms: i64,
}

impl Setup {
    /// Holds every control for a moment: a click on its way was meant for
    /// what was here before.
    pub fn hold(&mut self, now_ms: i64) {
        self.armed_at_ms = now_ms.saturating_add(PROMPT_ARM_MS);
    }

    /// Takes the rows of `now` in place of those of `before`. A choice stays
    /// with its row. A new row starts with what the daemon proposes, and
    /// nothing else is ever proposed: not even that where a rule says already
    /// who may connect, or "SSH from my office" would become "from anywhere".
    /// But a rule that will not stay gets one beside it that does, as long as it
    /// lets in as many as when that was chosen.
    pub fn follow(
        &mut self,
        before: &[InboundListener],
        now: &[InboundListener],
        rules: &[proto::RuleInfo],
    ) {
        let chosen = |new: &InboundListener| {
            let mut old = before.iter().filter(|old| same_row(old, new));
            old.find(|old| self.keep.contains_key(&old.id))
        };
        let stays = |new: &InboundListener| match chosen(new) {
            Some(old) if old.allowed_from == new.allowed_from => self.for_good.contains(&old.id),
            _ => !self.was_on && is_to_last(new, rules),
        };
        let for_good: HashSet<_> = now
            .iter()
            .filter(|new| new.allowed_for_now && stays(new))
            .map(|new| new.id.clone())
            .collect();
        let keep: HashMap<_, _> = now
            .iter()
            .map(|new| {
                let from = chosen(new).map(|old| self.keep[&old.id]);
                let from = from.unwrap_or_else(|| match self.was_on {
                    true => new.allowed_from(),
                    false => proposed(new, rules),
                });
                (new.id.clone(), from)
            })
            .collect();
        let late = now.iter().filter_map(|new| {
            let old = chosen(new)?;
            let was_there = |port| old.ports.contains(port) && !self.is_late(old, port);
            let late = new.ports.iter().filter(|port| !was_there(port));
            Some((new.id.clone(), late.copied().collect()))
        });
        self.late = late.collect();
        // sshd was started meanwhile, for example.
        self.changed |= keep != self.keep || for_good != self.for_good;
        self.keep = keep;
        self.for_good = for_good;
    }

    fn is_late(&self, listener: &InboundListener, port: &proto::ListeningPort) -> bool {
        let late = self.late.get(&listener.id);
        late.is_some_and(|late| late.contains(port))
    }

    /// Who may reach `listener` once it is on. Not less than the rules say
    /// already.
    pub fn choice(&self, listener: &InboundListener) -> InboundFrom {
        let chosen = self.keep.get(&listener.id).copied();
        let chosen = chosen.unwrap_or(InboundFrom::Unspecified);
        if listener.allowed_from > chosen as i32 {
            listener.allowed_from()
        } else {
            chosen
        }
    }

    pub fn choose(&mut self, id: String, from: InboundFrom) {
        self.changed = true;
        self.late.remove(&id);
        self.keep.insert(id, from);
    }

    /// Whether `listener`, which is open for now, gets a rule that stays.
    pub fn is_for_good(&self, listener: &InboundListener) -> bool {
        self.for_good.contains(&listener.id)
    }

    pub fn toggle_for_good(&mut self, id: String) {
        self.changed = true;
        self.late.remove(&id);
        if !self.for_good.remove(&id) {
            self.for_good.insert(id);
        }
    }

    pub fn is_accepted(&self, id: &str) -> bool {
        self.accepted.contains(id)
    }

    pub fn toggle_loss(&mut self, id: String) {
        if !self.accepted.remove(&id) {
            self.accepted.insert(id);
        }
    }

    /// The daemon switched nothing on, because of these.
    pub fn refused_for(&mut self, losses: Vec<proto::InboundLoss>) {
        self.accepted
            .retain(|id| losses.iter().any(|loss| loss.id == *id));
        self.losses = losses;
        self.changed = false;
        self.error = None;
    }

    /// Whether to ask the daemon. Not again for the same losses: it asks for
    /// the password first, and would give the same answer.
    pub fn is_ready(&self, list: &proto::ListInboundResponse) -> bool {
        let accepted = self.losses.iter().all(|loss| self.is_accepted(&loss.id));
        !list.incomplete && (accepted || self.changed)
    }

    /// Whether the user agreed to lose something: the button says so.
    pub fn accepts_a_loss(&self) -> bool {
        self.losses.iter().any(|loss| self.is_accepted(&loss.id))
    }

    pub fn request(&self, list: &proto::ListInboundResponse) -> proto::SetInboundRequest {
        let more = |l: &&InboundListener| {
            self.choice(l) as i32 > l.allowed_from || l.allowed_for_now && self.is_for_good(l)
        };
        proto::SetInboundRequest {
            on: true,
            keep: list
                .listeners
                .iter()
                .filter(more)
                .map(|l| {
                    let mut kept = keep(l, self.choice(l));
                    kept.ports.retain(|port| !self.is_late(l, port));
                    kept
                })
                .collect(),
            accept_loss: self
                .losses
                .iter()
                .map(|loss| loss.id.clone())
                .filter(|id| self.is_accepted(id))
                .collect(),
            shown_tcp_ports: shown_tcp_ports(list),
        }
    }

    /// Whether the other end of `session` can connect again with the rules and
    /// the choices made here.
    pub fn comes_back(
        &self,
        session: &InboundSession,
        list: &proto::ListInboundResponse,
        rules: &[proto::RuleInfo],
    ) -> bool {
        comes_back(session, &list.listeners, |l| self.choice(l), rules)
    }
}

/// What the user agrees to with one loss, and what it means.
pub fn loss_text(loss: &proto::InboundLoss) -> (String, String) {
    let interface = convert::display_safe(&loss.interface);
    let (port, count) = (loss.port.to_string(), loss.sessions.to_string());
    let say = |key| {
        let vars = [
            ("port", &*port),
            ("interface", &interface),
            ("count", &count),
        ];
        t_fmt(key, &vars)
    };
    match (loss.kind(), loss.port) {
        (proto::InboundLossKind::Tunnel, _) => {
            (say("in_loss_tunnel"), say("in_loss_tunnel_detail"))
        }
        (_, 0) => (
            say("in_loss_ssh_unknown"),
            say("in_loss_ssh_unknown_detail"),
        ),
        _ if is_late(loss) => (say("in_loss_ssh_late"), say("in_loss_ssh_late_detail")),
        _ => (say("in_loss_ssh"), say("in_loss_ssh_detail")),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proto::ListenerOwner::{None as Nobody, OtherUser, Self_, System};

    /// What the daemon says while it filters and everything is well.
    pub(crate) fn on() -> proto::InboundStatus {
        proto::InboundStatus {
            state: InboundState::On as i32,
            on_at_boot: true,
            can_ask: true,
            kernel_filter: true,
            ..Default::default()
        }
    }

    fn port(protocol: proto::Protocol, port: u32, maybe_temporary: bool) -> proto::ListeningPort {
        proto::ListeningPort {
            protocol: protocol as i32,
            port,
            maybe_temporary,
        }
    }

    fn listener(
        id: &str,
        owner: proto::ListenerOwner,
        exe: &str,
        ports: Vec<proto::ListeningPort>,
    ) -> InboundListener {
        InboundListener {
            id: id.into(),
            owner: owner as i32,
            process: Some(proto::ProcessInfo {
                exe: exe.into(),
                uid: Some(if owner == Self_ { 1000 } else { 0 }),
                ..Default::default()
            }),
            ports,
            ..Default::default()
        }
    }

    fn session(peer: &str, local: bool, port: u32, id: &str) -> InboundSession {
        InboundSession {
            peer_ip: peer.into(),
            peer_port: 50_000,
            peer_is_local: local,
            port,
            listener_id: id.into(),
        }
    }

    /// A desktop with sshd, Avahi, two programs of the user's, a WireGuard
    /// server and a browser; somebody is connected to sshd and to Syncthing.
    pub(crate) fn list() -> proto::ListInboundResponse {
        use proto::Protocol::{Tcp, Udp};
        let mut ssh = listener("ssh", System, "/usr/bin/sshd", vec![port(Tcp, 22, false)]);
        ssh.by_port = true;
        ssh.suggested = InboundFrom::Anywhere as i32;
        ssh.process.as_mut().unwrap().service = "sshd.service".into();
        let mut avahi = listener(
            "mdns",
            System,
            "/usr/bin/avahi-daemon",
            vec![port(Udp, 5353, false)],
        );
        avahi.by_port = true;
        avahi.suggested = InboundFrom::LocalNetwork as i32;
        let syncthing = listener(
            "syncthing",
            Self_,
            "/usr/bin/syncthing",
            vec![port(Udp, 21_027, false), port(Tcp, 22_000, false)],
        );
        let jellyfin = listener(
            "jellyfin",
            Self_,
            "/usr/bin/jellyfin",
            vec![port(Tcp, 8096, false)],
        );
        let mut wireguard = listener(
            "kernel",
            Nobody,
            cfc_core::UNKNOWN_EXE,
            vec![port(Udp, 51_820, true)],
        );
        wireguard.by_port = true;
        let mut neighbour = listener(
            "neighbour",
            OtherUser,
            cfc_core::UNKNOWN_EXE,
            vec![port(Tcp, 8000, false)],
        );
        neighbour.by_port = true;
        neighbour.process.as_mut().unwrap().uid = Some(1001);
        let firefox = listener(
            "firefox",
            Self_,
            "/usr/lib/firefox/firefox",
            (0..9).map(|n| port(Udp, 40_000 + n, true)).collect(),
        );
        proto::ListInboundResponse {
            listeners: vec![
                firefox, jellyfin, syncthing, wireguard, neighbour, avahi, ssh,
            ],
            sessions: vec![
                session("203.0.113.9", false, 22, "ssh"),
                session("192.168.1.20", true, 22_000, "syncthing"),
            ],
            ..Default::default()
        }
    }

    fn setup(list: &proto::ListInboundResponse) -> Setup {
        let mut setup = Setup::default();
        setup.follow(&[], &list.listeners, &[]);
        setup
    }

    fn kept(setup: &Setup, list: &proto::ListInboundResponse) -> Vec<(String, InboundFrom)> {
        let request = setup.request(list);
        let kept = request.keep.iter();
        kept.map(|k| (k.listener_id.clone(), k.from())).collect()
    }

    /// "Blocked" beside an open computer is the worst thing the app can say.
    #[test]
    fn the_title_never_says_blocked_unless_the_kernel_filters() {
        let states = [
            InboundState::Unknown,
            InboundState::Off,
            InboundState::On,
            InboundState::DropsAll,
        ];
        for state in states {
            for on_at_boot in [false, true] {
                for can_ask in [false, true] {
                    let status = proto::InboundStatus {
                        state: state as i32,
                        on_at_boot,
                        can_ask,
                        ..Default::default()
                    };
                    let said = headline(true, Some(&status));
                    let refuses =
                        said.title.starts_with("Blocked") || said.title.starts_with("All dropped");
                    let filters = matches!(state, InboundState::On | InboundState::DropsAll);
                    assert_eq!(refuses, filters, "{state:?} {on_at_boot}: {}", said.title);
                    let well = state == InboundState::On && on_at_boot && can_ask;
                    assert_eq!(said.tone == Tone::Fine, well, "{status:?}");
                    // Without the daemon it is unknown, whatever it said last.
                    assert_eq!(headline(false, Some(&status)).title, "Unknown");
                }
            }
        }
        let old = headline(true, None);
        assert_eq!((old.title, old.tone), ("Unknown", Tone::Warning));
        assert!(old.text.contains("older than this app"), "{}", old.text);
        let lost = proto::InboundStatus {
            on_at_boot: true,
            state: InboundState::Off as i32,
            ..Default::default()
        };
        assert_eq!(headline(true, Some(&lost)).tone, Tone::Alarm);
    }

    #[test]
    fn a_daemon_that_cannot_ask_says_why() {
        let status = proto::InboundStatus {
            can_ask: false,
            cannot_ask_reason: "queue 3324 is taken".into(),
            ..on()
        };
        let said = headline(true, Some(&status));
        assert!(said.text.ends_with("Reason: queue 3324 is taken."));
        // The title is about the next boot then, and the reason goes below.
        let status = proto::InboundStatus {
            on_at_boot: false,
            ..status
        };
        let warnings = warnings(false, &status);
        assert!(warnings[0].contains("queue 3324 is taken"), "{warnings:?}");
    }

    #[test]
    fn what_threatens_ssh_and_other_firewalls_are_named() {
        let status = proto::InboundStatus {
            other_input_filters: vec!["firewalld".into(), "ufw".into()],
            ssh_ports_without_rule: vec![2222],
            ssh_ports_unprotected: vec![22],
            off_reason: InboundOffReason::Tunnel as i32,
            off_detail: "wg0".into(),
            ..on()
        };
        let said = warnings(true, &status).join("\n");
        for part in [
            "Paused: nobody is asked",
            "firewalld also filters",
            "ufw also filters",
            "sshd listens on port 2222 and no rule lets it in",
            "SSH on port 22 closes if Colony Firewall stops",
        ] {
            assert!(said.contains(part), "{part}: {said}");
        }
        assert!(!said.contains("wg0"), "it was switched on since");

        // Nothing is filtered: no pause refuses anybody, no rule is missing.
        let off = proto::InboundStatus {
            state: InboundState::Off as i32,
            on_at_boot: false,
            ..status
        };
        let said = warnings(true, &off).join("\n");
        assert!(said.contains("SSH may be reached through wg0"), "{said}");
        // Its port can be open, and SSH for an office only.
        assert!(said.contains("or let nobody behind it in to SSH"), "{said}");
        assert!(said.contains("firewalld"), "{said}");
        assert!(!said.contains("sshd") && !said.contains("Paused"), "{said}");
        for (reason, says) in [
            (InboundOffReason::SshPortUnknown, "its port was not found"),
            (InboundOffReason::Failed, "installation: wg0"),
            (InboundOffReason::BootNotFinished, "after 5 minutes"),
        ] {
            let status = proto::InboundStatus {
                off_reason: reason as i32,
                ..off.clone()
            };
            assert!(warnings(false, &status)[0].contains(says), "{reason:?}");
        }
        assert!(warnings(false, &on()).is_empty());
    }

    #[test]
    fn the_buttons_are_there_for_what_can_change() {
        let shown = |state, on_at_boot| {
            let status = proto::InboundStatus {
                state: state as i32,
                on_at_boot,
                ..Default::default()
            };
            let buttons = buttons(true, Some(&status));
            (is_on(Some(&status)), buttons.off, buttons.usable)
        };
        use InboundState::{DropsAll, Off, On, Unknown};
        assert_eq!(shown(On, true), (true, true, true));
        assert_eq!(shown(On, false), (false, true, true), "save it, or end it");
        assert_eq!(shown(Off, false), (false, false, true));
        assert_eq!(shown(Off, true), (false, true, true));
        assert_eq!(shown(DropsAll, true), (false, true, true));
        assert!(!shown(Unknown, true).2);
        assert!(!buttons(false, Some(&on())).usable);
        assert!(!buttons(true, None).usable);
        // Off as the user wants it, and the warning about it stayed for ever.
        let left_off = proto::InboundStatus {
            state: Off as i32,
            off_reason: InboundOffReason::Tunnel as i32,
            ..Default::default()
        };
        assert!(buttons(true, Some(&left_off)).off);
        assert!(warnings(false, &left_off)[1].contains("ends this message"));
    }

    /// SSH that somebody closed on purpose stood in the list as "Anywhere" when
    /// they came to open a web server.
    #[test]
    fn nothing_is_proposed_while_it_filters() {
        let list = list();
        let mut setup = Setup {
            was_on: true,
            ..Setup::default()
        };
        setup.follow(&[], &list.listeners, &[]);
        assert_eq!(kept(&setup, &list), []);
        setup.choose("jellyfin".into(), InboundFrom::Anywhere);
        let jellyfin = ("jellyfin".to_string(), InboundFrom::Anywhere);
        assert_eq!(kept(&setup, &list), [jellyfin]);
        let mut for_now = list.clone();
        for_now.listeners[6].allowed_from = InboundFrom::Anywhere as i32;
        for_now.listeners[6].allowed_for_now = true;
        setup.follow(&list.listeners, &for_now.listeners, &[]);
        assert_eq!(kept(&setup, &for_now).len(), 1, "nor to keep it for good");
    }

    #[test]
    fn only_what_the_daemon_proposes_is_chosen_at_first() {
        let list = list();
        let setup = setup(&list);
        assert_eq!(
            kept(&setup, &list),
            [
                ("mdns".to_string(), InboundFrom::LocalNetwork),
                ("ssh".to_string(), InboundFrom::Anywhere)
            ],
            "nor what somebody is connected to"
        );
        assert!(setup.request(&list).on && setup.is_ready(&list));
        // Those come first, then what is in use, and the browser's ports last.
        let shown: Vec<_> = in_order(&list).iter().map(|l| l.id.as_str()).collect();
        assert_eq!(shown[..3], ["ssh", "mdns", "syncthing"]);
        assert_eq!(shown[5..], ["firefox", "kernel"]);
    }

    #[test]
    fn a_rule_that_is_there_already_is_neither_sent_nor_lowered() {
        let mut list = list();
        list.listeners[1].allowed_from = InboundFrom::LocalNetwork as i32;
        list.listeners[6].allowed_from = InboundFrom::Anywhere as i32;
        let mut setup = setup(&list);
        let sent = |setup: &Setup| kept(setup, &list);
        assert_eq!(
            sent(&setup),
            [("mdns".to_string(), InboundFrom::LocalNetwork)]
        );
        setup.choose("jellyfin".into(), InboundFrom::Unspecified);
        assert_eq!(
            setup.choice(&list.listeners[1]),
            InboundFrom::LocalNetwork,
            "the rule still lets the local network in"
        );
        setup.choose("jellyfin".into(), InboundFrom::Anywhere);
        assert!(sent(&setup).contains(&("jellyfin".to_string(), InboundFrom::Anywhere)));
    }

    /// An Allow for port 22 from one network, which the daemon's list does not
    /// tell.
    fn ssh_from_the_office() -> proto::RuleInfo {
        proto::RuleInfo {
            enabled: true,
            action: proto::Action::Allow as i32,
            scope: Some(proto::RuleScope {
                direction: proto::Direction::Inbound as i32,
                has_direction: true,
                src_net: "203.0.113.0/24".into(),
                dst_port: 22,
                has_dst_port: true,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// The panel opened with "Anywhere" chosen for it.
    #[test]
    fn a_rule_that_says_who_may_connect_is_not_widened_by_a_proposal() {
        let rules = [ssh_from_the_office()];
        let mut list = list();
        let ssh = list.listeners[6].clone();
        assert!(is_open_in_part(&ssh, &rules));
        assert!(!is_open_in_part(&list.listeners[1], &rules));
        let mut setup = Setup::default();
        setup.follow(&[], &list.listeners, &rules);
        let mdns = ("mdns".to_string(), InboundFrom::LocalNetwork);
        assert_eq!(kept(&setup, &list), std::slice::from_ref(&mdns));

        list.listeners[6].allowed_from = InboundFrom::LocalNetwork as i32;
        assert!(!is_open_in_part(&list.listeners[6], &rules), "it is told");
        let mut setup = Setup::default();
        setup.follow(&[], &list.listeners, &[]);
        assert_eq!(kept(&setup, &list), [mdns]);
        // Whoever wants more says so.
        setup.choose("ssh".into(), InboundFrom::Anywhere);
        assert_eq!(kept(&setup, &list).len(), 2);
    }

    /// SSH is open for an hour, or by a rule that names sshd. The daemon calls
    /// it lost all the same, and the panel said to keep the port open below,
    /// where nothing could be chosen: only to accept the loss switched on.
    #[test]
    fn a_way_in_that_is_open_for_now_is_kept_for_good() {
        let anywhere = InboundFrom::Anywhere;
        let mut list = list();
        for id in [3, 6] {
            list.listeners[id].allowed_from = anywhere as i32;
            list.listeners[id].allowed_for_now = true;
        }
        let mut setup = setup(&list);
        let mdns = ("mdns".to_string(), InboundFrom::LocalNetwork);
        let ssh = ("ssh".to_string(), anywhere);
        assert_eq!(kept(&setup, &list), [mdns.clone(), ssh.clone()]);
        assert_eq!(setup.request(&list).keep[1].ports, list.listeners[6].ports);

        // The port of a VPN is not proposed, and can be kept as well.
        let loss = proto::InboundLoss {
            id: "tunnel-wg0".into(),
            kind: proto::InboundLossKind::Tunnel as i32,
            ..Default::default()
        };
        setup.refused_for(vec![loss]);
        assert!(!setup.is_ready(&list));
        setup.toggle_for_good("kernel".into());
        assert!(setup.is_ready(&list) && setup.is_for_good(&list.listeners[3]));
        let all = [("kernel".to_string(), anywhere), mdns.clone(), ssh];
        assert_eq!(kept(&setup, &list), all);
        // The choice stays with its row, and so does the one against it.
        setup.toggle_for_good("ssh".into());
        let mut now = list.clone();
        for listener in &mut now.listeners {
            listener.id = format!("new-{}", listener.id);
        }
        setup.follow(&list.listeners, &now.listeners, &[]);
        let kernel = ("new-kernel".to_string(), anywhere);
        assert_eq!(kept(&setup, &now), [kernel, ("new-mdns".into(), mdns.1)]);
        // Somebody has stored a lasting rule meanwhile.
        now.listeners[3].allowed_for_now = false;
        assert_eq!(kept(&setup, &now).len(), 1);
    }

    /// The daemon draws the secret of its ids at each start, and a program
    /// opens and closes ports while the user chooses.
    #[test]
    fn a_choice_stays_with_its_program_and_goes_to_no_other() {
        let before = list();
        let mut setup = setup(&before);
        for id in ["jellyfin", "kernel", "neighbour"] {
            setup.choose(id.into(), InboundFrom::Anywhere);
        }
        setup.choose("ssh".into(), InboundFrom::Unspecified);
        let mut now = before.clone();
        for listener in &mut now.listeners {
            listener.id = format!("new-{}", listener.id);
        }
        let find = |list: &mut proto::ListInboundResponse, id: &str| {
            let place = list.listeners.iter().position(|l| l.id == id);
            place.expect("listed")
        };
        // Jellyfin has one more port: the rule names the program.
        let jellyfin = find(&mut now, "new-jellyfin");
        let more = port(proto::Protocol::Tcp, 8920, false);
        now.listeners[jellyfin].ports.push(more);
        // Another program took the port of the neighbour's.
        let neighbour = find(&mut now, "new-neighbour");
        now.listeners[neighbour].process.as_mut().unwrap().uid = Some(1002);
        // A rule about a port follows no other port. The daemon leaves this
        // one out of the id, because it may be temporary.
        let kernel = find(&mut now, "new-kernel");
        now.listeners[kernel].id = "kernel".into();
        now.listeners[kernel].ports[0].port = 51_821;
        setup.follow(&before.listeners, &now.listeners, &[]);
        assert_eq!(
            kept(&setup, &now),
            [
                ("new-jellyfin".to_string(), InboundFrom::Anywhere),
                ("new-mdns".to_string(), InboundFrom::LocalNetwork)
            ],
            "sshd stays closed, as chosen"
        );
    }

    /// A DNS server asks from another port each time. The choice for 53 opened
    /// the new one as well, for good and for any program that gets it later.
    /// And "for good" was said of the local network, not of everybody.
    #[test]
    fn a_choice_opens_no_more_than_was_there_when_it_was_made() {
        use proto::Protocol::{Tcp, Udp};
        let anywhere = InboundFrom::Anywhere;
        let ports = vec![port(Udp, 53, false), port(Udp, 41_000, true)];
        let mut dns = listener("dns", System, "/usr/bin/dnsmasq", ports);
        dns.by_port = true;
        let mut web = listener("web", System, "/usr/bin/nginx", vec![port(Tcp, 80, false)]);
        web.by_port = true;
        web.allowed_from = InboundFrom::LocalNetwork as i32;
        web.allowed_for_now = true;
        let mut lists = [(); 3].map(|()| proto::ListInboundResponse {
            listeners: vec![dns.clone(), web.clone()],
            ..Default::default()
        });
        lists[1].listeners[0].ports[1].port = 45_678;
        lists[1].listeners[1].allowed_from = anywhere as i32;
        lists[2].listeners[0].ports[1].port = 50_001;
        let opened = |setup: &Setup, list| -> Vec<_> {
            let request = setup.request(list);
            let ports = |k: &proto::KeepOpen| k.ports.iter().map(|p| p.port).collect::<Vec<_>>();
            let kept = request.keep.iter();
            kept.map(|k| (k.from(), ports(k))).collect()
        };
        let mut setup = setup(&lists[0]);
        setup.choose("dns".into(), anywhere);
        setup.toggle_for_good("web".into());
        let expected = [
            (anywhere, vec![53, 41_000]),
            (InboundFrom::LocalNetwork, vec![80]),
        ];
        assert_eq!(opened(&setup, &lists[0]), expected);
        setup.follow(&lists[0].listeners, &lists[1].listeners, &[]);
        assert_eq!(opened(&setup, &lists[1]), [(anywhere, vec![53])]);
        setup.follow(&lists[1].listeners, &lists[2].listeners, &[]);
        assert_eq!(opened(&setup, &lists[2]), [(anywhere, vec![53])]);
        // Read once more without a change, and the port is as new as before.
        setup.follow(&lists[2].listeners, &lists[2].listeners, &[]);
        assert_eq!(opened(&setup, &lists[2]), [(anywhere, vec![53])]);
        // Chosen anew, with the port on screen.
        setup.choose("dns".into(), anywhere);
        assert_eq!(opened(&setup, &lists[2]), [(anywhere, vec![53, 50_001])]);
    }

    #[test]
    fn a_loss_is_accepted_by_itself_or_answered_by_another_choice() {
        let list = list();
        let mut setup = setup(&list);
        let loss = |id: &str, kind: proto::InboundLossKind| proto::InboundLoss {
            id: id.into(),
            kind: kind as i32,
            port: 22,
            interface: "wg0".into(),
            sessions: 2,
        };
        let ssh = loss("ssh-22", proto::InboundLossKind::SshPort);
        let tunnel = loss("tunnel-wg0", proto::InboundLossKind::Tunnel);
        setup.refused_for(vec![ssh.clone(), tunnel.clone()]);
        assert!(!setup.is_ready(&list) && !setup.accepts_a_loss());
        setup.toggle_loss("ssh-22".into());
        assert!(!setup.is_ready(&list), "one of the two");
        assert_eq!(setup.request(&list).accept_loss, ["ssh-22"]);
        setup.toggle_loss("tunnel-wg0".into());
        assert!(setup.is_ready(&list) && setup.accepts_a_loss());

        // What was accepted stays accepted, and nothing else becomes so.
        setup.refused_for(vec![tunnel.clone(), loss("ssh-2222", ssh.kind())]);
        assert!(!setup.is_ready(&list));
        assert_eq!(setup.request(&list).accept_loss, ["tunnel-wg0"]);
        setup.toggle_loss("tunnel-wg0".into());
        setup.choose("kernel".into(), InboundFrom::Anywhere);
        assert!(setup.is_ready(&list), "the daemon has to say");
        assert!(setup.request(&list).accept_loss.is_empty());
        assert_eq!(
            setup.request(&list).shown_tcp_ports,
            [22, 8000, 8096, 22_000]
        );

        let mut half = list;
        half.incomplete = true;
        assert!(!setup.is_ready(&half));

        let (title, detail) = loss_text(&ssh);
        assert!(title.starts_with("SSH on port 22"), "{title}");
        assert!(detail.starts_with("Connected now: 2."), "{detail}");
        let (title, detail) = loss_text(&tunnel);
        assert!(title.contains("through wg0"), "{title}");
        assert!(detail.contains("two minutes"), "{detail}");
    }

    /// sshd is enabled and does not run: nobody knows its port, and the app
    /// said "SSH on port 0".
    #[test]
    fn a_port_of_ssh_that_was_not_found_can_be_found_before_the_next_try() {
        let mut list = list();
        let ssh = list.listeners.pop().unwrap();
        let mut setup = setup(&list);
        let unknown = proto::InboundLoss {
            id: "ssh-unknown".into(),
            kind: proto::InboundLossKind::SshPort as i32,
            ..Default::default()
        };
        let (title, detail) = loss_text(&unknown);
        assert!(title.contains("its port was not found"), "{title}");
        assert!(detail.contains("Start the SSH service"), "{detail}");
        assert!(!format!("{title}{detail}").contains("port 0"));
        assert!(detail.ends_with("on 127.0.0.1 only, nothing closes."));

        setup.refused_for(vec![unknown]);
        setup.follow(&list.listeners, &list.listeners, &[]);
        assert!(!setup.is_ready(&list), "it would say the same");
        let before = list.listeners.clone();
        list.listeners.push(ssh);
        setup.follow(&before, &list.listeners, &[]);
        assert!(setup.is_ready(&list));
        assert!(kept(&setup, &list).contains(&("ssh".to_string(), InboundFrom::Anywhere)));
    }

    #[test]
    fn who_could_not_connect_again_depends_on_the_choices_and_the_rules() {
        let list = list();
        let [ssh, syncthing] = &list.sessions[..] else {
            panic!("two sessions");
        };
        let mut setup = setup(&list);
        assert!(setup.comes_back(ssh, &list, &[]));
        assert!(!setup.comes_back(syncthing, &list, &[]));
        setup.choose("syncthing".into(), InboundFrom::LocalNetwork);
        assert!(setup.comes_back(syncthing, &list, &[]));
        setup.choose("ssh".into(), InboundFrom::LocalNetwork);
        assert!(!setup.comes_back(ssh, &list, &[]), "from the internet");

        // A rule for the address of the caller is not in the daemon's list.
        let rule = |edit: fn(&mut proto::RuleInfo)| {
            let mut rule = ssh_from_the_office();
            edit(&mut rule);
            [rule]
        };
        assert!(setup.comes_back(ssh, &list, &rule(|_| {})));
        let others: [fn(&mut proto::RuleInfo); 7] = [
            |r| r.enabled = false,
            |r| r.action = proto::Action::Deny as i32,
            |r| r.scope.as_mut().unwrap().has_direction = false,
            |r| r.scope.as_mut().unwrap().src_net = "10.0.0.0/8".into(),
            |r| r.scope.as_mut().unwrap().src_net = "local".into(),
            |r| r.scope.as_mut().unwrap().dst_port = 2222,
            |r| r.scope.as_mut().unwrap().exe_path = "/usr/bin/curl".into(),
        ];
        for other in others {
            assert!(!setup.comes_back(ssh, &list, &rule(other)));
        }
        // sshd was on 22 when they connected, and is on 2222 now.
        let mut moved = list.clone();
        moved.listeners[6].ports[0].port = 2222;
        moved.sessions[0].listener_id.clear();
        let gone = &moved.sessions[0];
        assert!(!setup.comes_back(gone, &moved, &[]));
        assert!(!setup.comes_back(gone, &moved, &rule(|_| {})), "about 22");
        let about_2222 = rule(|r| r.scope.as_mut().unwrap().dst_port = 2222);
        assert!(setup.comes_back(gone, &moved, &about_2222));
        setup.choose("ssh".into(), InboundFrom::Anywhere);
        assert!(setup.comes_back(gone, &moved, &[]));
        // Another program that is open to them is no SSH.
        moved.listeners.pop();
        setup.choose("jellyfin".into(), InboundFrom::Anywhere);
        assert!(!setup.comes_back(&moved.sessions[0], &moved, &[]));
    }

    #[test]
    fn many_ports_are_counted_and_the_lasting_ones_come_first() {
        use proto::Protocol::{Tcp, Udp};
        let mut ports: Vec<_> = (0..40).map(|n| port(Udp, 40_000 + n, true)).collect();
        ports.push(port(Tcp, 65_000, false));
        let label = ports_label(&ports);
        assert!(label.starts_with("65000 tcp, 40000 udp, "), "{label}");
        assert!(label.ends_with(", +35"), "{label}");
        assert_eq!(ports_label(&[port(Tcp, 22, false)]), "22 tcp");
        let program = |ports| listener("x", Self_, "/x", ports);
        assert!(!is_temporary(&program(ports.clone())));
        ports.pop();
        assert!(is_temporary(&program(ports)));
    }
}
