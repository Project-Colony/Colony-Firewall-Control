//! The rule editor: its form state, how it is seeded (from a stored rule,
//! a prompt or an observed flow) and how a form becomes a rule to send.

use cfc_client::proto;

use crate::format;
use crate::i18n::{t, t_fmt};
use crate::views::prompts::{is_by_port, PromptAction};

/// Who may connect, in a rule about incoming connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The network the connection comes in on. For an Allow only.
    Local,
    /// Any address, the internet included.
    Anywhere,
    /// The address or network in [`RuleEditor::src_net`].
    Net,
}

#[derive(Debug, Clone)]
pub struct RuleEditor {
    /// Some when editing an existing rule, None when creating a new one.
    pub editing_id: Option<String>,
    pub prompt_id: Option<String>,
    pub prompt_hash_required: bool,
    /// Opened from a prompt of a daemon that groups them: it can also answer
    /// with a timed rule, or for the shown connection only.
    pub grouped_prompt: bool,
    pub duration_seconds: u32,
    pub name: String,
    pub action: proto::Action,
    pub duration: proto::Duration,
    pub exe: String,
    pub dst_host: String,
    pub dst_net: String,
    /// For a rule about incoming connections (see [`Self::is_inbound`]), in
    /// place of the destination, which is this computer.
    pub source: Source,
    pub src_net: String,
    pub dst_port: String,
    pub protocol: Option<proto::Protocol>,
    pub validation: Option<String>,
    /// The save on its way to the daemon, possibly waiting on the
    /// administrator password dialog, by its number (see
    /// `App::saving_editor`). Save stays disabled meanwhile: a new rule
    /// has no id yet, so a second click stored a second copy.
    pub saving: Option<u64>,
    /// Wall clock before which Save and Enter do nothing. Set when a click
    /// on a prompt opened the editor: its second click, or an Enter typed for
    /// another window, would store the Allow the form starts with.
    pub armed_at_ms: i64,
    /// Metadata of the rule being edited, carried through untouched.
    ///
    /// `UpsertRule` overwrites the stored row wholesale, so emitting zeroes
    /// here would reset the creation date to now, drop the hit count and
    /// silently re-enable a rule the user had turned off. A brand-new rule
    /// keeps the defaults below and lets the daemon fill them in.
    pub created_at_unix_ms: i64,
    pub hit_count: u64,
    pub enabled: bool,
    /// The edited rule's scope, so the predicates this editor has no widget
    /// for are carried through untouched.
    ///
    /// `cfc rules add --uid`, an imported opensnitch ruleset, or a
    /// checksum-pinned rule can all set these. Rebuilding the scope from
    /// the visible fields alone would silently *widen* such a rule on
    /// save: a deny scoped to one uid would start matching every user,
    /// a sha256-pinned allow would lose its binary pin, and an inbound rule
    /// (unset direction means outbound) would turn outbound with its source
    /// scope gone. Its visible fields are stale once the form is edited, so
    /// only [`hidden_scope_is_set`], [`hidden_scope_summary`], the
    /// unchanged-path check and the prompted-image pin read it, and saving
    /// overwrites them from the form.
    ///
    /// Seeded from a hash-bound prompt, it holds the prompted path and its
    /// digest.
    pub carried_scope: proto::RuleScope,
}

/// True when `scope` carries a constraint the editor cannot show, so the view
/// can tell the user rather than let them assume the visible fields are the
/// whole rule.
pub fn hidden_scope_is_set(scope: &proto::RuleScope) -> bool {
    scope.has_uid
        || !scope.exe_sha256.is_empty()
        || !scope.parent_exe.is_empty()
        || scope.has_direction
        || !scope.src_net.is_empty()
        || scope.has_src_port
}

/// One-line human summary of the hidden predicates, for that notice.
pub fn hidden_scope_summary(scope: &proto::RuleScope) -> String {
    let mut parts = Vec::new();
    if scope.has_direction {
        parts.push(
            t(match proto::Direction::try_from(scope.direction) {
                Ok(proto::Direction::Inbound) => "scope_inbound",
                Ok(proto::Direction::Outbound) => "scope_outbound",
                _ => "scope_direction_unknown",
            })
            .to_string(),
        );
    }
    // Rule fields may come from an imported ruleset: escape them like any
    // other untrusted string.
    let safe = cfc_client::convert::display_safe;
    if !scope.src_net.is_empty() {
        parts.push(t_fmt("scope_from", &[("net", &safe(&scope.src_net))]));
    }
    if scope.has_src_port {
        parts.push(t_fmt(
            "scope_src_port",
            &[("port", &scope.src_port.to_string())],
        ));
    }
    if scope.has_uid {
        parts.push(t_fmt("scope_uid", &[("uid", &scope.uid.to_string())]));
    }
    if !scope.parent_exe.is_empty() {
        parts.push(t_fmt("scope_parent", &[("exe", &safe(&scope.parent_exe))]));
    }
    if !scope.exe_sha256.is_empty() {
        let short: String = safe(&scope.exe_sha256).chars().take(12).collect();
        parts.push(t_fmt("scope_sha256", &[("digest", &short)]));
    }
    parts.join(", ")
}

impl Default for RuleEditor {
    fn default() -> Self {
        Self {
            editing_id: None,
            prompt_id: None,
            prompt_hash_required: false,
            grouped_prompt: false,
            duration_seconds: 0,
            name: String::new(),
            action: proto::Action::Allow,
            duration: proto::Duration::Always,
            exe: String::new(),
            dst_host: String::new(),
            dst_net: String::new(),
            source: Source::Anywhere,
            src_net: String::new(),
            dst_port: String::new(),
            protocol: None,
            validation: None,
            saving: None,
            armed_at_ms: 0,
            created_at_unix_ms: 0,
            hit_count: 0,
            enabled: true,
            carried_scope: proto::RuleScope::default(),
        }
    }
}

impl RuleEditor {
    /// Whether a rule saved with `exe` is an Allow for the image the prompt
    /// was about.
    fn pins_prompted_image(&self, exe: &str) -> bool {
        self.action == proto::Action::Allow && exe == self.carried_scope.exe_path
    }

    /// The digest a save with `exe` stores. An edited rule keeps its own
    /// (`build_rule_from_editor` refuses to move it to another program). A
    /// new rule keeps the prompted image's digest only as an Allow for that
    /// image: a Deny pinned to it stops matching once the file changes, and
    /// the digest of one program never matches another typed in its place.
    pub fn saved_digest(&self, exe: &str) -> String {
        if self.editing_id.is_some() || self.pins_prompted_image(exe) {
            self.carried_scope.exe_sha256.clone()
        } else {
            String::new()
        }
    }

    pub fn is_inbound(&self) -> bool {
        self.carried_scope.has_direction
            && self.carried_scope.direction() == proto::Direction::Inbound
    }

    /// Whether Save lets another machine in, for a while or for good.
    pub fn lets_a_machine_in(&self) -> bool {
        self.is_inbound() && self.action == proto::Action::Allow && self.enabled
    }

    /// Who may connect, as shown. The daemon takes `local` on an Allow only:
    /// a refusal made from such an Allow covers every peer.
    pub fn shown_source(&self) -> Source {
        match self.source {
            Source::Local if self.action != proto::Action::Allow => Source::Anywhere,
            source => source,
        }
    }

    /// The source a save with `exe` stores. "Anywhere" is the word `any` only
    /// where the daemon wants it said, in an Allow that names a program. In a
    /// rule about a port it is an empty source, which a daemon before 0.12
    /// reads too.
    fn saved_src_net(&self, exe: &str) -> Result<String, String> {
        if !self.is_inbound() {
            return Ok(self.carried_scope.src_net.clone());
        }
        let names_program = !exe.is_empty() || !self.saved_digest(exe).is_empty();
        Ok(match self.shown_source() {
            Source::Local => "local".to_string(),
            Source::Anywhere if names_program && self.action == proto::Action::Allow => {
                "any".to_string()
            }
            Source::Anywhere => String::new(),
            Source::Net => {
                let typed = self.src_net.trim();
                let one = format::host_cidr(typed);
                let net = if one.is_empty() { typed } else { &one };
                net.parse::<ipnet::IpNet>()
                    .map_err(|e| t_fmt("error_src_net", &[("error", &e.to_string())]))?;
                net.to_string()
            }
        })
    }

    /// The uid a save with `exe` stores, if any. The daemon takes no incoming
    /// rule about a program without one. The buttons of a card name the user's
    /// own; so does a program typed here.
    fn saved_uid(&self, exe: &str) -> Option<u32> {
        let carried = &self.carried_scope;
        if self.is_inbound() && !exe.is_empty() && !carried.has_uid {
            return Some(cfc_client::own_uid());
        }
        carried.has_uid.then_some(carried.uid)
    }

    /// What a save stores that no field shows, for the notice that says so.
    pub fn kept_scope(&self) -> proto::RuleScope {
        let uid = self.saved_uid(self.exe.trim());
        let mut kept = proto::RuleScope {
            exe_sha256: self.saved_digest(&self.exe),
            uid: uid.unwrap_or_default(),
            has_uid: uid.is_some(),
            ..self.carried_scope.clone()
        };
        if self.is_inbound() {
            kept.src_net.clear();
        }
        kept
    }

    pub fn from_existing(rule: &proto::RuleInfo) -> Self {
        let scope = rule.scope.as_ref();
        let src_net = scope.map_or("", |s| s.src_net.as_str());
        let source = match src_net {
            "local" => Source::Local,
            "" | "any" => Source::Anywhere,
            _ => Source::Net,
        };
        let protocol = scope
            .and_then(|s| s.has_protocol.then_some(s.protocol))
            .and_then(|p| proto::Protocol::try_from(p).ok())
            .filter(|p| !matches!(p, proto::Protocol::Unspecified));
        Self {
            editing_id: Some(rule.id.clone()),
            prompt_id: None,
            prompt_hash_required: false,
            grouped_prompt: false,
            duration_seconds: rule.duration_seconds,
            name: rule.name.clone(),
            action: proto::Action::try_from(rule.action).unwrap_or(proto::Action::Allow),
            duration: proto::Duration::try_from(rule.duration).unwrap_or(proto::Duration::Always),
            exe: scope.map(|s| s.exe_path.clone()).unwrap_or_default(),
            dst_host: scope.map(|s| s.dst_host.clone()).unwrap_or_default(),
            dst_net: scope.map(|s| s.dst_net.clone()).unwrap_or_default(),
            source,
            src_net: if source == Source::Net {
                src_net.to_string()
            } else {
                String::new()
            },
            dst_port: scope
                .and_then(|s| s.has_dst_port.then_some(s.dst_port))
                .map(|p| p.to_string())
                .unwrap_or_default(),
            protocol,
            validation: None,
            saving: None,
            armed_at_ms: 0,
            created_at_unix_ms: rule.created_at_unix_ms,
            hit_count: rule.hit_count,
            enabled: rule.enabled,
            carried_scope: scope.cloned().unwrap_or_default(),
        }
    }

    /// Seeds the editor from a pending prompt ("Customize this rule before
    /// creating it").
    ///
    /// The connection remains pending until Save submits an explicit verdict,
    /// or the daemon applies its timeout policy. In that second case the
    /// editor stays open as a new rule (see `App::detach_orphaned_editor`).
    /// Save answers the connection only when the rule covers it (see
    /// `scope_covers_prompt`); otherwise the editor also becomes a new rule
    /// and the card keeps waiting for its own answer.
    pub fn from_prompt(ev: &proto::PromptEvent) -> Self {
        let exe = ev
            .process
            .as_ref()
            .map(|p| p.exe.as_str())
            .unwrap_or_default();
        // As the buttons do: what no lasting Allow can name is opened by its
        // port, whatever program listens there.
        let by_port = is_by_port(PromptAction::AllowLocal, ev);
        let uid = ev.process.as_ref().and_then(|p| p.uid);
        let uid = uid.filter(|_| !by_port);
        let (src_ip, dst_ip, dst_port, protocol, direction) = match ev.connection.as_ref() {
            Some(c) => (
                c.src_ip.as_str(),
                c.dst_ip.as_str(),
                c.dst_port,
                c.protocol,
                c.direction,
            ),
            None => ("", "", 0, 0, 0),
        };
        let mut editor =
            Self::from_observed(exe, uid, src_ip, dst_ip, dst_port, protocol, direction);
        if ev.connection.as_ref().is_some_and(|c| c.peer_is_local) {
            editor.source = Source::Local;
        }
        editor.prompt_id = Some(ev.prompt_id.clone());
        editor.prompt_hash_required = ev.binds_to_hash;
        if ev.binds_to_hash {
            // The prompted image: its digest is kept only for an Allow that
            // still names this path (see `build_rule_from_editor`).
            editor.carried_scope.exe_path = exe.to_string();
            editor.carried_scope.exe_sha256 = ev
                .process
                .as_ref()
                .map(|p| p.sha256.clone())
                .unwrap_or_default();
        }
        if ev.cannot_allow_program && !editor.exe.is_empty() {
            // The form opens on Allow, and the daemon stores no lasting one
            // for this path. Without a path the rule is on the address, which
            // it does store.
            editor.duration = proto::Duration::Once;
        }
        editor
    }

    /// Seeds the editor from an observed flow (live feed "make rule", and
    /// a prompt's "Customize").
    ///
    /// When the executable can scope a rule, the seed is that program on
    /// that port and protocol, the same scope `cfc rules add --exe
    /// --dst-port --protocol` builds. Pinning the one address seen made a
    /// rule the next connection of the same service, to another CDN address
    /// or over IPv6, did not match, so the app stayed denied after "make
    /// rule" while the CLI rule worked (#46). The user can still type an
    /// address into the destination field.
    ///
    /// Otherwise the placeholder for an unidentified process is never
    /// seeded, since a rule on it is refused, and the numeric endpoint is
    /// pinned instead so the rule does not cover the whole port. DNS names
    /// stay diagnostic.
    ///
    /// An inbound flow keeps its direction (without it the rule would be an
    /// outbound one to our own address) and pins the one peer seen as its
    /// source. Inbound, the destination is this machine, which the daemon
    /// refuses as a scope. A rule there names a program together with `uid`,
    /// the user it runs as, or not at all: with a daemon before 0.12 no
    /// inbound flow has either.
    pub fn from_observed(
        exe: &str,
        uid: Option<u32>,
        src_ip: &str,
        dst_ip: &str,
        dst_port: u32,
        protocol: i32,
        direction: i32,
    ) -> Self {
        let protocol = proto::Protocol::try_from(protocol)
            .ok()
            .filter(|p| !matches!(p, proto::Protocol::Unspecified));
        let inbound = direction == proto::Direction::Inbound as i32;
        let uid = uid.filter(|_| inbound);
        let scopable =
            cfc_client::convert::exe_is_rule_scopable(exe) && (!inbound || uid.is_some());
        Self {
            name: String::new(),
            exe: if scopable {
                exe.to_string()
            } else {
                String::new()
            },
            dst_host: String::new(),
            dst_net: if scopable || inbound {
                String::new()
            } else {
                format::host_cidr(dst_ip)
            },
            dst_port: if dst_port == 0 {
                String::new()
            } else {
                dst_port.to_string()
            },
            protocol,
            source: if inbound {
                Source::Net
            } else {
                Source::Anywhere
            },
            src_net: if inbound {
                format::host_cidr(src_ip)
            } else {
                String::new()
            },
            carried_scope: proto::RuleScope {
                direction: if inbound { direction } else { 0 },
                has_direction: inbound,
                uid: uid.filter(|_| scopable).unwrap_or_default(),
                has_uid: uid.is_some() && scopable,
                ..Default::default()
            },
            ..Self::default()
        }
    }
}

/// `"allow /usr/bin/curl -> *:443 tcp"`: the scope of a rule for one line of
/// text, without the padding of the list.
pub fn saved_rule_summary(rule: &proto::RuleInfo) -> String {
    let padded = cfc_client::convert::rule_summary(rule);
    padded.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `"rule saved: allow /usr/bin/curl -> *:443 tcp, always"`.
pub fn saved_rule_line(rule: &proto::RuleInfo) -> String {
    let summary = saved_rule_summary(rule);
    let key = if rule.enabled {
        "log_rule_saved"
    } else {
        "log_rule_saved_disabled"
    };
    t_fmt(
        key,
        &[
            ("summary", &summary),
            ("duration", &format::duration_label(rule)),
        ],
    )
}

pub fn build_rule_from_editor(ed: &RuleEditor) -> Result<proto::RuleInfo, String> {
    let name = if ed.name.trim().is_empty() {
        "ui-added".to_string()
    } else {
        ed.name.trim().to_string()
    };

    cfc_core::RuleScope {
        dst_host: (!ed.dst_host.is_empty()).then(|| ed.dst_host.clone()),
        ..cfc_core::RuleScope::any()
    }
    .reject_hostname_policy()?;

    let dst_port = if ed.dst_port.trim().is_empty() {
        None
    } else {
        Some(
            ed.dst_port
                .trim()
                .parse::<u16>()
                .map_err(|_| t_fmt("error_port", &[("port", &ed.dst_port)]))?,
        )
    };

    let dst_net = ed.dst_net.trim();
    if !dst_net.is_empty() {
        dst_net
            .parse::<ipnet::IpNet>()
            .map_err(|e| t_fmt("error_dst_net", &[("error", &e.to_string())]))?;
    }

    // The daemon rejects a persisted Once rule outright; catch it here so
    // the user gets a sentence instead of a gRPC status.
    if matches!(
        ed.duration,
        proto::Duration::Once | proto::Duration::Unspecified
    ) {
        // "This connection only", and the prompt ended before Save.
        return Err(t(if ed.grouped_prompt {
            "error_once_without_prompt"
        } else {
            "error_saved_duration"
        })
        .into());
    }

    // The rule editor on its own only keeps a lifetime; Customize sets one.
    let keeps_lifetime = ed.editing_id.is_some() && ed.prompt_id.is_none();
    if ed.duration == proto::Duration::Seconds
        && (ed.duration_seconds == 0 || !(ed.grouped_prompt || keeps_lifetime))
    {
        return Err(t("error_timed").into());
    }

    // Need at least one scope predicate, else the rule would match
    // everything. Carried predicates count: a uid-only rule created from
    // the CLI is narrow, and refusing to save it would make it uneditable.
    // A digest the save drops does not count (the exe is empty by then).
    // Nor does the direction of an incoming rule: with nothing else it would
    // open every port to everybody.
    let inbound = ed.is_inbound();
    let scope_empty = ed.exe.trim().is_empty()
        && ed.dst_host.trim().is_empty()
        && dst_net.is_empty()
        && dst_port.is_none()
        && ed.protocol.is_none()
        && (!inbound || ed.shown_source() == Source::Anywhere)
        && !hidden_scope_is_set(&proto::RuleScope {
            exe_sha256: ed.saved_digest(""),
            has_direction: ed.carried_scope.has_direction && !inbound,
            src_net: if inbound {
                String::new()
            } else {
                ed.carried_scope.src_net.clone()
            },
            ..ed.carried_scope.clone()
        });
    if scope_empty {
        return Err(t(if inbound {
            "error_scope_empty_in"
        } else {
            "error_scope_empty"
        })
        .into());
    }

    // Validate in the user's namespace as well as the daemon's: ProtectHome
    // and PrivateTmp hide exactly the paths a person commonly enters.
    // Not trimmed: a file name may end in a space, and saving a rule for
    // "/opt/app " must not quietly retarget it to "/opt/app".
    // An edited rule's unchanged path is sent back as stored, as the daemon
    // expects: it may have become an alias since, and refusing it here left
    // such a rule impossible to rename or retarget anywhere but the CLI.
    let typed = ed.exe.as_str();
    let exe = if typed.trim().is_empty() {
        String::new()
    } else if ed.editing_id.is_some() && typed == ed.carried_scope.exe_path {
        typed.to_string()
    } else {
        cfc_core::exe_path::resolve_policy(std::path::Path::new(typed))?
            .into_path()
            .to_string_lossy()
            .into_owned()
    };

    // A digest names one binary: kept on another program, a Deny would never
    // fire and an Allow would never match.
    if ed.editing_id.is_some()
        && !ed.carried_scope.exe_sha256.is_empty()
        && exe != ed.carried_scope.exe_path
    {
        return Err(t("error_pinned_program").into());
    }

    if ed.prompt_hash_required
        && ed.pins_prompted_image(&exe)
        && ed.carried_scope.exe_sha256.is_empty()
    {
        // "This connection only" is offered while the prompt waits.
        return Err(t(if ed.grouped_prompt && ed.prompt_id.is_some() {
            "error_hash_required"
        } else {
            "prompt_cannot_allow"
        })
        .into());
    }

    // Every field this form shows is rebuilt from it; everything else is
    // carried, so a predicate the editor cannot show is never dropped and the
    // rule never widens on save.
    let uid = ed.saved_uid(&exe);
    let scope = proto::RuleScope {
        exe_sha256: ed.saved_digest(&exe),
        src_net: ed.saved_src_net(&exe)?,
        uid: uid.unwrap_or_default(),
        has_uid: uid.is_some(),
        exe_path: exe,
        dst_host: ed.dst_host.trim().to_string(),
        dst_net: dst_net.to_string(),
        dst_port: dst_port.map(u32::from).unwrap_or(0),
        has_dst_port: dst_port.is_some(),
        protocol: ed.protocol.map(|p| p as i32).unwrap_or(0),
        has_protocol: ed.protocol.is_some(),
        ..ed.carried_scope.clone()
    };

    Ok(proto::RuleInfo {
        id: ed.editing_id.clone().unwrap_or_default(),
        name,
        // Carried from the edited rule (defaults for a new one) - see
        // RuleEditor: the daemon replaces the whole row with this message.
        enabled: ed.enabled,
        action: ed.action as i32,
        duration: ed.duration as i32,
        duration_seconds: ed.duration_seconds,
        scope: Some(scope),
        created_at_unix_ms: ed.created_at_unix_ms,
        hit_count: ed.hit_count,
    })
}

/// The answer Save gives the prompt `prompt_id`: with the scope of the rule to
/// store, or without one for "this connection only".
pub fn prompt_answer(
    ed: &RuleEditor,
    prompt_id: String,
    scope: Option<proto::RuleScope>,
) -> proto::VerdictRequest {
    proto::VerdictRequest {
        prompt_id,
        action: ed.action as i32,
        duration: ed.duration as i32,
        duration_seconds: ed.duration_seconds,
        persist_scope: scope,
        keep_quiet: false,
        ..Default::default()
    }
}

/// Whether a rule with `scope` certainly matches the flow `ev` holds open.
///
/// Mirrors `cfc_core::RuleScope::matches`, including "no direction means
/// outbound". A predicate the prompt cannot decide (a parent program, a
/// legacy host name, a uid the daemon could not attribute, an address that
/// does not parse) counts as not covered, so the answer errs towards leaving
/// the flow to its card.
pub fn scope_covers_prompt(scope: &proto::RuleScope, ev: &proto::PromptEvent) -> bool {
    let Some(conn) = ev.connection.as_ref() else {
        return false;
    };
    let unknown = proto::ProcessInfo::default();
    let process = ev.process.as_ref().unwrap_or(&unknown);
    let in_net = |net: &str, ip: &str| {
        net.is_empty()
            || matches!(
                (net.parse::<ipnet::IpNet>(), ip.parse::<std::net::IpAddr>()),
                (Ok(net), Ok(ip)) if net.contains(&ip)
            )
    };
    let outbound = proto::Direction::Outbound as i32;
    let inbound = proto::Direction::Inbound as i32;
    // The cards read anything but Inbound as outgoing; so does this.
    let flow_direction = if conn.direction == inbound {
        inbound
    } else {
        outbound
    };
    let rule_direction = if scope.has_direction {
        scope.direction
    } else {
        outbound
    };
    (scope.exe_path.is_empty()
        || (cfc_client::convert::exe_is_rule_scopable(&process.exe)
            && scope.exe_path == process.exe))
        && (scope.exe_sha256.is_empty() || scope.exe_sha256 == process.sha256)
        && scope.parent_exe.is_empty()
        && (!scope.has_uid || process.uid == Some(scope.uid))
        && scope.dst_host.is_empty()
        && rule_direction == flow_direction
        && match scope.src_net.as_str() {
            // The daemon's own judgment of this address.
            "local" => conn.peer_is_local,
            "any" => true,
            net => in_net(net, &conn.src_ip),
        }
        && (!scope.has_src_port || scope.src_port == conn.src_port)
        && in_net(&scope.dst_net, &conn.dst_ip)
        && (!scope.has_dst_port || scope.dst_port == conn.dst_port)
        && (!scope.has_protocol || scope.protocol == conn.protocol)
}

/// The rule to send for an enable/disable toggle: exactly what the daemon
/// last reported, with only `enabled` flipped. Anything reconstructed here
/// would write the UI's stale view of `hit_count` / `created_at` back over
/// the daemon's own.
pub fn toggled_rule(rule: &proto::RuleInfo) -> proto::RuleInfo {
    proto::RuleInfo {
        enabled: !rule.enabled,
        ..rule.clone()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn editor_with_scope() -> RuleEditor {
        RuleEditor {
            exe: "/usr/bin/curl".into(),
            ..RuleEditor::default()
        }
    }

    #[test]
    fn editor_rejects_a_persisted_once_rule() {
        let mut ed = editor_with_scope();
        ed.duration = proto::Duration::Once;
        let err = build_rule_from_editor(&ed).unwrap_err();
        assert!(err.contains("Until restart"), "{err}");
    }

    #[test]
    fn editing_a_timed_rule_preserves_its_exact_lifetime() {
        let mut rule = existing_rule();
        rule.duration = proto::Duration::Seconds as i32;
        rule.duration_seconds = 90;
        let mut editor = RuleEditor::from_existing(&rule);
        let saved = build_rule_from_editor(&editor).unwrap();
        assert_eq!(saved.duration, rule.duration);
        assert_eq!(saved.duration_seconds, 90);
        editor.duration_seconds = 0;
        assert!(build_rule_from_editor(&editor).is_err());
        editor.duration_seconds = 90;
        editor.prompt_id = Some("pending".into());
        assert!(build_rule_from_editor(&editor).is_err());
    }

    #[test]
    fn customizing_a_grouped_prompt_can_set_a_lifetime() {
        let mut editor = RuleEditor::from_prompt(&prompt_event());
        editor.duration = proto::Duration::Seconds;
        editor.duration_seconds = 3_600;
        assert!(
            build_rule_from_editor(&editor).is_err(),
            "a daemon without grouping would refuse the answer"
        );
        editor.grouped_prompt = true;
        let rule = build_rule_from_editor(&editor).unwrap();
        assert_eq!(rule.duration, proto::Duration::Seconds as i32);
        assert_eq!(rule.duration_seconds, 3_600);
        let answer = prompt_answer(&editor, "p1".into(), rule.scope.clone());
        assert_eq!(answer.duration(), proto::Duration::Seconds);
        assert_eq!(answer.duration_seconds, 3_600);
        assert_eq!(answer.persist_scope, rule.scope);
        assert!(!answer.keep_quiet);
        // The prompt ended meanwhile: the same rule is stored on its own.
        editor.prompt_id = None;
        assert_eq!(
            build_rule_from_editor(&editor).unwrap().duration_seconds,
            3_600
        );
        // "This connection only" has nothing left to answer then.
        editor.duration = proto::Duration::Once;
        editor.duration_seconds = 0;
        let err = build_rule_from_editor(&editor).unwrap_err();
        assert!(err.contains("connection is gone"), "{err}");
    }

    #[test]
    fn editor_requires_at_least_one_predicate() {
        let ed = RuleEditor::default();
        assert!(build_rule_from_editor(&ed).is_err());
    }

    #[test]
    fn editor_refuses_hostname_policy_without_dropping_it() {
        let mut ed = editor_with_scope();
        ed.dst_host = "example.org".into();
        assert!(build_rule_from_editor(&ed).is_err());
        assert_eq!(ed.dst_host, "example.org");
        ed.dst_host.clear();
        ed.dst_net = "2001:db8::1/128".into();
        assert!(build_rule_from_editor(&ed).is_ok());
    }

    #[test]
    fn editor_keeps_an_executable_path_verbatim() {
        let mut ed = editor_with_scope();
        ed.exe = "/usr/bin/cfc-test-app ".into();
        let rule = build_rule_from_editor(&ed).unwrap();
        assert_eq!(rule.scope.unwrap().exe_path, "/usr/bin/cfc-test-app ");
    }

    #[test]
    fn editor_builds_a_persistable_rule() {
        let rule = build_rule_from_editor(&editor_with_scope()).unwrap();
        assert_eq!(rule.duration, proto::Duration::Always as i32);
        assert_eq!(rule.scope.unwrap().exe_path, "/usr/bin/curl");
    }

    #[test]
    fn editor_sends_an_unchanged_alias_back_but_refuses_a_typed_one() {
        // /proc/self/exe is a symlink on every Linux, so it stands in for a
        // stored path that has since become an alias.
        let mut rule = existing_rule();
        rule.scope.as_mut().unwrap().exe_path = "/proc/self/exe".into();
        let mut ed = RuleEditor::from_existing(&rule);
        ed.name = "renamed".into();
        let saved = build_rule_from_editor(&ed).expect("unchanged path is kept");
        assert_eq!(saved.scope.unwrap().exe_path, "/proc/self/exe");

        let mut fresh = editor_with_scope();
        fresh.exe = "/proc/self/exe".into();
        assert!(build_rule_from_editor(&fresh).is_err());
    }

    #[test]
    fn observed_seed_scopes_by_program_or_pins_the_endpoint_without_one() {
        let ed = RuleEditor::from_observed("/bin/x", None, "", "1.2.3.4", 443, 1, 0);
        assert_eq!(ed.exe, "/bin/x");
        assert!(ed.dst_host.is_empty());
        assert!(
            ed.dst_net.is_empty(),
            "a program rule is not pinned to one address"
        );
        assert_eq!(ed.dst_port, "443");

        for exe in [cfc_client::convert::UNKNOWN_EXE, ""] {
            let ed = RuleEditor::from_observed(exe, None, "", "2001:db8::1", 0, 0, 0);
            assert!(ed.exe.is_empty(), "{exe:?} is never seeded");
            assert_eq!(ed.dst_net, "2001:db8::1/128");
            assert!(ed.dst_port.is_empty());
            assert!(ed.protocol.is_none());
        }

        // Inbound: the peer seen, never our own address, which the daemon
        // refuses as an inbound scope.
        let inbound = proto::Direction::Inbound as i32;
        let ed = RuleEditor::from_observed(
            cfc_client::convert::UNKNOWN_EXE,
            None,
            "192.168.1.20",
            "10.0.0.2",
            8384,
            1,
            inbound,
        );
        let scope = build_rule_from_editor(&ed).unwrap().scope.unwrap();
        assert!(scope.has_direction);
        assert_eq!(scope.direction, inbound);
        assert_eq!(scope.src_net, "192.168.1.20/32");
        assert!(scope.dst_net.is_empty());
        assert!(scope.exe_path.is_empty());
        assert_eq!(scope.dst_port, 8384);
    }

    #[test]
    fn a_saved_rule_is_described_by_its_stored_scope() {
        let rule = proto::RuleInfo {
            action: proto::Action::Allow as i32,
            duration: proto::Duration::Always as i32,
            enabled: true,
            scope: Some(proto::RuleScope {
                exe_path: "/usr/bin/curl".into(),
                dst_port: 443,
                has_dst_port: true,
                protocol: proto::Protocol::Tcp as i32,
                has_protocol: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let line = saved_rule_line(&rule);
        assert!(
            line.starts_with("rule saved: allow /usr/bin/curl -> *:443 tcp"),
            "{line}"
        );
    }

    /// A rule as the daemon reports it: created a while ago, already hit,
    /// and deliberately switched off by the user.
    fn existing_rule() -> proto::RuleInfo {
        proto::RuleInfo {
            id: "rule-1".into(),
            name: "let curl out".into(),
            enabled: false,
            action: proto::Action::Deny as i32,
            duration: proto::Duration::Always as i32,
            scope: Some(proto::RuleScope {
                exe_path: "/usr/bin/curl".into(),
                dst_port: 443,
                has_dst_port: true,
                ..Default::default()
            }),
            created_at_unix_ms: 1_700_000_000_000,
            hit_count: 42,
            duration_seconds: 0,
        }
    }

    /// A rule narrowed by predicates the editor has no widget for - the
    /// shape `cfc rules add --uid` and opensnitch imports produce.
    fn rule_with_hidden_scope() -> proto::RuleInfo {
        proto::RuleInfo {
            scope: Some(proto::RuleScope {
                exe_path: "/usr/bin/curl".into(),
                exe_sha256: "abc123def456abc123def456abc123def456abc123def456".into(),
                parent_exe: "/usr/bin/bash".into(),
                uid: 1000,
                has_uid: true,
                ..Default::default()
            }),
            ..existing_rule()
        }
    }

    #[test]
    fn editing_keeps_scope_predicates_the_editor_cannot_show() {
        // Dropping these would WIDEN the rule: a deny scoped to one uid
        // would start matching every user on the host, and a checksum-
        // pinned allow would lose its binary pin.
        let original = rule_with_hidden_scope();
        let mut ed = RuleEditor::from_existing(&original);
        ed.dst_port = "8443".into(); // the user changes only the port

        let sent = build_rule_from_editor(&ed).expect("valid");
        let scope = sent.scope.expect("scope");
        let orig = original.scope.unwrap();
        assert_eq!(scope.uid, orig.uid);
        assert!(scope.has_uid);
        assert_eq!(scope.exe_sha256, orig.exe_sha256);
        assert_eq!(scope.parent_exe, orig.parent_exe);
        assert_eq!(scope.dst_port, 8443, "the intended edit still applies");
    }

    /// The daemon takes `local` on an Allow only.
    #[test]
    fn an_allow_from_local_can_be_turned_into_a_refusal_of_every_peer() {
        let mut rule = existing_rule();
        rule.action = proto::Action::Allow as i32;
        let scope = rule.scope.as_mut().unwrap();
        scope.direction = proto::Direction::Inbound as i32;
        scope.has_direction = true;
        scope.uid = 1000;
        scope.has_uid = true;
        scope.src_net = "local".into();
        let mut ed = RuleEditor::from_existing(&rule);
        let saved = |ed: &RuleEditor| build_rule_from_editor(ed).unwrap().scope.unwrap();
        assert_eq!(saved(&ed).src_net, "local");
        for refusal in [proto::Action::Deny, proto::Action::Reject] {
            ed.action = refusal;
            let scope = saved(&ed);
            assert_eq!(scope.src_net, "");
            assert!(scope.has_uid && scope.has_direction, "nothing else goes");
        }
        // A network is kept, and so is `local` when the user changes back.
        ed.source = Source::Net;
        ed.src_net = "10.0.0.0/8".into();
        assert_eq!(saved(&ed).src_net, "10.0.0.0/8");
        ed.source = Source::Local;
        ed.action = proto::Action::Allow;
        assert_eq!(saved(&ed).src_net, "local");
    }

    #[test]
    fn a_rule_scoped_only_by_hidden_predicates_is_still_editable() {
        // Validation must count carried predicates, else a uid-only rule
        // could never be saved from the GUI at all.
        let uid_only = proto::RuleInfo {
            scope: Some(proto::RuleScope {
                uid: 1000,
                has_uid: true,
                ..Default::default()
            }),
            ..existing_rule()
        };
        let ed = RuleEditor::from_existing(&uid_only);
        assert!(hidden_scope_is_set(&ed.carried_scope));
        assert!(build_rule_from_editor(&ed).is_ok());

        // A genuinely empty scope is still refused.
        let empty = RuleEditor {
            name: "everything".into(),
            ..RuleEditor::default()
        };
        assert!(build_rule_from_editor(&empty).is_err());
    }

    #[test]
    fn a_pinned_rule_keeps_its_digest_only_for_its_own_program() {
        let mut editor = RuleEditor::from_existing(&rule_with_hidden_scope());
        let digest = &editor.carried_scope.exe_sha256.clone();
        let saved = build_rule_from_editor(&editor).unwrap().scope.unwrap();
        assert_eq!(&saved.exe_sha256, digest, "unchanged program");

        for other in ["/usr/bin/cfc-test-other", ""] {
            editor.exe = other.into();
            editor.dst_port = "443".into();
            let err = build_rule_from_editor(&editor).unwrap_err();
            assert!(err.contains("pinned"), "{other:?}: {err}");
        }
    }

    #[test]
    fn hidden_scope_summary_names_each_predicate() {
        let ed = RuleEditor::from_existing(&rule_with_hidden_scope());
        let summary = hidden_scope_summary(&ed.carried_scope);
        assert!(summary.contains("uid 1000"), "{summary}");
        assert!(summary.contains("/usr/bin/bash"), "{summary}");
        assert!(summary.contains("sha256 abc123def456"), "{summary}");
        assert!(!hidden_scope_is_set(&proto::RuleScope::default()));

        let bidi = proto::RuleScope {
            parent_exe: "/home/u/\u{202e}hs.exe".into(),
            src_net: "\u{2066}10.0.0.0/8".into(),
            ..Default::default()
        };
        let summary = hidden_scope_summary(&bidi);
        assert!(!summary.contains(['\u{202e}', '\u{2066}']), "{summary}");
    }

    #[test]
    fn editing_a_rule_preserves_its_metadata() {
        let original = existing_rule();
        let mut ed = RuleEditor::from_existing(&original);
        // The user changes one field and saves.
        ed.dst_port = "8443".into();

        let rebuilt = build_rule_from_editor(&ed).unwrap();
        assert_eq!(rebuilt.id, original.id);
        assert_eq!(
            rebuilt.created_at_unix_ms, original.created_at_unix_ms,
            "editing must not reset the creation date"
        );
        assert_eq!(
            rebuilt.hit_count, original.hit_count,
            "editing must not zero the hit count"
        );
        assert!(
            !rebuilt.enabled,
            "editing must not re-enable a rule the user disabled"
        );
        assert_eq!(rebuilt.scope.unwrap().dst_port, 8443);
    }

    #[test]
    fn a_new_rule_starts_with_empty_metadata() {
        let rule = build_rule_from_editor(&editor_with_scope()).unwrap();
        assert!(rule.id.is_empty(), "the daemon assigns the id");
        assert_eq!(rule.created_at_unix_ms, 0, "the daemon stamps the creation");
        assert_eq!(rule.hit_count, 0);
        assert!(rule.enabled);
    }

    #[test]
    fn a_rule_seeded_from_an_observed_flow_is_new() {
        let ed = RuleEditor::from_observed("/bin/x", None, "", "1.2.3.4", 443, 1, 0);
        assert_eq!(ed.created_at_unix_ms, 0);
        assert_eq!(ed.hit_count, 0);
        assert!(ed.enabled);
        assert!(ed.editing_id.is_none());
    }

    #[test]
    fn toggling_enabled_changes_nothing_else() {
        let original = existing_rule();
        let toggled = toggled_rule(&original);
        assert!(toggled.enabled);
        assert_eq!(
            toggled,
            proto::RuleInfo {
                enabled: true,
                ..original.clone()
            },
            "the toggle must round-trip the rule as received"
        );
        // Toggling twice is a no-op: no hit count drift per click.
        assert_eq!(toggled_rule(&toggled), original);
    }

    pub(crate) fn prompt_event() -> proto::PromptEvent {
        proto::PromptEvent {
            prompt_id: "p1".into(),
            connection: Some(proto::ConnectionInfo {
                protocol: proto::Protocol::Tcp as i32,
                dst_ip: "93.184.216.34".into(),
                dst_port: 443,
                dst_host: "example.com".into(),
                ..Default::default()
            }),
            process: Some(proto::ProcessInfo {
                exe: "/usr/bin/curl".into(),
                ..Default::default()
            }),
            deadline_unix_ms: 1_700_000_015_000,
            binds_to_hash: false,
            undecided_rule_id: String::new(),
            ..Default::default()
        }
    }

    use crate::views::prompts::tests::inbound_event;

    fn saved_scope(ed: &RuleEditor) -> proto::RuleScope {
        build_rule_from_editor(ed).unwrap().scope.unwrap()
    }

    /// The daemon refuses an inbound rule about a program that does not name
    /// its user and, as an Allow, who may connect.
    #[test]
    fn customizing_an_incoming_prompt_opens_on_its_program_port_and_network() {
        let ev = inbound_event();
        let ed = RuleEditor::from_prompt(&ev);
        assert!(ed.is_inbound() && ed.lets_a_machine_in());
        let scope = saved_scope(&ed);
        assert_eq!(scope.exe_path, "/usr/bin/syncthing");
        assert_eq!((scope.has_uid, scope.uid), (true, 1000));
        assert_eq!(scope.direction(), proto::Direction::Inbound);
        assert_eq!((scope.src_net.as_str(), scope.dst_port), ("local", 22_000));
        assert!(scope.dst_net.is_empty() && !scope.has_src_port);
        assert!(scope_covers_prompt(&scope, &ev));

        // From elsewhere: the one address, never everybody.
        let mut outside = ev.clone();
        let connection = outside.connection.as_mut().unwrap();
        connection.peer_is_local = false;
        connection.src_ip = "2001:db8::7".into();
        let mut ed = RuleEditor::from_prompt(&outside);
        assert_eq!(saved_scope(&ed).src_net, "2001:db8::7/128");
        assert!(scope_covers_prompt(&saved_scope(&ed), &outside));
        ed.source = Source::Local;
        assert!(!scope_covers_prompt(&saved_scope(&ed), &outside));
        ed.source = Source::Anywhere;
        assert_eq!(saved_scope(&ed).src_net, "any");
        assert!(scope_covers_prompt(&saved_scope(&ed), &outside));
        assert!(!scope_covers_prompt(&saved_scope(&ed), &prompt_event()));

        // What no lasting Allow can name is opened by its port.
        let mut nameless = ev;
        nameless.cannot_allow_program = true;
        nameless.binds_to_hash = true;
        let mut ed = RuleEditor::from_prompt(&nameless);
        assert_eq!(ed.duration, proto::Duration::Always);
        let scope = saved_scope(&ed);
        assert!(scope.exe_path.is_empty() && scope.exe_sha256.is_empty() && !scope.has_uid);
        assert_eq!((scope.src_net.as_str(), scope.dst_port), ("local", 22_000));
        assert!(scope_covers_prompt(&scope, &nameless));
        ed.source = Source::Anywhere;
        assert_eq!(
            saved_scope(&ed).src_net,
            "",
            "a daemon before 0.12 reads it"
        );
    }

    #[test]
    fn who_may_connect_is_read_back_as_it_was_stored() {
        let stored = |src_net: &str, action: proto::Action| {
            let mut rule = existing_rule();
            rule.action = action as i32;
            let scope = rule.scope.as_mut().unwrap();
            scope.direction = proto::Direction::Inbound as i32;
            scope.has_direction = true;
            scope.has_uid = true;
            scope.uid = 1000;
            scope.src_net = src_net.into();
            rule
        };
        use proto::Action::{Allow, Deny};
        for (src_net, action, shown) in [
            ("local", Allow, Source::Local),
            ("any", Allow, Source::Anywhere),
            ("", Deny, Source::Anywhere),
            ("10.0.0.0/8", Allow, Source::Net),
            ("10.0.0.0/8", Deny, Source::Net),
        ] {
            let rule = stored(src_net, action);
            let ed = RuleEditor::from_existing(&rule);
            assert_eq!(ed.shown_source(), shown);
            assert_eq!(build_rule_from_editor(&ed).unwrap(), rule);
            assert!(ed.kept_scope().src_net.is_empty(), "it has a field");
        }
        // A source of an outgoing rule has none.
        let mut outgoing = stored("10.0.0.0/8", Allow);
        outgoing.scope.as_mut().unwrap().has_direction = false;
        let ed = RuleEditor::from_existing(&outgoing);
        assert_eq!(ed.kept_scope().src_net, "10.0.0.0/8");
        assert_eq!(saved_scope(&ed).src_net, "10.0.0.0/8");
    }

    #[test]
    fn an_address_typed_as_the_source_becomes_a_network() {
        let mut ed = RuleEditor::from_prompt(&inbound_event());
        ed.source = Source::Net;
        for (typed, stored) in [
            (" 192.168.1.20 ", "192.168.1.20/32"),
            ("fe80::1", "fe80::1/128"),
            ("192.168.1.0/24", "192.168.1.0/24"),
        ] {
            ed.src_net = typed.into();
            assert_eq!(saved_scope(&ed).src_net, stored);
        }
        for wrong in ["", "home", "local"] {
            ed.src_net = wrong.into();
            let error = build_rule_from_editor(&ed).unwrap_err();
            assert!(error.contains("network invalid"), "{wrong}: {error}");
        }
    }

    #[test]
    fn a_program_typed_into_an_incoming_rule_is_the_users_own() {
        let mut ev = inbound_event();
        ev.cannot_allow_program = true;
        let mut ed = RuleEditor::from_prompt(&ev);
        assert!(!ed.kept_scope().has_uid);
        ed.exe = "/usr/bin/cfc-test-app".into();
        let scope = saved_scope(&ed);
        assert_eq!((scope.has_uid, scope.uid), (true, cfc_client::own_uid()));
        assert_eq!(ed.kept_scope().uid, scope.uid, "and the form says so");
    }

    /// Its direction alone is no restriction: everybody would reach every port.
    #[test]
    fn an_incoming_rule_for_everybody_and_everything_is_refused() {
        let mut ed = RuleEditor::from_prompt(&inbound_event());
        ed.carried_scope.has_uid = false;
        ed.exe.clear();
        ed.dst_port.clear();
        ed.protocol = None;
        ed.source = Source::Anywhere;
        let error = build_rule_from_editor(&ed).unwrap_err();
        assert!(error.contains("who may connect"), "{error}");
        ed.dst_port = "22".into();
        assert!(build_rule_from_editor(&ed).is_ok());
    }

    /// Customize is the only way to a lasting answer for a program nobody
    /// could name, and it opened with the prepared rule hidden.
    #[test]
    fn customizing_an_unknown_program_opens_on_a_rule_for_the_address() {
        let mut event = prompt_event();
        event.cannot_allow_program = true;
        event.cannot_block_program = true;
        for exe in ["", cfc_core::UNKNOWN_EXE] {
            event.process.as_mut().unwrap().exe = exe.into();
            let editor = RuleEditor::from_prompt(&event);
            assert_eq!(editor.duration, proto::Duration::Always);
            let scope = build_rule_from_editor(&editor).unwrap().scope.unwrap();
            assert_eq!(scope.dst_net, "93.184.216.34/32");
            assert_eq!((scope.exe_path.as_str(), scope.dst_port), ("", 443));
            assert!(scope_covers_prompt(&scope, &event));
        }
        // A path that is not UTF-8 arrives altered: a rule on it never fires.
        event.process.as_mut().unwrap().exe = "/opt/\u{fffd}app".into();
        let editor = RuleEditor::from_prompt(&event);
        assert_eq!(editor.duration, proto::Duration::Once);
    }

    #[test]
    fn customization_cannot_save_an_allow_without_its_required_hash() {
        let mut event = prompt_event();
        event.binds_to_hash = true;
        let mut editor = RuleEditor::from_prompt(&event);
        assert!(build_rule_from_editor(&editor).is_err());
        editor.action = proto::Action::Deny;
        assert!(build_rule_from_editor(&editor).is_ok());
    }

    #[test]
    fn customizing_a_prompt_preserves_the_promised_digest() {
        let mut event = prompt_event();
        event.binds_to_hash = true;
        event.process.as_mut().unwrap().sha256 = "a".repeat(64);
        let editor = RuleEditor::from_prompt(&event);
        assert_eq!(
            build_rule_from_editor(&editor)
                .unwrap()
                .scope
                .unwrap()
                .exe_sha256,
            "a".repeat(64)
        );
    }

    /// A blocked self-updating program must stay blocked after its file
    /// changes, so a customized Deny is a path rule like the card's own.
    #[test]
    fn only_an_allow_for_the_prompted_image_keeps_its_digest() {
        let mut event = prompt_event();
        event.binds_to_hash = true;
        event.process.as_mut().unwrap().sha256 = "a".repeat(64);
        let mut editor = RuleEditor::from_prompt(&event);
        let digest = |ed: &RuleEditor| {
            build_rule_from_editor(ed)
                .unwrap()
                .scope
                .unwrap()
                .exe_sha256
        };
        for action in [proto::Action::Deny, proto::Action::Reject] {
            editor.action = action;
            assert!(digest(&editor).is_empty(), "{action:?}");
        }
        editor.action = proto::Action::Allow;
        assert_eq!(digest(&editor), "a".repeat(64));
        // Another program typed in its place is not pinned to this one's
        // digest, and is not held to the prompted image's hash either.
        editor.exe = "/usr/bin/cfc-test-other".into();
        assert!(digest(&editor).is_empty());

        // A dropped digest does not count as a predicate.
        editor.action = proto::Action::Deny;
        editor.exe.clear();
        editor.dst_port.clear();
        editor.protocol = None;
        assert!(build_rule_from_editor(&editor).is_err());
    }

    #[test]
    fn customizing_a_prompt_seeds_a_new_rule_from_it() {
        let ed = RuleEditor::from_prompt(&prompt_event());
        assert_eq!(ed.exe, "/usr/bin/curl");
        assert!(ed.dst_host.is_empty());
        assert!(ed.dst_net.is_empty());
        assert_eq!(ed.dst_port, "443");
        assert_eq!(ed.protocol, Some(proto::Protocol::Tcp));
        // It is a new rule, not an edit of an existing one.
        assert!(ed.editing_id.is_none());
        assert_eq!(ed.created_at_unix_ms, 0);
        // Whatever the user saves has to be persistable, so it must not
        // inherit the prompt's one-off semantics.
        assert_eq!(ed.duration, proto::Duration::Always);
        assert!(build_rule_from_editor(&ed).is_ok());
    }

    #[test]
    fn customizing_an_empty_prompt_does_not_seed_a_match_everything_rule() {
        let ed = RuleEditor::from_prompt(&proto::PromptEvent::default());
        assert!(ed.exe.is_empty());
        assert!(ed.dst_host.is_empty());
        assert!(ed.dst_net.is_empty());
        assert!(ed.protocol.is_none());
        // Nothing to scope on, so saving is refused rather than silently
        // writing a rule that matches every program.
        assert!(build_rule_from_editor(&ed).is_err());
    }

    #[test]
    fn coverage_needs_every_predicate_of_the_rule_to_hold() {
        let ev = prompt_event();
        let base = proto::RuleScope {
            exe_path: "/usr/bin/curl".into(),
            dst_port: 443,
            has_dst_port: true,
            protocol: proto::Protocol::Tcp as i32,
            has_protocol: true,
            ..Default::default()
        };
        let covers = |edit: fn(&mut proto::RuleScope)| {
            let mut scope = base.clone();
            edit(&mut scope);
            scope_covers_prompt(&scope, &ev)
        };
        assert!(covers(|_| {}));
        assert!(covers(|s| s.exe_path.clear()));
        assert!(covers(|s| s.dst_net = "93.184.216.34/32".into()));
        assert!(!covers(|s| s.dst_net = "10.0.0.0/8".into()));
        assert!(!covers(|s| s.dst_net = "not a net".into()));
        assert!(!covers(|s| s.dst_port = 80));
        assert!(!covers(|s| s.protocol = proto::Protocol::Udp as i32));
        assert!(!covers(|s| s.exe_path = "/usr/bin/wget".into()));
        assert!(!covers(|s| {
            s.has_direction = true;
            s.direction = proto::Direction::Inbound as i32;
        }));
        assert!(!covers(|s| {
            s.has_src_port = true;
            s.src_port = 1;
        }));
        // Predicates the prompt cannot decide.
        assert!(!covers(|s| s.parent_exe = "/usr/bin/bash".into()));
        assert!(!covers(|s| s.dst_host = "example.com".into()));
        assert!(!covers(|s| {
            s.has_uid = true;
            s.uid = 1000;
        }));
        assert!(!covers(|s| s.exe_sha256 = "a".repeat(64)));

        let mut attributed = ev.clone();
        let process = attributed.process.as_mut().unwrap();
        process.uid = Some(1000);
        process.sha256 = "a".repeat(64);
        let mut scope = base.clone();
        scope.has_uid = true;
        scope.uid = 1000;
        scope.exe_sha256 = "a".repeat(64);
        assert!(scope_covers_prompt(&scope, &attributed));

        // An unidentified process satisfies no program rule.
        attributed.process.as_mut().unwrap().exe = cfc_client::convert::UNKNOWN_EXE.into();
        assert!(!scope_covers_prompt(&base, &attributed));
        assert!(!scope_covers_prompt(
            &base,
            &proto::PromptEvent {
                connection: None,
                ..ev
            }
        ));
    }
}
