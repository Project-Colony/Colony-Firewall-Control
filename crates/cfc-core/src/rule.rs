//! Rule: a persisted decision policy that maps Connection -> Verdict.
//!
//! Loosely modeled on opensnitch's rule format, simplified for v0.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Allow,
    Deny,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Duration {
    Once,
    UntilRestart,
    #[default]
    Always,
    Seconds(u32),
}

/// Where a flow may come from: what the `src_net` of a rule holds.
///
/// `local` and `any` are words in the field that holds a network, not a field
/// of their own. Every version before 0.12 fails to parse them and drops the
/// whole rule, while it would ignore an unknown field and read "local
/// network" as "anywhere".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum SrcNet {
    Net(IpNet),
    /// Whatever network the packet's interface is on when it arrives
    /// ([`crate::Connection::src_local`]). Inbound Allow rules only.
    Local,
    /// Any address, the internet included. Inbound rules only. It narrows
    /// nothing; it says that somebody chose "anywhere".
    Any,
}

impl std::str::FromStr for SrcNet {
    type Err = ipnet::AddrParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "local" => Ok(Self::Local),
            "any" => Ok(Self::Any),
            net => net.parse().map(Self::Net),
        }
    }
}

impl std::fmt::Display for SrcNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Net(net) => net.fmt(f),
            Self::Local => f.write_str("local"),
            Self::Any => f.write_str("any"),
        }
    }
}

impl TryFrom<String> for SrcNet {
    type Error = ipnet::AddrParseError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<SrcNet> for String {
    fn from(src: SrcNet) -> Self {
        src.to_string()
    }
}

/// What this rule matches on.
///
/// Every predicate is optional; `#[serde(default)]` on each field keeps old
/// readers compatible with scopes serialized by newer versions that add
/// fields (unknown fields are ignored, missing fields fall back to `None`).
/// An ignored field is usually a predicate, so ignoring it widens the rule.
/// The daemon's rule store quarantines a stored Allow that carries one, but
/// only from the build that added that check: daemons up to 0.9.3 load the
/// rule without the field. If downgrades to those versions must stay safe,
/// adding a narrowing predicate needs a bump of the rule store's
/// `SCHEMA_VERSION`, and those daemons then refuse to open the database.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleScope {
    /// Which way the flow goes. `None` means **outbound**, not both.
    ///
    /// Load-bearing for inbound rules, and the reason `src_net`/`src_port`
    /// exist below: `dst_*` is the packet's destination, so it means the remote
    /// peer outbound and **this machine** inbound. A rule that does not say
    /// which direction it is about therefore means different things to the two
    /// hooks. Outbound-only rules can leave it unset - that was every rule
    /// before inbound filtering existed, and they keep working.
    #[serde(default)]
    pub direction: Option<crate::Direction>,
    #[serde(default)]
    pub exe_path: Option<PathBuf>,
    #[serde(default)]
    pub exe_sha256: Option<String>,
    #[serde(default)]
    pub parent_exe: Option<PathBuf>,
    #[serde(default)]
    pub uid: Option<u32>,
    /// Legacy policy only: retained as uncertainty at its original priority.
    /// New rules must use numeric `dst_net`; DNS names are diagnostic only.
    #[serde(default)]
    pub dst_host: Option<String>,
    #[serde(default)]
    pub dst_net: Option<IpNet>,
    #[serde(default)]
    pub dst_port: Option<u16>,
    /// The packet's *source* network: the remote peer on an inbound flow, this
    /// machine on an outbound one.
    ///
    /// Exists because `dst_net` cannot express "who may reach us" - inbound,
    /// the destination is always this host. `reject_inbound_destination_scope`
    /// turns the mistake into an error rather than a rule that quietly matches
    /// nothing.
    #[serde(default)]
    pub src_net: Option<SrcNet>,
    /// The packet's source port. Rarely useful outbound (it is ephemeral);
    /// inbound it is the port the peer is calling from.
    #[serde(default)]
    pub src_port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<crate::Protocol>,
}

/// Whether the kernel handles the packets of `protocol` itself: ICMP, and the
/// tunnels IPIP (4), 6in4 (41), GRE (47), ESP (50) and AH (51). What comes out
/// of a tunnel passes the inbound chain again.
///
/// Any other protocol may have a program behind it, SCTP for one, and a
/// refusal that names a program then holds the packet up.
fn reaches_no_program(protocol: crate::Protocol) -> bool {
    use crate::Protocol::{Icmp, Other};
    matches!(protocol, Icmp | Other(4 | 41 | 47 | 50 | 51))
}

/// Longest `exe_path` a rule may carry.
///
/// `PATH_MAX` on Linux is 4096 including the terminator, so nothing longer can
/// name a file that exists. Rules are matched by exact string equality against
/// `/proc/<pid>/exe`, so a longer one is unmatchable by construction.
pub const MAX_EXE_PATH_LEN: usize = 4096;

/// Largest executable either side will hash for an `exe_sha256` predicate.
///
/// One constant, two enforcers, and they must agree: the daemon refuses to
/// hash a running image past this (a hash-scoped rule then abstains and the
/// packet path decides), and the CLI's `--pin-hash` refuses to *create* a
/// rule past it - otherwise the CLI could happily pin a digest the daemon
/// will never compute, producing a rule that lists, ranks, and never fires.
/// The two copies lived in their own crates for a while with a keep-in-step
/// comment doing the work of a type system; this is the constant that
/// comment described.
pub const SHA256_MAX_LEN: u64 = 64 * 1024 * 1024;

/// Canonical form of an `exe_sha256` predicate: 64 lowercase hex characters.
///
/// The daemon computes digests in lowercase hex and matches by exact string
/// equality, so a rule carrying `ABCD…`, whitespace, or a truncated digest
/// would list, rank, and never fire - indistinguishable from working. Every
/// door a digest can enter through (the wire, `rules import`, `--sha256`)
/// funnels through this instead of trusting its caller's casing.
///
/// Two error shapes on purpose: "wrong length" and "right length, wrong
/// character" are different mistakes, and a message that says "must be 64
/// hexadecimal characters; got 64 of them" helps nobody.
pub fn canonical_exe_sha256(hex: &str) -> Result<String, String> {
    let hex = hex.trim().to_ascii_lowercase();
    if hex.len() != 64 {
        return Err(format!(
            "exe_sha256 must be 64 hexadecimal characters; got {}",
            hex.len()
        ));
    }
    if let Some(bad) = hex.chars().find(|c| !c.is_ascii_hexdigit()) {
        return Err(format!("exe_sha256 must be hexadecimal; `{bad}` is not"));
    }
    Ok(hex)
}

impl RuleScope {
    /// The scope with no predicate set.
    pub fn any() -> Self {
        Self::default()
    }

    /// Number of populated (`Some`) predicates. Higher means more specific;
    /// [`RuleSet::sort_deterministic`] orders more-specific rules first.
    ///
    /// `direction` is deliberately not counted. An unset direction already
    /// means outbound in `matches` (`None` and `Some(Outbound)` accept the
    /// same flows), so counting it made two spellings of the same rule rank
    /// differently - the explicit one outranked the implicit one at the
    /// closed-wins tie-break while narrowing nothing. And a flow only ever
    /// competes against rules of its own direction, so the predicate can
    /// never distinguish two candidates. A side effect that is also correct:
    /// a scope constraining *only* the direction now counts as constraining
    /// nothing, and `reject_unscoped` refuses it - "allow every inbound flow
    /// from anyone" was never a rule this store should hold.
    ///
    /// A `/0` network is not counted either, for the same reason: it narrows
    /// nothing within its address family, so `--dst-net 0.0.0.0/0` must not
    /// lift a rule above a genuinely narrower one. Matching is unchanged
    /// (an IPv4 `/0` still excludes IPv6 flows), only the ranking.
    ///
    /// Nor are the words [`SrcNet::Local`] and [`SrcNet::Any`]. Counting
    /// `local` would let "allow this program from the local network" outrank
    /// a later "block this program", and "allow this port from the local
    /// network" a later "block this port". So `allow tcp/22 from local` loses
    /// to `deny tcp/22`, where the same Allow for a numeric network wins.
    pub fn specificity(&self) -> u8 {
        let narrows = |net: IpNet| net.prefix_len() > 0;
        [
            matches!(self.src_net, Some(SrcNet::Net(net)) if narrows(net)),
            self.src_port.is_some(),
            self.exe_path.is_some(),
            self.exe_sha256.is_some(),
            self.parent_exe.is_some(),
            self.uid.is_some(),
            self.dst_host.is_some(),
            self.dst_net.is_some_and(narrows),
            self.dst_port.is_some(),
            self.protocol.is_some(),
        ]
        .into_iter()
        .filter(|set| *set)
        .count() as u8
    }

    /// True when this scope names a program: an `exe_path` or `exe_sha256`
    /// predicate.
    ///
    /// The line [`RuleSet::lookup`] draws for precedence: a Deny or Reject
    /// that names a program wins over every Allow that names none.
    pub fn names_program(&self) -> bool {
        self.exe_path.is_some() || self.exe_sha256.is_some()
    }

    /// True when this scope is about who owns the socket: a program or a uid.
    pub fn names_owner(&self) -> bool {
        self.names_program() || self.uid.is_some()
    }

    /// True when this scope says anything at all about *where* a connection
    /// goes.
    ///
    /// A scope that does not is one whose answer is the same for every
    /// destination, which is what makes it safe to precompute - see
    /// `Engine::process_wide_action` and the `cgroup/connect4|6` programs,
    /// which decide before a destination has been chosen.
    pub fn constrains_destination(&self) -> bool {
        self.dst_host.is_some()
            || self.dst_net.is_some()
            || self.dst_port.is_some()
            || self.protocol.is_some()
            // Source predicates are destination-shaped for this purpose: they
            // describe the flow, not the process, so they cannot be answered
            // at exec time either.
            || self.src_net.is_some()
            || self.src_port.is_some()
            // And an inbound-scoped rule must never reach the connect hooks at
            // all: `cgroup/connect4|6` fire on outbound connect() by
            // definition, so precomputing an inbound deny there would refuse
            // the wrong traffic entirely.
            || self.direction == Some(crate::Direction::Inbound)
    }

    /// Hostnames decorate flows; DNS cannot authenticate the application name
    /// or prove that an address has no other aliases. New policy must use a
    /// numeric destination network instead of a diagnostic name.
    pub fn reject_hostname_policy(&self) -> Result<(), String> {
        if self.dst_host.is_some() {
            return Err("dst_host is diagnostic only and cannot scope a rule; use an explicit numeric dst_net (/32 for IPv4, /128 for IPv6)".into());
        }
        Ok(())
    }

    /// Refuse a scope carrying `parent_exe`.
    ///
    /// The field exists, `specificity` counts it, and `matches_process` never
    /// compares it - so a rule scoped on it matches **every** process
    /// regardless of its parent, while sorting ahead of rules that are
    /// genuinely narrower. "Deny whatever bash launched" would deny
    /// everything, and the extra predicate is what pushes it to the front.
    ///
    /// Honouring it means resolving the parent's executable at match time,
    /// which `Process` cannot do today: it carries `ppid`, not the parent's
    /// path. Until it can, accepting the predicate is a fail-open dressed as a
    /// narrowing, so it is refused instead.
    ///
    /// Nothing creates one - there is no CLI flag and no UI path - but the
    /// proto API and `cfc rules import` both take the field, which is exactly
    /// how the `<unknown>` rule got onto a real machine.
    pub fn reject_unmatchable_parent(&self) -> Result<(), String> {
        // The value is not echoed: it is any length a client sent, and the
        // message becomes a gRPC status and a log line.
        if self.parent_exe.is_none() {
            return Ok(());
        }
        Err("cannot scope a rule on parent_exe: the predicate is not \
             evaluated, so the rule would match every process rather than the \
             ones launched by it - and it would outrank narrower rules while \
             doing so. Scope on the executable itself."
            .to_string())
    }

    /// Refuse a scope whose `exe_path` is not an absolute path.
    ///
    /// Rules match on absolute executable paths, so a relative one can never
    /// fire - and one specific non-absolute value is worse than useless. The
    /// prompt path renders an unidentified program as [`crate::UNKNOWN_EXE`],
    /// and answering "always allow" for such a flow used to write that string
    /// into `exe_path`. The result read as "allow this one program" and
    /// behaved as "allow everything I cannot identify".
    ///
    /// The matcher no longer honours it either, so this is the second of two
    /// locks: one stops the rule being written, one stops it mattering if an
    /// older database already holds it.
    pub fn reject_unmatchable_exe(&self) -> Result<(), String> {
        let Some(exe) = &self.exe_path else {
            return Ok(());
        };
        // A path no filesystem can hold is a path no process can be running,
        // so such a rule can never fire - the same test as the two below, for
        // a value that arrives over the wire.
        //
        // The bound is here rather than at the wire because this is the gate
        // both writers already run. What it stops is not a bad rule: it is the
        // work of *rejecting* one. `exe_path` is a bare proto string, capped
        // only by the 4 MiB decode limit, and resolution walks one
        // `canonicalize(2)` per path component from the leaf upward - about
        // two million syscalls for a 4 MiB path, on a blocking pool of
        // sixteen that the prompt router also depends on.
        //
        // First, and the message deliberately does not print the path: the
        // arms below format it into a string that becomes a gRPC status and a
        // log line, which for this input would be the denial-of-service
        // repeated on the way out.
        if exe.as_os_str().len() > MAX_EXE_PATH_LEN {
            return Err(format!(
                "exe path is {} bytes; the kernel cannot hold a path longer \
                 than {MAX_EXE_PATH_LEN}, so no process could ever match it",
                exe.as_os_str().len()
            ));
        }
        if exe.as_os_str() == crate::UNKNOWN_EXE {
            return Err(format!(
                "cannot scope a rule to {}: that is what this program shows \
                 when it could not identify the process, not a path. Such a \
                 rule would match every flow that cannot be attributed. Scope \
                 it to a real executable, or use a port and source instead.",
                crate::UNKNOWN_EXE
            ));
        }
        if !exe.is_absolute() {
            return Err(format!(
                "exe path {} is not absolute; rules match on absolute \
                 executable paths, so a relative one can never fire",
                exe.display()
            ));
        }
        Ok(())
    }

    /// Rejects an inbound scope that constrains the packet's *destination*.
    ///
    /// Inbound, the destination is this machine: `dst_net` matches one of our
    /// own addresses and `dst_host` a name for ourselves. Someone writing
    /// `--direction in --dst-net 203.0.113.0/24` means "from that network" and
    /// gets a rule that matches nothing - the exact shape of failure this
    /// project spent a day removing elsewhere, where a rule reads like policy
    /// and enforces something else.
    ///
    /// `dst_port` is deliberately *not* rejected: inbound it is our listening
    /// port, which is the most useful inbound predicate there is
    /// (`--direction in --dst-port 22`).
    pub fn reject_inbound_destination_scope(&self) -> Result<(), String> {
        if self.direction != Some(crate::Direction::Inbound) {
            return Ok(());
        }
        let offender = if self.dst_net.is_some() {
            "dst_net"
        } else if self.dst_host.is_some() {
            "dst_host"
        } else {
            return Ok(());
        };
        Err(format!(
            "an inbound rule cannot be scoped on {offender}: inbound, the \
             destination is this machine. To restrict which peers may reach \
             you, use src_net. To restrict which of your ports they may \
             reach, use dst_port."
        ))
    }

    /// True when this scope cannot be evaluated against `proc` because the
    /// process's identity is only partly known.
    ///
    /// Missing executable, UID or digest is uncertainty, not evidence that
    /// a rule does not match. Known incompatible predicates still exclude
    /// the rule before any missing identity is considered.
    pub fn undecidable_for(&self, proc: &crate::Process) -> bool {
        if let Some(p) = &self.exe_path {
            if proc.exe_is_known() && &proc.exe != p {
                return false;
            }
        }
        if let (Some(expected), Some(actual)) = (&self.exe_sha256, &proc.sha256) {
            if expected != actual {
                return false;
            }
        }
        if let Some(u) = self.uid {
            if proc.uid.is_some_and(|actual| actual != u) {
                return false;
            }
        }
        (self.exe_path.is_some() && !proc.exe_is_known())
            || (self.exe_sha256.is_some() && proc.sha256.is_none())
            || (self.uid.is_some() && proc.uid.is_none())
    }

    /// The process half of [`Self::matches`], on its own.
    ///
    /// Split out so a caller that has a process but no connection can ask
    /// "could this rule ever apply here?". [`Self::matches`] is defined in
    /// terms of it, so the two cannot drift.
    pub fn matches_process(&self, proc: &crate::Process) -> bool {
        if let Some(p) = &self.exe_path {
            // An unidentified process satisfies no exe-scoped rule. Comparing
            // the placeholder as if it were a path made a single rule match
            // every unattributable flow, which once was every inbound one,
            // so it silently admitted all of them.
            if !proc.exe_is_known() || &proc.exe != p {
                return false;
            }
        }
        if let Some(h) = &self.exe_sha256 {
            match &proc.sha256 {
                Some(s) if s == h => {}
                _ => return false,
            }
        }
        if let Some(u) = self.uid {
            // An unattributed process (`Process::unknown`, uid = None) never
            // matches a uid-scoped rule; we must not treat "unknown" as any
            // concrete uid (least of all root's uid 0).
            if proc.uid != Some(u) {
                return false;
            }
        }
        true
    }

    /// A legacy hostname rule never definitely matches: no lookup can
    /// establish the name. A scope does not know the action of its rule: what
    /// a refusal leaves alone is in [`RuleSet::lookup`].
    pub fn matches(&self, conn: &crate::Connection, proc: &crate::Process) -> bool {
        self.matches_process(proc) && self.dst_host.is_none() && self.matches_known_connection(conn)
    }

    /// Checks the numeric scope while preserving an unevaluable legacy name.
    fn matches_known_connection(&self, conn: &crate::Connection) -> bool {
        // First, because it is the cheapest and the most likely to exclude:
        // an inbound rule must never fire on outbound traffic or the reverse.
        // An unset direction means **outbound**, not "both".
        //
        // It reads like a widening and it is the opposite. Every rule written
        // before inbound filtering existed left this unset, and every one of
        // them was written about traffic leaving this machine. Treating unset
        // as "both" silently reinterpreted all of them the day the input chain
        // was enabled: `allow --protocol tcp --dst-port 8080` with no exe stops
        // meaning "this machine may reach 8080 anywhere" and starts also
        // meaning "anyone may reach 8080 here", because inbound `dst_port` is
        // *our* port.
        //
        // So unset keeps the meaning it always had, and admitting traffic needs
        // `--direction in` - which is how the CLI, the bundles and the docs
        // already describe it. Nothing that was written can change meaning
        // under its author.
        match self.direction {
            Some(d) if conn.direction != d => return false,
            None if conn.direction != crate::Direction::Outbound => return false,
            _ => {}
        }
        // A ping or a tunnel packet reaches no program. Without this, one
        // "block X" rule would be undecidable for every one of them and stop
        // those another rule allows.
        if conn.direction == crate::Direction::Inbound
            && self.names_owner()
            && reaches_no_program(conn.protocol)
        {
            return false;
        }
        match self.src_net {
            Some(SrcNet::Net(net)) if !net.contains(&conn.src_ip) => return false,
            Some(SrcNet::Local) if !conn.src_local => return false,
            _ => {}
        }
        if let Some(port) = self.src_port {
            if conn.src_port != port {
                return false;
            }
        }
        if let Some(net) = self.dst_net {
            if !net.contains(&conn.dst_ip) {
                return false;
            }
        }
        if let Some(port) = self.dst_port {
            if conn.dst_port != port {
                return false;
            }
        }
        if let Some(proto) = self.protocol {
            // Older wire conversions manufactured Other(_), which cannot be
            // expressed by the supported policy API. A legacy named rule
            // retains that uncertainty and its original specificity.
            let unsupported_legacy =
                self.dst_host.is_some() && matches!(proto, crate::Protocol::Other(_));
            if !unsupported_legacy && conn.protocol != proto {
                return false;
            }
        }
        true
    }
}

/// A persisted rule.
///
/// Serde contract: `id`, `name`, `action`, `scope`, and `created_at` are
/// required; `enabled` (true), `duration` (`Always`), and `hit_count` (0)
/// default when absent so older snapshots keep parsing after fields grow
/// defaults. Unknown fields are ignored (no `deny_unknown_fields`), so newer
/// writers do not break older readers; see [`RuleScope`] for what the
/// daemon's store does with them. Frozen v0.1.0 wire-format fixtures
/// live in `crates/cfc-core/testdata/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: uuid::Uuid,
    pub name: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub action: Action,
    #[serde(default)]
    pub duration: Duration,
    pub scope: RuleScope,
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub hit_count: u64,
}

fn default_enabled() -> bool {
    true
}

impl Rule {
    pub fn new(name: impl Into<String>, action: Action, scope: RuleScope) -> Self {
        Self {
            id: uuid::Uuid::new_v4(),
            name: name.into(),
            enabled: true,
            action,
            duration: Duration::Always,
            scope,
            created_at: chrono::Utc::now(),
            hit_count: 0,
        }
    }

    /// Refuses an inbound rule that would not do what it says, and the words
    /// `local` and `any` where they mean nothing.
    ///
    /// * A rule that names a program must name a uid too, a refusal included.
    ///   While the program behind a connection is not known, a refusal for
    ///   "X, any user" may be about every socket, sshd's too, and would hold
    ///   up the rule that opens port 22. With a uid it never concerns root's.
    /// * An Allow that names a program must say who may connect. Left out, it
    ///   would mean anywhere without anybody having chosen that. Rules
    ///   written by 0.2.x look like this.
    /// * ICMP goes with neither a program nor a uid: such a rule never
    ///   matches.
    /// * `local` is for an Allow. A peer the daemon cannot place counts as
    ///   not local, and a refusal would then let it by.
    pub fn reject_invalid_inbound(&self) -> Result<(), String> {
        let scope = &self.scope;
        if scope.direction != Some(crate::Direction::Inbound) {
            return match scope.src_net {
                Some(word @ (SrcNet::Local | SrcNet::Any)) => Err(format!(
                    "src_net `{word}` is for inbound rules only; give a network, or leave it out"
                )),
                _ => Ok(()),
            };
        }
        let problem = if scope.src_net == Some(SrcNet::Local) && self.action != Action::Allow {
            "src_net `local` is for an Allow only: a peer that cannot be placed counts as not \
             local, and a refusal would let it by. Give a network, or leave it out"
        } else if scope.names_owner() && scope.protocol == Some(crate::Protocol::Icmp) {
            "an inbound icmp rule cannot name a program or a uid: a ping reaches no program, \
             so the rule would never match. Scope it on src_net instead"
        } else if scope.names_program() && scope.uid.is_none() {
            "an inbound rule that names a program must also name the uid that runs it"
        } else if scope.names_program() && self.action == Action::Allow && scope.src_net.is_none() {
            "an inbound Allow that names a program must say who may connect: set src_net to \
             `local`, `any` or a network"
        } else {
            return Ok(());
        };
        Err(problem.into())
    }

    /// True when this is an Allow scoped to an executable path alone, and
    /// `proc` reports that path without it being confirmed to name the
    /// running image (see [`crate::Process::exe_confirmed`]).
    ///
    /// Such a process could be anything: a user can mount their own bytes at
    /// an absent path in a mount namespace of their own and run them from
    /// there. A path-only Allow is not evidence about it, so the rule cannot
    /// be decided and the flow is asked about. A hash-pinned Allow still
    /// matches, because the digest is of the mapped image. A Deny is applied
    /// on the path as reported: refusing a lookalike costs nothing.
    pub fn is_unconfirmed_path_allow(&self, proc: &crate::Process) -> bool {
        self.action == Action::Allow
            && self.scope.exe_path.is_some()
            && self.scope.exe_sha256.is_none()
            && proc.exe_is_known()
            && !proc.exe_confirmed
            && self.scope.matches_process(proc)
    }

    /// True when this rule should no longer match at `now_unix_ms`.
    ///
    /// Only `Duration::Seconds(n)` expires here, at `created_at + n` seconds.
    /// Startup purges `UntilRestart` and `Once` rules separately.
    pub fn is_expired(&self, now_unix_ms: i64) -> bool {
        self.expires_at_unix_ms()
            .is_some_and(|deadline| deadline <= now_unix_ms)
    }

    /// The wall-clock instant [`Self::is_expired`] turns true, for a
    /// `Duration::Seconds` rule. The daemon schedules its expiry pass on it.
    pub fn expires_at_unix_ms(&self) -> Option<i64> {
        match self.duration {
            Duration::Seconds(n) => Some(self.created_at.timestamp_millis() + i64::from(n) * 1000),
            Duration::Once | Duration::UntilRestart | Duration::Always => None,
        }
    }
}

/// In-memory snapshot of all rules; the daemon walks this in priority order.
///
/// Priority order is established by [`RuleSet::sort_deterministic`], which
/// must be re-run after any insert, replace, or enable/disable toggle.
#[derive(Debug, Default, Clone)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
}

/// Lower rank = evaluated first on specificity ties: restrictive actions
/// (Deny, then Reject) beat Allow so a conflict resolves closed, not open.
fn action_rank(action: Action) -> u8 {
    match action {
        Action::Deny => 0,
        Action::Reject => 1,
        Action::Allow => 2,
    }
}

impl RuleSet {
    /// Sort rules into deterministic precedence order:
    ///
    /// 1. specificity DESC - more scope predicates first (see
    ///    [`RuleScope::specificity`]);
    /// 2. action severity - Deny, then Reject, before Allow on ties;
    /// 3. `created_at` ASC - oldest rule first;
    /// 4. `id` ASC - final total-order tiebreak.
    ///
    /// [`RuleSet::lookup`] applies one override on top of this order (a
    /// program Deny beats a generic Allow); it cannot live in the sort key.
    ///
    /// Must be called whenever the set is (re)built or a rule is inserted,
    /// replaced, or toggled, so `lookup`'s walk is stable across daemon
    /// restarts regardless of storage iteration order.
    pub fn sort_deterministic(&mut self) {
        self.rules.sort_by_key(|r| {
            (
                std::cmp::Reverse(r.scope.specificity()),
                action_rank(r.action),
                r.created_at,
                r.id,
            )
        });
    }

    /// Find the winning enabled, non-expired rule for `(conn, proc)`.
    ///
    /// Precedence contract:
    ///
    /// 1. A Deny or Reject rule that names a program
    ///    ([`RuleScope::names_program`]) wins over every Allow rule that names
    ///    none, whatever their predicate counts. "Deny this program" means
    ///    that program, even where a broader "allow HTTPS" ranks higher.
    /// 2. Otherwise the most-specific scope wins; deny beats allow at equal
    ///    specificity; oldest rule first on remaining ties. Rules that name a
    ///    program keep this order among themselves, so `allow --exe X
    ///    --dst-port 443` still beats `deny --exe X`.
    ///
    /// The set is kept in [`RuleSet::sort_deterministic`] order, which is the
    /// second point alone. The first is applied here, during the walk, and not
    /// in the sort key: the relation is not a total order (a program Allow of
    /// specificity 3 beats a program Deny of 2, which beats a generic Allow of
    /// 5, which beats a generic Deny of 4, which beats the program Allow), so
    /// no comparator could express it.
    ///
    /// `now_unix_ms` is the current wall-clock time; rules whose
    /// `Duration::Seconds(..)` window has elapsed are skipped (see
    /// [`Rule::is_expired`]).
    ///
    /// A rule this process cannot be checked against (see
    /// [`RuleScope::undecidable_for`]) or a legacy hostname rule is walked
    /// past and remembered. The definite winner then answers only if every
    /// way those rules could resolve gives the same action; otherwise the
    /// answer is [`Match::Undecidable`]. See [`Match`].
    ///
    /// An inbound packet sent to a multicast or broadcast address goes to
    /// every program that listens, each with its own copy, and refusing it for
    /// one refuses it for all: "block X" would stop every `.local` name. So a
    /// refusal that names a program or a uid does not refuse such a packet. It
    /// only means that this process is no reason to let it in, and the rules
    /// that name neither decide.
    pub fn lookup(
        &self,
        conn: &crate::Connection,
        proc: &crate::Process,
        now_unix_ms: i64,
    ) -> Match<'_> {
        self.lookup_among(conn, proc, now_unix_ms, |_| true)
    }

    /// [`Self::lookup`] among the rules `considered` keeps, for a caller that
    /// knows more than `proc` can say: that no program holds the socket, or
    /// that nothing receives the packet here.
    pub fn lookup_among(
        &self,
        conn: &crate::Connection,
        proc: &crate::Process,
        now_unix_ms: i64,
        considered: impl Fn(&Rule) -> bool,
    ) -> Match<'_> {
        let answer = self.walk(conn, proc, now_unix_ms, &considered);
        if conn.direction != crate::Direction::Inbound || !conn.is_to_many() {
            return answer;
        }
        let for_everyone = self.walk(conn, proc, now_unix_ms, |r| {
            considered(r) && !r.scope.names_owner()
        });
        let decided_for_everyone = match answer {
            Match::Rule(r) => r.action != Action::Allow && r.scope.names_owner(),
            // Knowing the process would change nothing when those rules let
            // the packet in, nor when no Allow that names a program or a uid
            // could be about it.
            Match::Undecidable(..) => {
                let own_allow =
                    |r: &Rule| considered(r) && r.action == Action::Allow && r.scope.names_owner();
                matches!(for_everyone, Match::Rule(r) if r.action == Action::Allow)
                    || self.walk(conn, proc, now_unix_ms, own_allow) == Match::None
            }
            Match::None => false,
        };
        if decided_for_everyone {
            for_everyone
        } else {
            answer
        }
    }

    /// Whether an inbound Allow among the rules `considered` keeps would let
    /// this connection to `proc` in from another address: only the source the
    /// rule asks for keeps the peer out.
    pub fn admits_other_peers(
        &self,
        conn: &crate::Connection,
        proc: &crate::Process,
        now_unix_ms: i64,
        considered: impl Fn(&Rule) -> bool,
    ) -> bool {
        self.rules
            .iter()
            .filter(|r| r.enabled && !r.is_expired(now_unix_ms) && considered(r))
            .filter(|r| r.action == Action::Allow)
            .filter(|r| r.scope.direction == Some(crate::Direction::Inbound))
            .any(|r| {
                let anywhere = RuleScope {
                    src_net: None,
                    ..r.scope.clone()
                };
                !r.scope.matches(conn, proc) && anywhere.matches(conn, proc)
            })
    }

    /// [`Self::lookup_among`] before what [`Self::lookup`] says about packets
    /// sent to many.
    fn walk(
        &self,
        conn: &crate::Connection,
        proc: &crate::Process,
        now_unix_ms: i64,
        considered: impl Fn(&Rule) -> bool,
    ) -> Match<'_> {
        // The rule reported when the outcome is open. A legacy hostname rule
        // takes the slot from an identity one: the caller refuses it rather
        // than prompting.
        let mut undecided: Option<&Rule> = None;
        // Whether an undecided Allow, or an undecided Deny/Reject, was passed.
        let mut maybe_allow = false;
        let mut maybe_closed = false;
        // The first definite Allow that names no program. Held, not returned:
        // a program Deny ranked below it may still override it.
        let mut generic_allow: Option<&Rule> = None;
        let mut winner = None;
        for rule in self
            .rules
            .iter()
            .filter(|r| r.enabled && !r.is_expired(now_unix_ms) && considered(r))
        {
            // Once a generic Allow is held, only a program rule can change
            // the answer: anything else ranks below it and loses by order.
            if generic_allow.is_some() && !rule.scope.names_program() {
                continue;
            }
            // The connection half first, so a rule's own destination
            // predicates can exclude it before its process half is ever
            // questioned. Without that order an undecidable rule would abstain
            // for flows it can never be about.
            if !rule.scope.matches_known_connection(conn) {
                continue;
            }
            let missing_process =
                rule.scope.undecidable_for(proc) || rule.is_unconfirmed_path_allow(proc);
            if !missing_process && !rule.scope.matches_process(proc) {
                continue;
            }
            // No PTR, including a forward-confirmed PTR, establishes the
            // application's intended hostname or enumerates every alias.
            // Keep a legacy name at its original priority as uncertainty.
            if missing_process || rule.scope.dst_host.is_some() {
                if undecided
                    .is_none_or(|u| u.scope.dst_host.is_none() && rule.scope.dst_host.is_some())
                {
                    undecided = Some(rule);
                }
                if rule.action == Action::Allow {
                    maybe_allow = true;
                } else {
                    maybe_closed = true;
                }
                continue;
            }
            if generic_allow.is_none()
                && rule.action == Action::Allow
                && !rule.scope.names_program()
            {
                generic_allow = Some(rule);
                continue;
            }
            // Under a held generic Allow this is a program rule. A program
            // Deny overrides the Allow; a program Allow keeps the action but
            // answers itself, since it is what stops a lower program Deny.
            winner = Some(rule);
            break;
        }
        let Some(winner) = winner.or(generic_allow) else {
            return undecided.map_or(Match::None, |u| Match::Undecidable(u, maybe_closed));
        };
        // Every resolution of the undecided rules gives the winner's action.
        let settled = if winner.action == Action::Allow {
            !maybe_closed
        } else {
            !maybe_allow
        };
        match undecided {
            Some(first) if !settled => {
                Match::Undecidable(first, maybe_closed || winner.action != Action::Allow)
            }
            _ => Match::Rule(winner),
        }
    }
}

/// What [`RuleSet::lookup`] found.
///
/// Three outcomes, not two, and the third is the whole point. Precedence is
/// ordered, so a rule that cannot be decided must not be ignored: the rules
/// beneath it are the ones its author wrote it to override. When it and the
/// rule that would otherwise answer agree on the action, that rule answers;
/// when they disagree, nobody does.
///
/// The case in the field is a `deny` scoped to `exe_sha256` over a binary the
/// daemon cannot hash - over 64 MiB, unreadable, or a process whose image is
/// already gone. `matches_process` collapses "cannot say" into "does not
/// match", so the walk continued and a lower-precedence `allow --exe X` won.
/// The deny listed, ranked first, and never fired - indistinguishable from
/// working. `RuleScope::undecidable_for` was written for exactly this hazard
/// and its own documentation says so, but it was only ever consulted on the
/// fast path, where the mirror case (an abstaining *allow* handing the flow to
/// a lower *deny*) had been noticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Match<'a> {
    /// This rule answered.
    Rule(&'a Rule),
    /// This rule could apply, but the process identity (exe, uid or digest)
    /// or a legacy hostname cannot be decided, and the rules that could apply
    /// disagree. The caller asks the user, with the identity shown as unknown;
    /// a legacy hostname rule (`dst_host`) is refused instead, since no answer
    /// can establish the name.
    Undecidable(
        &'a Rule,
        /// Whether some resolution of the undecided rules ends on a Deny or
        /// Reject rule, one of theirs or the definite winner. `false` only
        /// when every undecided rule is an Allow and no rule answered, so
        /// each resolution is an Allow rule or no rule at all.
        bool,
    ),
    /// No rule is about this flow.
    None,
}

impl<'a> Match<'a> {
    /// The rule that answered, if one did. An abstention is not an answer.
    pub fn rule(self) -> Option<&'a Rule> {
        match self {
            Self::Rule(r) => Some(r),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Connection, Direction, Process, Protocol};
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;

    fn mk_conn() -> Connection {
        Connection::new(
            Protocol::Tcp,
            Direction::Outbound,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            54321,
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            443,
        )
    }

    #[test]
    fn legacy_hostname_policy_never_yields_to_a_disagreeing_lower_allow() {
        for action in [Action::Allow, Action::Deny, Action::Reject] {
            let mut named = RuleScope::any();
            named.exe_path = Some("/usr/bin/curl".into());
            named.dst_host = Some("example.org".into());
            named.dst_port = Some(443);
            named.dst_net = Some("1.2.3.4/32".parse().unwrap());
            named.src_net = Some("192.168.1.0/24".parse().unwrap());
            named.src_port = Some(54321);
            named.protocol = Some(Protocol::Tcp);
            let mut set = RuleSet {
                rules: vec![
                    Rule::new("legacy-name", action, named),
                    Rule::new(
                        "lower-allow",
                        Action::Allow,
                        RuleScope {
                            dst_port: Some(443),
                            ..RuleScope::any()
                        },
                    ),
                ],
            };
            set.sort_deterministic();
            let proc = mk_proc("/usr/bin/curl");
            for host in [None, Some("example.org"), Some("alternate.example.org")] {
                for verified in [false, true] {
                    let mut conn = mk_conn();
                    conn.dst_host = host.map(str::to_owned);
                    conn.dst_host_verified = verified;
                    // A legacy Allow over a lower Allow: both resolutions
                    // allow, so the lower rule answers. A legacy refusal over
                    // it stays open, whatever the PTR says.
                    let result = set.lookup(&conn, &proc, now());
                    if action == Action::Allow {
                        assert!(
                            matches!(result, Match::Rule(r) if r.name == "lower-allow"),
                            "{host:?} verified={verified}"
                        );
                    } else {
                        assert!(
                            matches!(result, Match::Undecidable(r, true) if r.name == "legacy-name"),
                            "{action:?} {host:?} verified={verified}"
                        );
                    }
                    assert!(!set.rules[0].scope.matches(&conn, &proc));
                }
            }
            let mut other_port = mk_conn();
            other_port.dst_port = 80;
            assert!(matches!(set.lookup(&other_port, &proc, now()), Match::None));
            for incompatible in [
                Connection {
                    dst_ip: "1.2.3.5".parse().unwrap(),
                    ..mk_conn()
                },
                Connection {
                    src_ip: "192.168.2.1".parse().unwrap(),
                    ..mk_conn()
                },
                Connection {
                    src_port: 12345,
                    ..mk_conn()
                },
                Connection {
                    protocol: Protocol::Udp,
                    ..mk_conn()
                },
            ] {
                assert!(
                    matches!(set.lookup(&incompatible, &proc, now()), Match::Rule(r) if r.name == "lower-allow")
                );
            }
            let other_process = mk_proc("/usr/bin/wget");
            assert!(
                matches!(set.lookup(&mk_conn(), &other_process, now()), Match::Rule(r) if r.name == "lower-allow")
            );
        }
    }

    #[test]
    fn a_path_only_allow_needs_a_confirmed_path_and_a_deny_does_not() {
        let allow = Rule::new(
            "allow-path",
            Action::Allow,
            RuleScope {
                exe_path: Some("/usr/bin/teams".into()),
                ..RuleScope::any()
            },
        );
        let pinned = Rule::new(
            "allow-pinned",
            Action::Allow,
            RuleScope {
                exe_path: Some("/usr/bin/teams".into()),
                exe_sha256: Some("ab".repeat(32)),
                ..RuleScope::any()
            },
        );
        let deny = Rule::new(
            "deny-path",
            Action::Deny,
            RuleScope {
                exe_path: Some("/usr/bin/teams".into()),
                ..RuleScope::any()
            },
        );
        // A path reported from another mount namespace that names nothing on
        // the host: anyone can produce it.
        let lookalike = Process {
            exe_confirmed: false,
            sha256: Some("cd".repeat(32)),
            ..mk_proc("/usr/bin/teams")
        };
        let set = RuleSet {
            rules: vec![allow.clone()],
        };
        assert!(allow.is_unconfirmed_path_allow(&lookalike));
        assert!(matches!(
            set.lookup(&mk_conn(), &lookalike, now()),
            Match::Undecidable(r, false) if r.name == "allow-path"
        ));
        assert!(matches!(
            set.lookup(&mk_conn(), &mk_proc("/usr/bin/teams"), now()),
            Match::Rule(r) if r.name == "allow-path"
        ));

        // The digest is of the mapped image, so a pin still decides.
        let pinned_image = Process {
            sha256: Some("ab".repeat(32)),
            ..lookalike.clone()
        };
        let set = RuleSet {
            rules: vec![pinned.clone()],
        };
        assert!(!pinned.is_unconfirmed_path_allow(&pinned_image));
        assert!(matches!(
            set.lookup(&mk_conn(), &pinned_image, now()),
            Match::Rule(r) if r.name == "allow-pinned"
        ));

        // A refusal applies to the reported path as it is.
        let set = RuleSet { rules: vec![deny] };
        assert!(matches!(
            set.lookup(&mk_conn(), &lookalike, now()),
            Match::Rule(r) if r.name == "deny-path"
        ));
    }

    fn mk_proc(exe: &str) -> Process {
        Process {
            ppid: Some(1),
            uid: Some(1000),
            gid: Some(1000),
            exe: PathBuf::from(exe),
            exe_confirmed: true,
            cmdline: vec![exe.to_string()],
            ..Process::unknown(100)
        }
    }

    fn now() -> i64 {
        chrono::Utc::now().timestamp_millis()
    }

    #[test]
    fn hostname_policy_never_definitely_matches_a_connection() {
        let scope = RuleScope {
            dst_host: Some("Example.COM.".into()),
            ..RuleScope::any()
        };
        let mut conn = mk_conn();
        for host in [None, Some("example.com"), Some("another.example.com")] {
            conn.dst_host = host.map(str::to_owned);
            assert!(!scope.matches(&conn, &mk_proc("/usr/bin/curl")));
        }
    }

    #[test]
    fn legacy_hostname_with_unsupported_protocol_preserves_its_guard() {
        for protocol in [Protocol::Other(0), Protocol::Other(47)] {
            let scope = RuleScope {
                dst_host: Some("example.org".into()),
                protocol: Some(protocol),
                dst_port: Some(443),
                uid: Some(1000),
                ..RuleScope::any()
            };
            let mut set = RuleSet {
                rules: vec![
                    Rule::new("legacy-name", Action::Deny, scope),
                    Rule::new(
                        "lower-allow",
                        Action::Allow,
                        RuleScope {
                            dst_port: Some(443),
                            ..RuleScope::any()
                        },
                    ),
                ],
            };
            set.sort_deterministic();
            let proc = mk_proc("/usr/bin/curl");
            assert_eq!(set.rules[0].scope.specificity(), 4);
            assert!(
                matches!(set.lookup(&mk_conn(), &proc, now()), Match::Undecidable(r, _) if r.name == "legacy-name")
            );
            let other_port = Connection {
                dst_port: 80,
                ..mk_conn()
            };
            assert!(matches!(set.lookup(&other_port, &proc, now()), Match::None));
            let other_uid = Process {
                uid: Some(1001),
                ..proc
            };
            assert!(
                matches!(set.lookup(&mk_conn(), &other_uid, now()), Match::Rule(r) if r.name == "lower-allow")
            );
        }
    }

    #[test]
    fn missing_identity_does_not_exclude_a_possible_deny() {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        assert!(scope.undecidable_for(&Process::unknown(0)));
        assert!(!scope.undecidable_for(&mk_proc("/usr/bin/wget")));
        scope.uid = Some(1001);
        assert!(!scope.undecidable_for(&mk_proc("/usr/bin/curl")));
        scope.exe_path = None;
        assert!(scope.undecidable_for(&Process::unknown(0)));
    }

    #[test]
    fn undecidable_closed_rule_cannot_hide_a_definite_closed_rule() {
        let mut set = deny_by_hash_over_allow(None);
        set.rules[1].action = Action::Reject;
        set.sort_deterministic();
        let result = set.lookup(&mk_conn(), &mk_proc("/usr/bin/curl"), now());
        assert_eq!(result.rule().map(|r| r.action), Some(Action::Reject));
    }

    /// The rule set the defect needs: a hash-scoped deny ranking above a
    /// plain allow for the same program.
    fn deny_by_hash_over_allow(dst_port: Option<u16>) -> RuleSet {
        let mut hashed = RuleScope::any();
        hashed.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        hashed.exe_sha256 = Some("aa".repeat(32));
        hashed.dst_port = dst_port;
        let mut plain = RuleScope::any();
        plain.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        let mut set = RuleSet {
            rules: vec![
                Rule::new("deny-that-binary".to_string(), Action::Deny, hashed),
                Rule::new("allow-curl".to_string(), Action::Allow, plain),
            ],
        };
        set.sort_deterministic();
        set
    }

    #[test]
    fn a_deny_that_cannot_be_decided_does_not_hand_the_flow_to_an_allow() {
        let set = deny_by_hash_over_allow(None);
        let conn = mk_conn();

        // With the digest in hand the deny answers, as it always did.
        let mut hashed = mk_proc("/usr/bin/curl");
        hashed.sha256 = Some("aa".repeat(32));
        assert_eq!(
            set.lookup(&conn, &hashed, now()).rule().map(|r| r.action),
            Some(Action::Deny)
        );

        // Without it - a binary over the hashing cap, an unreadable image, a
        // process whose image is already gone - the deny cannot be decided.
        // It must stop the walk, not be skipped: the allow beneath it is the
        // rule its author wrote the deny to override.
        let unhashed = mk_proc("/usr/bin/curl");
        assert_eq!(unhashed.sha256, None);
        match set.lookup(&conn, &unhashed, now()) {
            Match::Undecidable(r, true) => assert_eq!(r.name, "deny-that-binary"),
            other => panic!("expected an abstention, got {other:?}"),
        }
        assert!(
            set.lookup(&conn, &unhashed, now()).rule().is_none(),
            "an abstention is not an answer"
        );
    }

    #[test]
    fn an_undecidable_rule_only_abstains_for_flows_it_could_be_about() {
        // The trap in the fix: keying the abstention on the process alone
        // would let `deny --exe X --sha256 H --dst-port 25` stop the walk for
        // a connection to port 443, which that rule can never be about.
        let set = deny_by_hash_over_allow(Some(25));
        let unhashed = mk_proc("/usr/bin/curl");

        // Port 443: the deny's own destination predicate excludes it, so the
        // allow answers normally.
        let conn = mk_conn();
        assert_eq!(conn.dst_port, 443);
        assert_eq!(
            set.lookup(&conn, &unhashed, now()).rule().map(|r| r.action),
            Some(Action::Allow),
            "a rule excluded by its own destination must not abstain"
        );

        // Port 25: now it is about this flow, and it abstains.
        let mut smtp = mk_conn();
        smtp.dst_port = 25;
        assert!(matches!(
            set.lookup(&smtp, &unhashed, now()),
            Match::Undecidable(_, true)
        ));
    }

    #[test]
    fn empty_set_returns_none() {
        let set = RuleSet::default();
        let conn = mk_conn();
        let proc = mk_proc("/usr/bin/curl");
        assert!(set.lookup(&conn, &proc, now()).rule().is_none());
    }

    #[test]
    fn matches_by_exe_only() {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        let rule = Rule::new("curl", Action::Allow, scope);

        let set = RuleSet {
            rules: vec![rule.clone()],
        };
        let conn = mk_conn();

        assert!(set
            .lookup(&conn, &mk_proc("/usr/bin/curl"), now())
            .rule()
            .is_some());
        assert!(set
            .lookup(&conn, &mk_proc("/usr/bin/wget"), now())
            .rule()
            .is_none());
    }

    #[test]
    fn matches_by_dst_port_only() {
        let mut scope = RuleScope::any();
        scope.dst_port = Some(443);
        let rule = Rule::new("https", Action::Allow, scope);

        let set = RuleSet { rules: vec![rule] };
        let proc = mk_proc("/usr/bin/curl");
        let mut conn = mk_conn();

        assert!(set.lookup(&conn, &proc, now()).rule().is_some());
        conn.dst_port = 80;
        assert!(set.lookup(&conn, &proc, now()).rule().is_none());
    }

    #[test]
    fn matches_by_cidr() {
        let mut scope = RuleScope::any();
        scope.dst_net = Some("10.0.0.0/8".parse().unwrap());
        let rule = Rule::new("rfc1918-10", Action::Deny, scope);

        let set = RuleSet { rules: vec![rule] };
        let proc = mk_proc("/usr/bin/curl");
        let mut conn = mk_conn();

        conn.dst_ip = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        assert!(set.lookup(&conn, &proc, now()).rule().is_some());

        conn.dst_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        assert!(set.lookup(&conn, &proc, now()).rule().is_none());
    }

    #[test]
    fn multiple_predicates_must_all_match() {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        scope.dst_port = Some(443);
        scope.protocol = Some(Protocol::Tcp);
        let rule = Rule::new("curl-https-tcp", Action::Allow, scope);

        let set = RuleSet { rules: vec![rule] };
        let proc = mk_proc("/usr/bin/curl");

        // All three match -> hit.
        let mut conn = mk_conn();
        assert!(set.lookup(&conn, &proc, now()).rule().is_some());

        // Wrong port -> miss.
        conn.dst_port = 80;
        assert!(set.lookup(&conn, &proc, now()).rule().is_none());

        // Wrong proto -> miss.
        conn.dst_port = 443;
        conn.protocol = Protocol::Udp;
        assert!(set.lookup(&conn, &proc, now()).rule().is_none());

        // Wrong exe -> miss.
        conn.protocol = Protocol::Tcp;
        assert!(set
            .lookup(&conn, &mk_proc("/usr/bin/python"), now())
            .rule()
            .is_none());
    }

    #[test]
    fn disabled_rules_skipped() {
        let mut scope = RuleScope::any();
        scope.dst_port = Some(443);
        let mut rule = Rule::new("https", Action::Allow, scope);
        rule.enabled = false;

        let set = RuleSet { rules: vec![rule] };
        let conn = mk_conn();
        let proc = mk_proc("/usr/bin/curl");
        assert!(set.lookup(&conn, &proc, now()).rule().is_none());
    }

    /// Was `first_matching_rule_wins`, which codified whatever Vec order the
    /// set happened to be built in (allow-443 beat deny-curl only because it
    /// was pushed first). Under the deterministic precedence contract both
    /// rules have specificity 1, so the tie breaks on action severity and
    /// deny-curl must win.
    #[test]
    fn deny_beats_allow_at_equal_specificity() {
        let mut scope_a = RuleScope::any();
        scope_a.dst_port = Some(443);
        let allow = Rule::new("allow-https", Action::Allow, scope_a);

        let mut scope_b = RuleScope::any();
        scope_b.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        let deny = Rule::new("deny-curl", Action::Deny, scope_b);

        assert_eq!(allow.scope.specificity(), 1);
        assert_eq!(deny.scope.specificity(), 1);

        let mut set = RuleSet {
            rules: vec![allow, deny],
        };
        set.sort_deterministic();
        let conn = mk_conn();
        let proc = mk_proc("/usr/bin/curl");

        let hit = set
            .lookup(&conn, &proc, now())
            .rule()
            .expect("should match");
        assert_eq!(hit.action, Action::Deny);
        assert_eq!(hit.name, "deny-curl");
    }

    #[test]
    fn more_specific_rule_wins_regardless_of_action() {
        // Specificity 2 allow beats specificity 1 deny: specificity is the
        // primary key, severity only breaks ties.
        let mut broad = RuleScope::any();
        broad.dst_port = Some(443);
        let deny = Rule::new("deny-443", Action::Deny, broad);

        let mut narrow = RuleScope::any();
        narrow.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        narrow.dst_port = Some(443);
        let allow = Rule::new("allow-curl-443", Action::Allow, narrow);

        let mut set = RuleSet {
            rules: vec![deny, allow],
        };
        set.sort_deterministic();
        let conn = mk_conn();
        let proc = mk_proc("/usr/bin/curl");

        let hit = set
            .lookup(&conn, &proc, now())
            .rule()
            .expect("should match");
        assert_eq!(hit.name, "allow-curl-443");
        assert_eq!(hit.action, Action::Allow);
    }

    #[test]
    fn lookup_result_independent_of_insertion_order() {
        let mut scope_a = RuleScope::any();
        scope_a.dst_port = Some(443);
        let allow = Rule::new("allow-https", Action::Allow, scope_a);

        let mut scope_b = RuleScope::any();
        scope_b.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        let deny = Rule::new("deny-curl", Action::Deny, scope_b);

        let conn = mk_conn();
        let proc = mk_proc("/usr/bin/curl");
        let at = now();

        let mut forward = RuleSet {
            rules: vec![allow.clone(), deny.clone()],
        };
        forward.sort_deterministic();
        let mut reverse = RuleSet {
            rules: vec![deny, allow],
        };
        reverse.sort_deterministic();

        let hit_fwd = forward
            .lookup(&conn, &proc, at)
            .rule()
            .expect("should match");
        let hit_rev = reverse
            .lookup(&conn, &proc, at)
            .rule()
            .expect("should match");
        assert_eq!(hit_fwd.id, hit_rev.id);
        assert_eq!(hit_fwd.name, "deny-curl");
    }

    fn scoped(name: &str, action: Action, scope: RuleScope) -> Rule {
        Rule::new(name, action, scope)
    }

    fn sorted(rules: Vec<Rule>) -> RuleSet {
        let mut set = RuleSet { rules };
        set.sort_deterministic();
        set
    }

    fn winner<'a>(set: &'a RuleSet, conn: &Connection, proc: &Process) -> Option<&'a str> {
        set.lookup(conn, proc, now())
            .rule()
            .map(|r| r.name.as_str())
    }

    #[test]
    fn a_program_deny_beats_a_more_specific_generic_allow() {
        // The scenario that made the override necessary: "deny this agent"
        // lost to "allow HTTPS" because the allow carried two predicates.
        let set = sorted(vec![
            scoped(
                "deny-telemetry",
                Action::Deny,
                RuleScope {
                    exe_path: Some("/opt/telemetry-agent".into()),
                    ..RuleScope::any()
                },
            ),
            scoped(
                "allow-https",
                Action::Allow,
                RuleScope {
                    protocol: Some(Protocol::Tcp),
                    dst_port: Some(443),
                    ..RuleScope::any()
                },
            ),
        ]);
        assert_eq!(set.rules[0].name, "allow-https", "the sort is unchanged");
        let conn = mk_conn();
        assert_eq!(
            winner(&set, &conn, &mk_proc("/opt/telemetry-agent")),
            Some("deny-telemetry")
        );
        assert_eq!(
            winner(&set, &conn, &mk_proc("/usr/bin/curl")),
            Some("allow-https")
        );
    }

    #[test]
    fn a_program_reject_beats_a_three_predicate_generic_allow() {
        let set = sorted(vec![
            scoped(
                "reject-x",
                Action::Reject,
                RuleScope {
                    exe_sha256: Some("aa".repeat(32)),
                    ..RuleScope::any()
                },
            ),
            scoped(
                "allow-net",
                Action::Allow,
                RuleScope {
                    protocol: Some(Protocol::Tcp),
                    dst_port: Some(443),
                    dst_net: Some("1.2.3.0/24".parse().unwrap()),
                    ..RuleScope::any()
                },
            ),
        ]);
        let hashed = Process {
            sha256: Some("aa".repeat(32)),
            ..mk_proc("/usr/bin/x")
        };
        assert_eq!(winner(&set, &mk_conn(), &hashed), Some("reject-x"));
    }

    #[test]
    fn a_more_specific_program_allow_still_beats_a_program_deny() {
        let set = sorted(vec![
            scoped(
                "deny-x",
                Action::Deny,
                RuleScope {
                    exe_path: Some("/usr/bin/x".into()),
                    ..RuleScope::any()
                },
            ),
            scoped(
                "allow-x-443",
                Action::Allow,
                RuleScope {
                    exe_path: Some("/usr/bin/x".into()),
                    dst_port: Some(443),
                    ..RuleScope::any()
                },
            ),
        ]);
        let x = mk_proc("/usr/bin/x");
        assert_eq!(winner(&set, &mk_conn(), &x), Some("allow-x-443"));
        let http = Connection {
            dst_port: 80,
            ..mk_conn()
        };
        assert_eq!(winner(&set, &http, &x), Some("deny-x"));
    }

    #[test]
    fn a_program_allow_below_a_generic_allow_answers_with_the_same_action() {
        // The program Allow is credited (hit counter, live view, log): it is
        // the rule that keeps a lower program Deny from winning.
        let set = sorted(vec![
            scoped(
                "allow-x",
                Action::Allow,
                RuleScope {
                    exe_path: Some("/usr/bin/x".into()),
                    ..RuleScope::any()
                },
            ),
            scoped(
                "allow-https",
                Action::Allow,
                RuleScope {
                    protocol: Some(Protocol::Tcp),
                    dst_port: Some(443),
                    ..RuleScope::any()
                },
            ),
        ]);
        assert_eq!(
            winner(&set, &mk_conn(), &mk_proc("/usr/bin/x")),
            Some("allow-x")
        );
        // The documented carve-out (docs/guide/troubleshooting.md): the program
        // Allow under the generic Allow is what keeps `deny --exe` from
        // winning on 443, so it is the rule credited there.
        let carve_out = sorted(vec![
            set.rules
                .iter()
                .find(|r| r.name == "allow-https")
                .unwrap()
                .clone(),
            scoped(
                "allow-x-https",
                Action::Allow,
                RuleScope {
                    dst_port: Some(443),
                    ..exe("/usr/bin/x")
                },
            ),
            scoped("deny-x", Action::Deny, exe("/usr/bin/x")),
        ]);
        let http = Connection {
            dst_port: 80,
            ..mk_conn()
        };
        let x = mk_proc("/usr/bin/x");
        assert_eq!(winner(&carve_out, &mk_conn(), &x), Some("allow-x-https"));
        assert_eq!(winner(&carve_out, &http, &x), Some("deny-x"));
    }

    #[test]
    fn a_generic_deny_keeps_the_old_order_against_generic_allows() {
        // The override is about rules that name a program. Between rules that
        // name none, specificity still decides, whatever the action.
        let set = sorted(vec![
            scoped(
                "deny-443",
                Action::Deny,
                RuleScope {
                    dst_port: Some(443),
                    ..RuleScope::any()
                },
            ),
            scoped(
                "allow-tcp-443",
                Action::Allow,
                RuleScope {
                    protocol: Some(Protocol::Tcp),
                    dst_port: Some(443),
                    ..RuleScope::any()
                },
            ),
        ]);
        assert_eq!(
            winner(&set, &mk_conn(), &mk_proc("/usr/bin/curl")),
            Some("allow-tcp-443")
        );
    }

    fn exe(path: &str) -> RuleScope {
        RuleScope {
            exe_path: Some(path.into()),
            ..RuleScope::any()
        }
    }

    #[test]
    fn an_undecidable_allow_yields_to_a_definite_allow_below() {
        // One "allow this program" rule used to make every unattributed flow
        // undecidable, so ICMP that a generic rule allows was refused.
        let set = sorted(vec![
            scoped("allow-firefox", Action::Allow, exe("/usr/bin/firefox")),
            scoped(
                "allow-icmp",
                Action::Allow,
                RuleScope {
                    protocol: Some(Protocol::Icmp),
                    ..RuleScope::any()
                },
            ),
        ]);
        let ping = Connection {
            protocol: Protocol::Icmp,
            src_port: 0,
            dst_port: 0,
            ..mk_conn()
        };
        assert_eq!(
            winner(&set, &ping, &Process::unknown(0)),
            Some("allow-icmp")
        );
    }

    #[test]
    fn undecidable_allow_over_a_definite_deny_is_undecidable() {
        let set = sorted(vec![
            scoped(
                "allow-firefox",
                Action::Allow,
                RuleScope {
                    protocol: Some(Protocol::Tcp),
                    ..exe("/usr/bin/firefox")
                },
            ),
            scoped(
                "deny-https",
                Action::Deny,
                RuleScope {
                    dst_port: Some(443),
                    ..RuleScope::any()
                },
            ),
        ]);
        assert!(matches!(
            set.lookup(&mk_conn(), &Process::unknown(0), now()),
            Match::Undecidable(r, true) if r.name == "allow-firefox"
        ));
        // With no Deny beneath it, no resolution refuses.
        let allow_only = sorted(vec![scoped(
            "allow-firefox",
            Action::Allow,
            exe("/usr/bin/firefox"),
        )]);
        assert!(matches!(
            allow_only.lookup(&mk_conn(), &Process::unknown(0), now()),
            Match::Undecidable(r, false) if r.name == "allow-firefox"
        ));
    }

    #[test]
    fn undecidable_deny_over_a_definite_allow_is_undecidable() {
        let set = sorted(vec![
            scoped("deny-x", Action::Deny, exe("/usr/bin/x")),
            scoped(
                "allow-https",
                Action::Allow,
                RuleScope {
                    dst_port: Some(443),
                    ..RuleScope::any()
                },
            ),
        ]);
        assert!(matches!(
            set.lookup(&mk_conn(), &Process::unknown(0), now()),
            Match::Undecidable(r, true) if r.name == "deny-x"
        ));
        // With no rule that disagrees, the refusal is settled either way.
        let deny_only = sorted(vec![
            scoped("deny-x", Action::Deny, exe("/usr/bin/x")),
            scoped(
                "deny-https",
                Action::Deny,
                RuleScope {
                    dst_port: Some(443),
                    ..RuleScope::any()
                },
            ),
        ]);
        assert_eq!(
            winner(&deny_only, &mk_conn(), &Process::unknown(0)),
            Some("deny-https")
        );
    }

    #[test]
    fn an_undecidable_program_allow_under_a_generic_allow_keeps_a_program_deny_open() {
        // allow --sha256 H --dst-port 443 ranks above deny --exe /usr/bin/y.
        // If the image hashes to H, that Allow ends the walk under the generic
        // Allow and the answer is Allow; if not, the program Deny wins. With
        // no digest, neither can be claimed.
        let set = sorted(vec![
            scoped(
                "allow-net",
                Action::Allow,
                RuleScope {
                    protocol: Some(Protocol::Tcp),
                    dst_port: Some(443),
                    dst_net: Some("1.2.3.0/24".parse().unwrap()),
                    ..RuleScope::any()
                },
            ),
            scoped(
                "allow-h",
                Action::Allow,
                RuleScope {
                    exe_sha256: Some("aa".repeat(32)),
                    dst_port: Some(443),
                    protocol: Some(Protocol::Tcp),
                    ..RuleScope::any()
                },
            ),
            scoped("deny-y", Action::Deny, exe("/usr/bin/y")),
        ]);
        let unhashed = mk_proc("/usr/bin/y");
        assert!(matches!(
            set.lookup(&mk_conn(), &unhashed, now()),
            Match::Undecidable(r, true) if r.name == "allow-h"
        ));
        let mut hashed = mk_proc("/usr/bin/y");
        hashed.sha256 = Some("aa".repeat(32));
        assert_eq!(winner(&set, &mk_conn(), &hashed), Some("allow-h"));
        hashed.sha256 = Some("cc".repeat(32));
        assert_eq!(winner(&set, &mk_conn(), &hashed), Some("deny-y"));
    }

    #[test]
    fn an_unknown_process_under_a_program_deny_and_a_generic_allow_is_undecidable() {
        // The program Deny could be the one that overrides the Allow, and the
        // process cannot be checked against it.
        let set = sorted(vec![
            scoped(
                "deny-x",
                Action::Deny,
                RuleScope {
                    exe_path: Some("/usr/bin/x".into()),
                    ..RuleScope::any()
                },
            ),
            scoped(
                "allow-https",
                Action::Allow,
                RuleScope {
                    protocol: Some(Protocol::Tcp),
                    dst_port: Some(443),
                    ..RuleScope::any()
                },
            ),
        ]);
        assert!(matches!(
            set.lookup(&mk_conn(), &Process::unknown(0), now()),
            Match::Undecidable(r, true) if r.name == "deny-x"
        ));
        // A known other program is decided: the Deny cannot be about it.
        assert_eq!(
            winner(&set, &mk_conn(), &mk_proc("/usr/bin/curl")),
            Some("allow-https")
        );
    }

    #[test]
    fn a_digest_only_deny_leaves_every_unhashed_image_open_under_a_generic_allow() {
        // Documented in docs/guide/hardening.md: an image over the hashing cap
        // (Chromium, Electron) could be the denied one, so a `--sha256`-only
        // Deny keeps every such flow open under every generic Allow. Adding
        // `--exe` settles every other program.
        let https = RuleScope {
            protocol: Some(Protocol::Tcp),
            dst_port: Some(443),
            ..RuleScope::any()
        };
        let digest = || Some("bb".repeat(32));
        let chromium = mk_proc("/usr/lib/chromium/chromium");
        let digest_only = sorted(vec![
            scoped("allow-https", Action::Allow, https.clone()),
            scoped(
                "deny-tool",
                Action::Deny,
                RuleScope {
                    exe_sha256: digest(),
                    ..RuleScope::any()
                },
            ),
        ]);
        assert!(matches!(
            digest_only.lookup(&mk_conn(), &chromium, now()),
            Match::Undecidable(r, true) if r.name == "deny-tool"
        ));
        let with_exe = sorted(vec![
            scoped("allow-https", Action::Allow, https),
            scoped(
                "deny-tool",
                Action::Deny,
                RuleScope {
                    exe_sha256: digest(),
                    ..exe("/usr/bin/tool")
                },
            ),
        ]);
        assert_eq!(
            winner(&with_exe, &mk_conn(), &chromium),
            Some("allow-https")
        );
    }

    #[test]
    fn lookup_is_independent_of_insertion_order_with_the_override() {
        // Four rules whose pairwise precedence is a cycle: program allow (3)
        // beats program deny (2) by specificity, which beats generic allow (5)
        // by the override, which beats generic deny (4) by specificity, which
        // beats the program allow (3) by specificity. The answer must still
        // not depend on the order the rules arrived in.
        let x = "/usr/bin/x";
        let net = || Some("1.2.3.0/24".parse().unwrap());
        let src = || Some("192.168.1.0/24".parse().unwrap());
        let rules = [
            scoped(
                "program-allow",
                Action::Allow,
                RuleScope {
                    exe_path: Some(x.into()),
                    protocol: Some(Protocol::Tcp),
                    dst_port: Some(443),
                    ..RuleScope::any()
                },
            ),
            scoped(
                "program-deny",
                Action::Deny,
                RuleScope {
                    exe_path: Some(x.into()),
                    protocol: Some(Protocol::Tcp),
                    ..RuleScope::any()
                },
            ),
            scoped(
                "generic-allow",
                Action::Allow,
                RuleScope {
                    protocol: Some(Protocol::Tcp),
                    dst_port: Some(443),
                    dst_net: net(),
                    src_net: src(),
                    src_port: Some(54321),
                    ..RuleScope::any()
                },
            ),
            scoped(
                "generic-deny",
                Action::Deny,
                RuleScope {
                    protocol: Some(Protocol::Tcp),
                    dst_port: Some(443),
                    dst_net: net(),
                    src_net: src(),
                    ..RuleScope::any()
                },
            ),
        ];
        let proc = mk_proc(x);
        let conn = mk_conn();
        let mut answers = std::collections::BTreeSet::new();
        for a in 0..4 {
            for b in (0..4).filter(|b| *b != a) {
                for c in (0..4).filter(|c| *c != a && *c != b) {
                    let d = 6 - a - b - c;
                    let set = sorted([a, b, c, d].map(|i| rules[i].clone()).to_vec());
                    answers.insert(winner(&set, &conn, &proc).map(str::to_owned));
                }
            }
        }
        assert_eq!(
            answers.into_iter().collect::<Vec<_>>(),
            [Some("program-allow".to_owned())]
        );

        // Without the program allow, the program deny overrides the generic
        // allow above it.
        let set = sorted(rules[1..].to_vec());
        assert_eq!(winner(&set, &conn, &proc), Some("program-deny"));
    }

    #[test]
    fn slash_zero_networks_add_no_specificity() {
        let any_v4 = RuleScope {
            dst_net: Some("0.0.0.0/0".parse().unwrap()),
            dst_port: Some(443),
            ..RuleScope::any()
        };
        assert_eq!(any_v4.specificity(), 1);
        let any_v6_source = RuleScope {
            src_net: Some("::/0".parse().unwrap()),
            ..RuleScope::any()
        };
        assert_eq!(any_v6_source.specificity(), 0);
        let half = RuleScope {
            dst_net: Some("0.0.0.0/1".parse().unwrap()),
            ..RuleScope::any()
        };
        assert_eq!(half.specificity(), 1);

        // Only the ranking changed: an IPv4 `/0` still excludes IPv6 flows.
        let v6 = Connection {
            dst_ip: "2001:db8::1".parse().unwrap(),
            src_ip: "2001:db8::2".parse().unwrap(),
            ..mk_conn()
        };
        let proc = mk_proc("/usr/bin/curl");
        assert!(any_v4.matches(&mk_conn(), &proc));
        assert!(!any_v4.matches(&v6, &proc));
    }

    #[test]
    fn a_slash_zero_rule_does_not_outrank_by_count() {
        // Both now count one predicate, so the tie-break decides: closed wins.
        let set = sorted(vec![
            scoped(
                "allow-all-v4-tcp",
                Action::Allow,
                RuleScope {
                    dst_net: Some("0.0.0.0/0".parse().unwrap()),
                    protocol: Some(Protocol::Tcp),
                    ..RuleScope::any()
                },
            ),
            scoped(
                "deny-443",
                Action::Deny,
                RuleScope {
                    dst_port: Some(443),
                    ..RuleScope::any()
                },
            ),
        ]);
        assert_eq!(
            winner(&set, &mk_conn(), &mk_proc("/usr/bin/curl")),
            Some("deny-443")
        );
    }

    #[test]
    fn equal_specificity_and_action_oldest_wins() {
        let mut scope = RuleScope::any();
        scope.dst_port = Some(443);

        let mut old = Rule::new("old-allow", Action::Allow, scope.clone());
        old.created_at = chrono::DateTime::from_timestamp_millis(1_000).unwrap();
        let mut new = Rule::new("new-allow", Action::Allow, scope);
        new.created_at = chrono::DateTime::from_timestamp_millis(2_000).unwrap();

        let mut set = RuleSet {
            rules: vec![new, old],
        };
        set.sort_deterministic();

        let hit = set
            .lookup(&mk_conn(), &mk_proc("/usr/bin/curl"), now())
            .rule()
            .expect("should match");
        assert_eq!(hit.name, "old-allow");
    }

    #[test]
    fn uid_predicate() {
        let mut scope = RuleScope::any();
        scope.uid = Some(1000);
        let rule = Rule::new("uid-1000", Action::Allow, scope);

        let set = RuleSet { rules: vec![rule] };
        let conn = mk_conn();

        assert!(set
            .lookup(&conn, &mk_proc("/anything"), now())
            .rule()
            .is_some());

        let mut other = mk_proc("/anything");
        other.uid = Some(2000);
        assert!(set.lookup(&conn, &other, now()).rule().is_none());
    }

    #[test]
    fn uid_scope_never_matches_unattributed_process() {
        // Regression: Process::unknown used to fabricate uid 0, so a rule
        // scoped to uid 0 (root) matched traffic we could not attribute.
        let mut scope = RuleScope::any();
        scope.uid = Some(0);
        let rule = Rule::new("uid-root", Action::Allow, scope);

        let set = RuleSet { rules: vec![rule] };
        let conn = mk_conn();
        let unknown = Process::unknown(0);
        assert_eq!(unknown.uid, None);
        assert!(set.lookup(&conn, &unknown, now()).rule().is_none());
    }

    #[test]
    fn seconds_rule_expires_at_lookup() {
        let mut scope = RuleScope::any();
        scope.dst_port = Some(443);
        let mut rule = Rule::new("allow-443-1h", Action::Allow, scope);
        rule.duration = Duration::Seconds(3600);
        rule.created_at = chrono::DateTime::from_timestamp_millis(1_000_000).unwrap();

        let set = RuleSet { rules: vec![rule] };
        let conn = mk_conn();
        let proc = mk_proc("/usr/bin/curl");

        let created = 1_000_000i64;
        let expiry = created + 3600 * 1000;

        // Still inside the window -> matches.
        assert!(set.lookup(&conn, &proc, created + 1).rule().is_some());
        assert!(set.lookup(&conn, &proc, expiry - 1).rule().is_some());
        // At and after expiry -> skipped.
        assert!(set.lookup(&conn, &proc, expiry).rule().is_none());
        assert!(set.lookup(&conn, &proc, expiry + 1).rule().is_none());
    }

    #[test]
    fn non_seconds_durations_never_expire_at_lookup() {
        for duration in [Duration::Once, Duration::UntilRestart, Duration::Always] {
            let mut rule = Rule::new("r", Action::Allow, RuleScope::any());
            rule.duration = duration;
            rule.created_at = chrono::DateTime::from_timestamp_millis(0).unwrap();
            assert!(
                !rule.is_expired(i64::MAX),
                "{duration:?} must not expire at lookup time"
            );
        }
    }

    #[test]
    fn specificity_counts_populated_predicates() {
        assert_eq!(RuleScope::any().specificity(), 0);

        let mut one = RuleScope::any();
        one.dst_port = Some(443);
        assert_eq!(one.specificity(), 1);

        let full = RuleScope {
            direction: Some(crate::Direction::Outbound),
            src_net: Some("192.168.0.0/16".parse().unwrap()),
            src_port: Some(51234),
            exe_path: Some(PathBuf::from("/usr/bin/curl")),
            exe_sha256: Some("deadbeef".into()),
            parent_exe: Some(PathBuf::from("/bin/bash")),
            uid: Some(1000),
            dst_host: Some("example.com".into()),
            dst_net: Some("10.0.0.0/8".parse().unwrap()),
            dst_port: Some(443),
            protocol: Some(Protocol::Tcp),
        };
        // 10, not 11: direction is populated above and deliberately does not
        // count. `None` and `Some(Outbound)` match the same flows, so counting
        // it let two spellings of one rule rank differently at the
        // closed-wins tie-break.
        assert_eq!(full.specificity(), 10);

        let mut direction_only = RuleScope::any();
        direction_only.direction = Some(crate::Direction::Inbound);
        assert_eq!(
            direction_only.specificity(),
            0,
            "a scope constraining only the direction constrains nothing"
        );
    }

    #[test]
    fn explicit_outbound_does_not_outrank_implicit_outbound() {
        // The regression that removed direction from the count: two rules
        // identical except for spelling out the default direction must tie,
        // so the deny-beats-allow tie-break decides - not the spelling.
        let mut spelled = RuleScope::any();
        spelled.dst_port = Some(443);
        spelled.direction = Some(crate::Direction::Outbound);
        let mut implied = RuleScope::any();
        implied.dst_port = Some(443);
        assert_eq!(spelled.specificity(), implied.specificity());
    }

    // --- frozen v0.1.0 wire-format fixtures ------------------------------
    // Captured from the serialization produced before the serde(default)
    // annotations were added; these must keep parsing forever.

    #[test]
    fn fixture_exe_scoped_parses() {
        let rule: Rule =
            serde_json::from_str(include_str!("../testdata/rule_exe_scoped_v010.json")).unwrap();
        assert_eq!(rule.name, "exe-scoped");
        assert_eq!(rule.action, Action::Allow);
        assert_eq!(rule.duration, Duration::Always);
        assert_eq!(rule.scope.exe_path, Some(PathBuf::from("/usr/bin/curl")));
        assert_eq!(rule.scope.specificity(), 1);
    }

    #[test]
    fn fixture_host_scoped_parses() {
        let rule: Rule =
            serde_json::from_str(include_str!("../testdata/rule_host_scoped_v010.json")).unwrap();
        assert_eq!(rule.name, "host-scoped");
        assert_eq!(rule.action, Action::Deny);
        assert_eq!(rule.duration, Duration::UntilRestart);
        assert_eq!(rule.scope.dst_host.as_deref(), Some("example.com"));
        assert_eq!(rule.scope.specificity(), 1);
    }

    #[test]
    fn fixture_net_port_scoped_parses() {
        let rule: Rule =
            serde_json::from_str(include_str!("../testdata/rule_net_port_scoped_v010.json"))
                .unwrap();
        assert_eq!(rule.name, "net-port-scoped");
        assert_eq!(rule.action, Action::Reject);
        assert_eq!(rule.duration, Duration::Seconds(3600));
        assert_eq!(rule.scope.dst_net, Some("10.0.0.0/8".parse().unwrap()));
        assert_eq!(rule.scope.dst_port, Some(443));
        assert_eq!(rule.scope.specificity(), 2);
    }

    #[test]
    fn fixture_uid_scoped_parses() {
        let rule: Rule =
            serde_json::from_str(include_str!("../testdata/rule_uid_scoped_v010.json")).unwrap();
        assert_eq!(rule.name, "uid-scoped");
        assert_eq!(rule.duration, Duration::Once);
        assert_eq!(rule.scope.uid, Some(1000));
        assert_eq!(rule.scope.specificity(), 1);
    }

    #[test]
    fn fixture_full_scope_parses() {
        let rule: Rule =
            serde_json::from_str(include_str!("../testdata/rule_full_scope_v010.json")).unwrap();
        assert_eq!(rule.name, "full-scope");
        assert_eq!(rule.scope.specificity(), 8);
        assert_eq!(rule.scope.protocol, Some(Protocol::Tcp));
        assert_eq!(rule.scope.dst_net, Some("93.184.216.0/24".parse().unwrap()));
    }

    /// Documents the non-`deny_unknown_fields` contract: newer writers may
    /// add fields and this version must still parse the rule.
    #[test]
    fn fixture_with_unknown_extra_fields_parses() {
        let rule: Rule =
            serde_json::from_str(include_str!("../testdata/rule_unknown_extra_field.json"))
                .unwrap();
        assert_eq!(rule.name, "forward-compat-extra-field");
        assert_eq!(rule.scope.exe_path, Some(PathBuf::from("/usr/bin/curl")));
    }

    /// Documents the serde(default) contract: a rule missing `enabled`,
    /// `duration`, `hit_count`, and most scope fields still parses with the
    /// documented defaults.
    #[test]
    fn fixture_missing_defaulted_fields_parses() {
        let rule: Rule = serde_json::from_str(include_str!(
            "../testdata/rule_missing_defaulted_fields.json"
        ))
        .unwrap();
        assert_eq!(rule.name, "minimal-required-only");
        assert!(rule.enabled, "enabled must default to true");
        assert_eq!(rule.duration, Duration::Always);
        assert_eq!(rule.hit_count, 0);
        assert_eq!(rule.scope.exe_path, Some(PathBuf::from("/usr/bin/curl")));
        assert_eq!(rule.scope.uid, None);
        assert_eq!(rule.scope.specificity(), 1);
    }
}

#[cfg(test)]
mod inbound_scope_tests {
    use super::*;

    /// Inbound, the destination is always this machine, so `dst_net` and
    /// `dst_host` cannot express anything. Accepting them would produce a rule
    /// that reads like policy and matches nothing.
    #[test]
    fn an_inbound_rule_may_not_be_scoped_on_the_destination() {
        for (label, mutate) in [
            (
                "dst_net",
                Box::new(|s: &mut RuleScope| s.dst_net = Some("10.0.0.0/8".parse().unwrap()))
                    as Box<dyn Fn(&mut RuleScope)>,
            ),
            (
                "dst_host",
                Box::new(|s: &mut RuleScope| s.dst_host = Some("example.com".into())),
            ),
        ] {
            let mut scope = RuleScope::any();
            scope.direction = Some(crate::Direction::Inbound);
            mutate(&mut scope);
            let err = scope
                .reject_inbound_destination_scope()
                .expect_err("inbound rule scoped on the destination must be refused");
            assert!(err.contains(label), "the error must name the field: {err}");
            assert!(
                err.contains("src_net"),
                "the error must say what to use instead: {err}"
            );
            // The message reaches a terminal; runs of whitespace mean the line
            // continuations were lost.
            assert!(!err.contains("  "), "collapsed continuation in: {err:?}");
        }
    }

    /// `dst_port` is the useful inbound predicate - it is the port on *this*
    /// host - and must keep working.
    #[test]
    fn an_inbound_rule_may_be_scoped_on_the_port_and_the_source() {
        let mut scope = RuleScope::any();
        scope.direction = Some(crate::Direction::Inbound);
        scope.dst_port = Some(22);
        scope.src_net = Some("192.168.0.0/16".parse().unwrap());
        scope.src_port = Some(1234);
        assert!(scope.reject_inbound_destination_scope().is_ok());
    }

    /// The guard keys off the direction, so an outbound or unscoped rule -
    /// every rule that existed before this feature - is untouched.
    #[test]
    fn the_guard_does_not_touch_outbound_or_undirected_rules() {
        for dir in [None, Some(crate::Direction::Outbound)] {
            let mut scope = RuleScope::any();
            scope.direction = dir;
            scope.dst_net = Some("10.0.0.0/8".parse().unwrap());
            scope.dst_host = Some("example.com".into());
            assert!(
                scope.reject_inbound_destination_scope().is_ok(),
                "{dir:?} rules must keep their destination scopes"
            );
        }
    }
}

#[cfg(test)]
mod placeholder_exe_tests {
    use super::*;
    use crate::{Process, UNKNOWN_EXE};

    /// The bug this exists to prevent, stated as a property.
    ///
    /// A real database held `exe_path = "<unknown>"` with no other predicate,
    /// action Allow. It had 285 hits and, once the inbound chain was enabled,
    /// admitted every inbound connection - the rules meant to govern inbound
    /// were never consulted, because this one matched first and said yes.
    #[test]
    fn an_unidentified_process_matches_no_exe_scoped_rule() {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from(UNKNOWN_EXE));

        let unknown = Process::unknown(4242);
        assert!(
            !unknown.exe_is_known(),
            "the placeholder must not read as a known path"
        );
        assert!(
            !scope.matches_process(&unknown),
            "a rule naming the placeholder must not match an unidentified process"
        );
    }

    /// The same for a rule naming a real program: an unidentified process is
    /// not that program either, so it must not match.
    #[test]
    fn an_unidentified_process_does_not_match_a_real_exe_rule() {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        assert!(!scope.matches_process(&Process::unknown(1)));
    }

    #[test]
    fn a_rule_scoped_to_the_placeholder_is_refused_at_creation() {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from(UNKNOWN_EXE));
        let err = scope.reject_unmatchable_exe().expect_err("must be refused");
        assert!(err.contains(UNKNOWN_EXE), "{err}");
        assert!(!err.contains("  "), "collapsed continuation in: {err:?}");
    }

    #[test]
    fn a_relative_exe_is_refused_because_it_could_never_fire() {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from("curl"));
        assert!(scope.reject_unmatchable_exe().is_err());
    }

    #[test]
    fn an_ordinary_absolute_exe_is_accepted() {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        assert!(scope.reject_unmatchable_exe().is_ok());
        assert!(RuleScope::any().reject_unmatchable_exe().is_ok());
    }
}

#[cfg(test)]
mod content_binding_tests {
    use super::*;
    use crate::Process;

    fn hashed(exe: &str, sha: Option<&str>) -> Process {
        Process {
            exe: PathBuf::from(exe),
            exe_confirmed: true,
            sha256: sha.map(str::to_string),
            ..Process::unknown(1)
        }
    }

    /// The property `--pin-hash` sells: the rule follows the *contents*, so a
    /// binary swapped in at the same path does not inherit the permission.
    #[test]
    fn a_replaced_binary_does_not_inherit_the_rule() {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        scope.exe_sha256 = Some("aa".repeat(32));

        assert!(
            scope.matches_process(&hashed("/usr/bin/curl", Some(&"aa".repeat(32)))),
            "the pinned binary must still match"
        );
        assert!(
            !scope.matches_process(&hashed("/usr/bin/curl", Some(&"bb".repeat(32)))),
            "a different binary at the same path must not match"
        );
    }

    /// An unknown hash is not a match, and must never be read as one. This is
    /// the direction that matters: treating "cannot say" as "yes" would let a
    /// replaced binary keep an allow.
    #[test]
    fn an_unknown_hash_never_satisfies_a_pinned_rule() {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        scope.exe_sha256 = Some("aa".repeat(32));
        assert!(!scope.matches_process(&hashed("/usr/bin/curl", None)));
    }

    /// ...but it must abstain rather than decide, so a lower-precedence deny
    /// cannot be applied in its place at exec time.
    #[test]
    fn an_unknown_hash_makes_the_scope_undecidable() {
        let mut scope = RuleScope::any();
        scope.exe_sha256 = Some("aa".repeat(32));
        assert!(scope.undecidable_for(&hashed("/usr/bin/curl", None)));
        assert!(!scope.undecidable_for(&hashed("/usr/bin/curl", Some(&"aa".repeat(32)))));
    }

    /// A rule with no hash is unaffected: path binding stays the default.
    #[test]
    fn a_rule_without_a_hash_still_matches_by_path() {
        let mut scope = RuleScope::any();
        scope.exe_path = Some(PathBuf::from("/usr/bin/curl"));
        assert!(scope.matches_process(&hashed("/usr/bin/curl", Some(&"bb".repeat(32)))));
        assert!(scope.matches_process(&hashed("/usr/bin/curl", None)));
    }
}

#[cfg(test)]
mod parent_exe_tests {
    use super::*;
    use crate::Process;

    /// `parent_exe` is scored but never compared, so a rule carrying it matches
    /// everything while sorting ahead of rules that actually are narrower.
    #[test]
    fn a_parent_scoped_rule_is_refused_because_it_would_match_everything() {
        let mut scope = RuleScope::any();
        scope.parent_exe = Some(PathBuf::from("/bin/bash"));

        // The trap, demonstrated: it matches a process bash never launched.
        let unrelated = Process {
            exe: PathBuf::from("/usr/bin/curl"),
            exe_confirmed: true,
            ..Process::unknown(1)
        };
        assert!(
            scope.matches_process(&unrelated),
            "precondition: the predicate is not evaluated"
        );
        // And it scores as though it narrowed something.
        assert!(scope.specificity() > RuleScope::any().specificity());

        let err = scope
            .reject_unmatchable_parent()
            .expect_err("must be refused");
        assert!(err.contains("parent_exe"), "{err}");
        assert!(!err.contains("  "), "collapsed continuation: {err:?}");
    }

    #[test]
    fn a_scope_without_a_parent_is_untouched() {
        assert!(RuleScope::any().reject_unmatchable_parent().is_ok());
    }

    /// A refusal becomes a gRPC status and a log line, so a 4 MiB value must
    /// not come back out in it, whichever check refuses it first.
    #[test]
    fn refusals_never_echo_an_oversized_path() {
        let huge = "a".repeat(MAX_EXE_PATH_LEN * 4);
        for exe in [huge.clone(), format!("/{huge}")] {
            let mut scope = RuleScope::any();
            scope.exe_path = Some(PathBuf::from(exe));
            let err = scope.reject_unmatchable_exe().expect_err("refused");
            assert!(err.len() < 512, "{} bytes", err.len());
        }
        let mut scope = RuleScope::any();
        scope.parent_exe = Some(PathBuf::from(format!("/{huge}")));
        let err = scope.reject_unmatchable_parent().expect_err("refused");
        assert!(err.len() < 512, "{} bytes", err.len());
    }
}

/// Inbound rules that name a program, a uid, or a source in words.
#[cfg(test)]
mod inbound_tests {
    use super::*;
    use crate::{Connection, Direction, Process, Protocol};
    use std::net::IpAddr;

    const X: &str = "/home/u/bin/x";
    const Y: &str = "/usr/bin/y";
    const LAN: &str = "192.168.1.20";
    const OUTSIDE: &str = "203.0.113.9";

    fn inbound(protocol: Protocol, src: &str, port: u16) -> Connection {
        Connection {
            src_local: src == LAN,
            ..Connection::new(
                protocol,
                Direction::Inbound,
                src.parse().unwrap(),
                40_000,
                "192.168.1.10".parse().unwrap(),
                port,
            )
        }
    }

    fn process(exe: Option<&str>, uid: Option<u32>) -> Process {
        let mut proc = Process::unknown(0);
        proc.uid = uid;
        if let Some(exe) = exe {
            proc.exe = exe.into();
            proc.exe_confirmed = true;
        }
        proc
    }

    fn rule(action: Action, scope: RuleScope) -> Rule {
        Rule::new(
            format!("{action:?}"),
            action,
            RuleScope {
                direction: Some(Direction::Inbound),
                ..scope
            },
        )
    }

    fn port(action: Action, protocol: Protocol, port: u16, src: Option<&str>) -> Rule {
        rule(
            action,
            RuleScope {
                protocol: Some(protocol),
                dst_port: Some(port),
                src_net: src.map(|src| src.parse().unwrap()),
                ..RuleScope::any()
            },
        )
    }

    fn program(action: Action, exe: &str, uid: Option<u32>, src: Option<&str>) -> Rule {
        rule(
            action,
            RuleScope {
                exe_path: Some(exe.into()),
                uid,
                src_net: src.map(|src| src.parse().unwrap()),
                ..RuleScope::any()
            },
        )
    }

    /// The action of the rule that answers, or what is left without one.
    #[derive(Debug, PartialEq)]
    enum Answer {
        Allow,
        Closed,
        Undecidable,
        NoRule,
    }
    use Answer::{Closed, NoRule, Undecidable};

    fn answer(rules: &[Rule], conn: &Connection, proc: &Process) -> Answer {
        let mut set = RuleSet {
            rules: rules.to_vec(),
        };
        set.sort_deterministic();
        match set.lookup(conn, proc, 0) {
            Match::Rule(r) if r.action == Action::Allow => Answer::Allow,
            Match::Rule(_) => Closed,
            Match::Undecidable(..) => Undecidable,
            Match::None => NoRule,
        }
    }

    #[test]
    fn a_source_is_a_network_or_one_of_two_words_in_the_same_json_field() {
        for (text, src) in [
            ("local", SrcNet::Local),
            ("any", SrcNet::Any),
            ("10.0.0.0/8", SrcNet::Net("10.0.0.0/8".parse().unwrap())),
        ] {
            let scope = RuleScope {
                src_net: Some(src),
                ..RuleScope::any()
            };
            let json = serde_json::to_value(&scope).unwrap();
            assert_eq!(json["src_net"], text);
            assert_eq!(serde_json::from_value::<RuleScope>(json).unwrap(), scope);
        }
        for bad in ["Local", "lan", "", "10.0.0.1/33"] {
            assert!(bad.parse::<SrcNet>().is_err(), "{bad:?}");
        }
        // What every version before 0.12 does with the field.
        for word in ["local", "any"] {
            assert!(serde_json::from_value::<IpNet>(word.into()).is_err());
        }
    }

    #[test]
    fn what_an_inbound_rule_must_say() {
        use Action::{Allow, Deny, Reject};
        let ssh = |action, src| port(action, Protocol::Tcp, 22, src);
        let hashed = |mut rule: Rule| {
            rule.scope.exe_path = None;
            rule.scope.exe_sha256 = Some("ab".repeat(32));
            rule
        };
        let ping = |mut rule: Rule| {
            rule.scope.protocol = Some(Protocol::Icmp);
            rule
        };
        let outbound = |mut rule: Rule| {
            rule.scope.direction = None;
            rule
        };
        let user = |action| {
            let mut rule = program(action, X, Some(1000), None);
            rule.scope.exe_path = None;
            rule
        };
        for fine in [
            ssh(Allow, None),
            ssh(Allow, Some("local")),
            ssh(Allow, Some("any")),
            ssh(Deny, Some("any")),
            ssh(Reject, Some("10.0.0.0/8")),
            program(Allow, X, Some(1000), Some("local")),
            program(Allow, X, Some(1000), Some("any")),
            program(Allow, X, Some(1000), Some("10.0.0.0/8")),
            hashed(program(Allow, X, Some(1000), Some("any"))),
            program(Deny, X, Some(1000), None),
            user(Allow),
            user(Deny),
            ping(ssh(Allow, Some("local"))),
            outbound(program(Allow, X, None, None)),
            outbound(program(Deny, X, None, Some("10.0.0.0/8"))),
        ] {
            assert_eq!(fine.reject_invalid_inbound(), Ok(()), "{:?}", fine.scope);
        }
        for (missing, wrong) in [
            ("uid", program(Allow, X, None, Some("any"))),
            ("uid", program(Deny, X, None, None)),
            ("uid", hashed(program(Reject, X, None, None))),
            ("src_net", program(Allow, X, Some(1000), None)),
            ("src_net", hashed(program(Allow, X, Some(1000), None))),
            ("`local`", ssh(Deny, Some("local"))),
            ("`local`", program(Reject, X, Some(1000), Some("local"))),
            ("icmp", ping(program(Allow, X, Some(1000), Some("any")))),
            ("icmp", ping(program(Deny, X, Some(1000), None))),
            ("icmp", ping(user(Deny))),
            ("inbound", outbound(ssh(Allow, Some("local")))),
            ("inbound", outbound(program(Deny, X, None, Some("any")))),
        ] {
            let error = wrong.reject_invalid_inbound().expect_err(missing);
            assert!(error.contains(missing), "{missing}: {error}");
        }
    }

    #[test]
    fn who_gets_in() {
        use Action::{Allow, Deny};
        let tcp = |src, port| inbound(Protocol::Tcp, src, port);
        let ssh = port(Allow, Protocol::Tcp, 22, None);
        let web = port(Allow, Protocol::Tcp, 8080, Some("192.168.0.0/16"));
        let block_x = program(Deny, X, Some(1000), None);
        let allow_x = program(Allow, X, Some(1000), Some("any"));
        let allow_x_near = program(Allow, X, Some(1000), Some("local"));
        let nobody = process(None, None);
        let x = process(Some(X), Some(1000));
        let y = process(Some(Y), Some(1000));
        let root = process(None, Some(0));

        // sshd's port rule answers before anything is looked up, and one
        // program refusal leaves it open once the socket's uid is known.
        let rules = [ssh.clone()];
        assert_eq!(answer(&rules, &tcp(OUTSIDE, 22), &nobody), Answer::Allow);
        let rules = [ssh, block_x.clone()];
        assert_eq!(answer(&rules, &tcp(OUTSIDE, 22), &root), Answer::Allow);
        assert_eq!(answer(&rules, &tcp(OUTSIDE, 22), &nobody), Undecidable);

        // A blocked program stays closed behind an open port, and no other.
        let rules = [web, block_x.clone()];
        let near = tcp(LAN, 8080);
        assert_eq!(answer(&rules, &near, &x), Closed);
        assert_eq!(answer(&rules, &near, &y), Answer::Allow);
        assert_eq!(
            answer(&rules, &near, &process(None, Some(1000))),
            Undecidable
        );
        assert_eq!(
            answer(&rules, &near, &process(None, Some(1001))),
            Answer::Allow
        );

        // An allowed program: for its user, once it is identified.
        let rules = [allow_x.clone()];
        assert_eq!(answer(&rules, &tcp(OUTSIDE, 1), &x), Answer::Allow);
        let same_file = process(Some(X), Some(1001));
        assert_eq!(answer(&rules, &tcp(OUTSIDE, 1), &same_file), NoRule);
        assert_eq!(answer(&rules, &tcp(OUTSIDE, 1), &nobody), Undecidable);

        // From the local network only, as the daemon says for each packet.
        let rules = [allow_x_near.clone()];
        assert_eq!(answer(&rules, &tcp(LAN, 1), &x), Answer::Allow);
        assert_eq!(answer(&rules, &tcp(OUTSIDE, 1), &x), NoRule);
        let unplaced = Connection {
            src_local: false,
            ..tcp(LAN, 1)
        };
        assert_eq!(answer(&rules, &unplaced, &x), NoRule);

        // "Block" beats both answers the user gave before it.
        for before in [allow_x, allow_x_near] {
            assert_eq!(before.scope.specificity(), block_x.scope.specificity());
            let rules = [before, block_x.clone()];
            assert_eq!(answer(&rules, &tcp(LAN, 1), &x), Closed);
        }

        // None of them is about a connection this machine opens.
        let mut out = tcp(LAN, 1);
        out.direction = Direction::Outbound;
        assert_eq!(answer(&[block_x], &out, &x), NoRule);
    }

    #[test]
    fn blocking_a_program_stops_neither_pings_nor_what_is_sent_to_everyone() {
        use Action::{Allow, Deny, Reject};
        let nobody = process(None, None);
        let x = process(Some(X), Some(1000));
        let mut user = program(Deny, X, Some(1000), None);
        user.scope.exe_path = None;
        let block_x = program(Reject, X, Some(1000), None);
        let mut ping_rule = port(Allow, Protocol::Icmp, 0, None);
        ping_rule.scope.dst_port = None;
        let mdns_rule = port(Allow, Protocol::Udp, 5353, Some("local"));
        let ping = inbound(Protocol::Icmp, LAN, 0);
        let to = |dst: &str| Connection {
            dst_ip: dst.parse().unwrap(),
            ..inbound(Protocol::Udp, LAN, 5353)
        };
        let subnet_broadcast = Connection {
            dst_broadcast: true,
            ..to("192.168.1.255")
        };
        for block in [block_x, user] {
            let rules = [ping_rule.clone(), mdns_rule.clone(), block.clone()];
            assert_eq!(answer(&rules, &ping, &nobody), Answer::Allow);
            for many in [
                to("224.0.0.251"),
                to("ff02::fb"),
                to("255.255.255.255"),
                subnet_broadcast.clone(),
            ] {
                for proc in [&nobody, &x] {
                    assert_eq!(answer(&rules, &many, proc), Answer::Allow, "{many:?}");
                    assert_eq!(answer(std::slice::from_ref(&block), &many, proc), NoRule);
                }
            }
            // Sent to this machine alone, the refusal stands.
            let to_us = to("192.168.1.10");
            assert_eq!(answer(std::slice::from_ref(&block), &to_us, &x), Closed);
        }
        // A refusal about the port, not the program, still covers them.
        let shut = port(Deny, Protocol::Udp, 5353, None);
        assert_eq!(answer(&[shut], &to("224.0.0.251"), &x), Closed);
        // An allowed program receives them, and answers for no ping.
        let allow_x = program(Allow, X, Some(1000), Some("local"));
        assert_eq!(
            answer(std::slice::from_ref(&allow_x), &to("224.0.0.251"), &x),
            Answer::Allow
        );
        assert_eq!(answer(&[allow_x], &ping, &x), NoRule);
    }

    /// The refusal spares the packet for the sake of the other listeners. The
    /// blocked program must not let it in through an Allow of its own.
    #[test]
    fn a_blocked_program_lets_in_nothing_sent_to_everyone() {
        use Action::{Allow, Deny};
        let x = process(Some(X), Some(1000));
        let y = process(Some(Y), Some(1000));
        let user = |mut rule: Rule| {
            rule.scope.exe_path = None;
            rule
        };
        let on_mdns = |mut rule: Rule| {
            rule.scope.protocol = Some(Protocol::Udp);
            rule.scope.dst_port = Some(5353);
            rule
        };
        let block_x = program(Deny, X, Some(1000), None);
        let allow_x = program(Allow, X, Some(1000), Some("any"));
        let allow_user = user(program(Allow, X, Some(1000), Some("local")));
        let mdns_rule = port(Allow, Protocol::Udp, 5353, Some("local"));
        let shut = port(Deny, Protocol::Udp, 5353, None);
        for dst in ["224.0.0.251", "ff02::fb", "255.255.255.255"] {
            let many = Connection {
                dst_ip: dst.parse().unwrap(),
                ..inbound(Protocol::Udp, LAN, 5353)
            };
            let judged = |rules: &[&Rule], proc| {
                let rules: Vec<Rule> = rules.iter().copied().cloned().collect();
                answer(&rules, &many, proc)
            };
            // An Allow for the program, for its user, and one for its user
            // that says more than the refusal does.
            assert_eq!(judged(&[&allow_x, &block_x], &x), NoRule);
            for older in [&allow_user, &on_mdns(allow_user.clone())] {
                assert_eq!(judged(&[older, &block_x], &x), NoRule);
                assert_eq!(judged(&[older, &block_x], &y), Answer::Allow);
            }
            // The rules that name nobody still answer, either way.
            let port_rule = [&allow_x, &block_x, &mdns_rule];
            assert_eq!(judged(&port_rule, &x), Answer::Allow);
            assert_eq!(judged(&[&allow_x, &block_x, &shut], &x), Closed);
            // An exception to the refusal is one here too.
            let exception = on_mdns(allow_x.clone());
            assert_eq!(judged(&[&exception, &block_x], &x), Answer::Allow);
            // Not decided before the program is known.
            let nobody = process(None, None);
            assert_eq!(judged(&[&allow_x, &block_x], &nobody), Undecidable);
            assert_eq!(judged(&port_rule, &nobody), Answer::Allow);
        }
    }

    #[test]
    fn a_program_allowed_from_elsewhere_is_told_from_one_nobody_allowed() {
        use Action::{Allow, Deny};
        let x = process(Some(X), Some(1000));
        let elsewhere = |rules: &[Rule], src: &str, proc: &Process| {
            let rules = rules.to_vec();
            RuleSet { rules }.admits_other_peers(&inbound(Protocol::Tcp, src, 8000), proc, 0, |r| {
                r.scope.names_program()
            })
        };
        let local = program(Allow, X, Some(1000), Some("local"));
        let net = program(Allow, X, Some(1000), Some("10.0.0.0/8"));
        for rule in [&local, &net] {
            assert!(elsewhere(std::slice::from_ref(rule), OUTSIDE, &x));
        }
        // It lets the peer in, so nothing keeps it out.
        assert!(!elsewhere(std::slice::from_ref(&local), LAN, &x));
        // Another program, another user, a program nobody could name.
        let y = process(Some(Y), Some(1000));
        let other_user = process(Some(X), Some(1001));
        for proc in [&y, &other_user, &process(None, Some(1000))] {
            assert!(!elsewhere(std::slice::from_ref(&local), OUTSIDE, proc));
        }
        // Something else than the source keeps it out too, or the rule is
        // off, is over, refuses, or names no program.
        let mut other_port = local.clone();
        other_port.scope.dst_port = Some(9000);
        let mut off = local.clone();
        off.enabled = false;
        let mut over = local.clone();
        over.duration = Duration::Seconds(1);
        over.created_at = chrono::DateTime::from_timestamp(-10, 0).unwrap();
        let deny = program(Deny, X, Some(1000), Some("10.0.0.0/8"));
        let any_program = port(Allow, Protocol::Tcp, 8000, Some("local"));
        for rule in [other_port, off, over, deny, any_program] {
            assert!(!elsewhere(&[rule], OUTSIDE, &x));
        }
    }

    /// sshd on the queue that never looks for programs: a refusal somebody
    /// wrote about a program of root must not hold up the rule for port 22.
    #[test]
    fn rules_can_be_looked_up_without_those_about_programs() {
        use Action::{Allow, Deny};
        let mut set = RuleSet {
            rules: vec![
                port(Allow, Protocol::Tcp, 22, None),
                program(Deny, X, Some(0), None),
            ],
        };
        set.sort_deterministic();
        let ssh = inbound(Protocol::Tcp, OUTSIDE, 22);
        let root = process(None, Some(0));
        assert!(matches!(set.lookup(&ssh, &root, 0), Match::Undecidable(..)));
        let found = set.lookup_among(&ssh, &root, 0, |r| !r.scope.names_program());
        assert_eq!(found.rule().unwrap().action, Allow);

        // Nor does a rule that was left out decide about an announcement.
        let mut set = RuleSet {
            rules: vec![program(Allow, X, Some(1000), Some("any"))],
        };
        set.sort_deterministic();
        let many = Connection {
            dst_ip: "224.0.0.251".parse().unwrap(),
            ..inbound(Protocol::Udp, LAN, 5353)
        };
        let nobody = process(None, None);
        assert!(matches!(
            set.lookup(&many, &nobody, 0),
            Match::Undecidable(..)
        ));
        let found = set.lookup_among(&many, &nobody, 0, |r| !r.scope.names_owner());
        assert_eq!(found, Match::None);
    }

    /// The kernel unwraps these itself and no socket receives them, so a
    /// refusal about a program must not stop a peer that a rule lets in.
    #[test]
    fn blocking_a_program_leaves_tunnels_open() {
        use Action::{Allow, Deny};
        let mut peer = port(Allow, Protocol::Tcp, 0, Some("203.0.113.0/24"));
        peer.scope.dst_port = None;
        peer.scope.protocol = None;
        let rules = [peer, program(Deny, X, Some(1000), None)];
        let nobody = process(None, None);
        for tunnel in [4, 41, 47, 50, 51] {
            let packet = inbound(Protocol::Other(tunnel), OUTSIDE, 0);
            assert_eq!(answer(&rules, &packet, &nobody), Answer::Allow, "{tunnel}");
        }
        // SCTP, and a fragment whose protocol is not known: a program may be
        // behind them.
        for other in [Protocol::Other(132), Protocol::Other(44), Protocol::Udp] {
            let packet = inbound(other, OUTSIDE, 0);
            assert_eq!(answer(&rules, &packet, &nobody), Undecidable, "{other:?}");
        }
    }

    /// `local` adds nothing to the rank, so a refusal about a port holds for
    /// the local network too.
    #[test]
    fn a_refused_port_stays_closed_beside_an_allow_from_local() {
        use Action::{Allow, Deny};
        let deny = port(Deny, Protocol::Tcp, 22, None);
        let from = |src| port(Allow, Protocol::Tcp, 22, Some(src));
        let call = inbound(Protocol::Tcp, LAN, 22);
        let root = process(None, Some(0));
        assert_eq!(answer(&[from("local"), deny.clone()], &call, &root), Closed);
        assert_eq!(
            answer(&[from("192.168.1.0/24"), deny], &call, &root),
            Answer::Allow
        );
    }

    /// Random numbers for the test below (splitmix64), the same at each run.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: usize) -> usize {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            ((z ^ (z >> 31)) % sides as u64) as usize
        }

        fn pick<T: Copy>(&mut self, from: &[T]) -> T {
            from[self.roll(from.len())]
        }
    }

    /// Any rule the store could hold, valid or not.
    fn random_rule(dice: &mut Dice, n: u32) -> Rule {
        let text = |t: Option<&str>| t.map(str::to_owned);
        let scope = RuleScope {
            direction: dice.pick(&[
                Some(Direction::Inbound),
                Some(Direction::Inbound),
                Some(Direction::Inbound),
                Some(Direction::Outbound),
                None,
            ]),
            exe_path: dice
                .pick(&[None, None, Some(X), Some(Y)])
                .map(std::path::PathBuf::from),
            exe_sha256: text(dice.pick(&[None, None, None, Some("aa"), Some("bb")])),
            uid: dice.pick(&[None, None, Some(0), Some(1000), Some(1001)]),
            dst_host: (dice.roll(20) == 0).then(|| "me.example".into()),
            dst_port: dice.pick(&[None, None, Some(22), Some(8080)]),
            src_net: dice
                .pick(&[
                    None,
                    None,
                    Some("local"),
                    Some("any"),
                    Some("192.168.0.0/16"),
                    Some("0.0.0.0/0"),
                ])
                .map(|src| src.parse().unwrap()),
            src_port: dice.pick(&[None, None, None, Some(40_000), Some(1)]),
            protocol: dice.pick(&[
                None,
                None,
                Some(Protocol::Tcp),
                Some(Protocol::Udp),
                Some(Protocol::Icmp),
            ]),
            ..RuleScope::any()
        };
        Rule {
            id: uuid::Uuid::from_u128(n.into()),
            name: String::new(),
            enabled: dice.roll(10) > 0,
            action: dice.pick(&[Action::Allow, Action::Allow, Action::Deny, Action::Reject]),
            duration: Duration::Always,
            scope,
            created_at: chrono::DateTime::from_timestamp(n.into(), 0).unwrap(),
            hit_count: 0,
        }
    }

    /// Judges random connections with nothing known about the program, with
    /// the socket's uid alone, and with everything but the digest. Whenever a
    /// rule answers, it must be what the full identity gets too: the daemon
    /// applies such an answer without looking further. Returns how often a
    /// rule answered, for each of the three.
    fn partial_identity_never_changes_an_answer(sets: u32) -> [u32; 3] {
        let mut dice = Dice(20_251_225);
        let mut answered = [0; 3];
        let template = inbound(Protocol::Tcp, LAN, 22);
        for set_number in 0..sets {
            let mut set = RuleSet {
                rules: (0..=dice.roll(6) as u32)
                    .map(|n| random_rule(&mut dice, n))
                    .collect(),
            };
            set.sort_deterministic();
            let mut conn = template.clone();
            conn.protocol = dice.pick(&[
                Protocol::Tcp,
                Protocol::Tcp,
                Protocol::Tcp,
                Protocol::Udp,
                Protocol::Udp,
                Protocol::Icmp,
                Protocol::Other(50),
                Protocol::Other(132),
            ]);
            conn.src_ip = dice
                .pick::<&str>(&[LAN, OUTSIDE, "fe80::1"])
                .parse::<IpAddr>()
                .unwrap();
            conn.src_local = dice.roll(2) == 0;
            conn.dst_port = dice.pick(&[22, 8080, 1]);
            conn.dst_broadcast = dice.roll(8) == 0;
            let full = Process {
                exe_confirmed: dice.roll(8) > 0,
                sha256: dice
                    .pick(&[None, Some("aa"), Some("bb")])
                    .map(str::to_owned),
                ..process(
                    Some(dice.pick(&[X, Y, "/usr/bin/z"])),
                    Some(dice.pick(&[0, 1000, 1001])),
                )
            };
            let partial = [
                process(None, None),
                process(None, full.uid),
                Process {
                    sha256: None,
                    ..full.clone()
                },
            ];
            let open = |proc| match set.lookup(&conn, proc, 0) {
                Match::Rule(r) => Some(r.action == Action::Allow),
                _ => None,
            };
            // A rule about a program lets a packet sent to everyone in for
            // that program only if it lets in one sent to this machine alone.
            if conn.is_to_many() {
                let alone = Connection {
                    dst_broadcast: false,
                    ..conn.clone()
                };
                if let Match::Rule(rule) = set.lookup(&conn, &full, 0) {
                    if rule.action == Action::Allow && rule.scope.names_owner() {
                        assert!(
                            matches!(set.lookup(&alone, &full, 0),
                                Match::Rule(r) if r.action == Action::Allow),
                            "set {set_number}: {:#?}\n{conn:?}\n{full:?}",
                            set.rules
                        );
                    }
                }
            }
            for (known, count) in partial.iter().zip(&mut answered) {
                if let Some(early) = open(known) {
                    *count += 1;
                    assert_eq!(
                        Some(early),
                        open(&full),
                        "set {set_number}: {:#?}\n{conn:?}\nknown {known:?}\nfull {full:?}",
                        set.rules
                    );
                }
            }
        }
        answered
    }

    #[test]
    fn an_answer_on_partial_identity_stands_once_everything_is_known() {
        let sets = 500_000;
        let answered = partial_identity_never_changes_an_answer(sets);
        assert!(answered.iter().all(|n| *n > sets / 50), "{answered:?}");
    }

    /// By hand: `cargo test --release -p cfc-core -- --ignored --nocapture`.
    #[test]
    #[ignore = "2,000,000 rule sets"]
    fn an_answer_on_partial_identity_stands_at_full_size() {
        println!("{:?}", partial_identity_never_changes_an_answer(2_000_000));
    }
}
