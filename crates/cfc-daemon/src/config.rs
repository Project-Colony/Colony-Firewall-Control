//! Daemon configuration loaded from `/etc/colony-firewall/daemon.toml`.
//!
//! Resolution model: the on-disk TOML is parsed into [`ConfigToml`], where
//! every `[default_policy]` field is an `Option` so "explicitly written" is
//! distinguishable from "absent". It is then resolved into [`Config`]:
//!
//! - `profile` (if set and recognized) provides the base policy; otherwise
//!   the built-in "balanced" defaults are the base.
//! - Any field explicitly present under `[default_policy]` overrides that
//!   single field of the base.
//! - Absent fields fall back to the base.
//!
//! This replaces the old heuristic that ignored the profile whenever the
//! `[default_policy]` block deviated from the literal struct defaults - a
//! user who wrote balanced-looking values plus `profile = "strict"` used to
//! silently get strict; now their explicit values win, field by field.

use anyhow::Context;
use cfc_core::Action;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Fully-resolved daemon configuration (profile already folded in).
#[derive(Debug, Clone)]
pub struct Config {
    /// Named preset that was requested, verbatim ("relaxed" | "balanced" |
    /// "strict"), kept for display/status purposes. Already applied to
    /// `default_policy` during resolution.
    pub profile: Option<String>,

    pub default_policy: DefaultPolicy,
    pub nfqueue: NfqConfig,
    pub storage: StorageConfig,
    pub pause: PauseConfig,
    pub events: EventsConfig,
    pub ipc: IpcConfig,
    pub provenance: ProvenanceConfig,
    pub ebpf: EbpfConfig,
    pub dns: DnsConfig,
}

impl Default for Config {
    fn default() -> Self {
        ConfigToml::default().resolve()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct DefaultPolicy {
    /// What to do when no rule matches and no UI is connected.
    pub no_ui_action: Action,
    /// What to do if a prompt expires.
    pub timeout_action: Action,
    /// What an inbound flow gets when no rule matches.
    ///
    /// Never `Allow`, and `resolve` refuses to make it one: the inbound chain
    /// exists so that nothing enters without having been authorised, and
    /// authorising is what a rule is. An allow-by-default inbound firewall is
    /// an accept-everything chain with extra steps.
    pub inbound_action: Action,
    /// Prompt timeout, seconds.
    pub prompt_timeout_secs: u32,
    /// `[prompts] quiet_secs`: how long a program is refused without a
    /// question after "block for now", or after questions about it went
    /// unanswered. 0 switches quiet periods off. Kept here, although it has a
    /// section of its own in the file, because the packet worker, the router
    /// and the SIGHUP reload already share this struct.
    pub quiet_secs: u32,
}

impl Default for DefaultPolicy {
    fn default() -> Self {
        Profile::Balanced.policy()
    }
}

/// TOML-facing shape of `[default_policy]`: per-field `Option` so an
/// explicitly-written field is distinguishable from an absent one.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DefaultPolicyToml {
    #[serde(deserialize_with = "action_any_case")]
    pub no_ui_action: Option<Action>,
    #[serde(deserialize_with = "action_any_case")]
    pub timeout_action: Option<Action>,
    #[serde(deserialize_with = "action_any_case")]
    pub inbound_action: Option<Action>,
    pub prompt_timeout_secs: Option<u32>,
}

/// Reads a policy action in any case (`Deny`, `deny`, `DENY`), the way the
/// CLI spells them (`--action deny`). A word that names no action reads as
/// Deny, with a warning.
///
/// A refused value would stop the daemon before READY=1, and with the
/// fail-closed table loaded that leaves the host with no new outbound
/// connections until someone edits the file by hand. Deny is the answer the
/// firewall gives when it cannot ask anyway.
fn action_any_case<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Action>, D::Error> {
    let Some(raw) = Option::<String>::deserialize(d)? else {
        return Ok(None);
    };
    Ok(Some(match raw.trim().to_ascii_lowercase().as_str() {
        "allow" => Action::Allow,
        "deny" => Action::Deny,
        "reject" => Action::Reject,
        _ => {
            tracing::warn!(
                value = raw.as_str(),
                "unrecognised [default_policy] action; expected \"Allow\", \"Deny\" or \"Reject\". Using Deny."
            );
            Action::Deny
        }
    }))
}

impl DefaultPolicyToml {
    /// Overlays the explicitly-present fields onto `base` (the profile's
    /// policy, or the built-in balanced defaults).
    fn resolve(self, base: DefaultPolicy) -> DefaultPolicy {
        DefaultPolicy {
            no_ui_action: self.no_ui_action.unwrap_or(base.no_ui_action),
            timeout_action: self.timeout_action.unwrap_or(base.timeout_action),
            // Allow is not on the menu. A config that asks for it gets Deny and
            // a warning rather than a parse error, like an unknown action word,
            // an unknown profile or [ebpf] enabled: a rejected config exits
            // before READY=1, and against a fail-closed ruleset that is a
            // machine with no network. Refusing the *value* while keeping the
            // daemon up is the only shape that is safe in both directions.
            // Other mistakes (a wrong type, a malformed table) still refuse
            // the file.
            inbound_action: match self.inbound_action.unwrap_or(base.inbound_action) {
                Action::Allow => {
                    tracing::warn!(
                        "[default_policy] inbound_action = \"Allow\" is not \
                         supported: inbound is default-deny by design, and \
                         allowing by default would make the input chain \
                         decorative. Using Deny; write rules to authorise what \
                         should get in."
                    );
                    Action::Deny
                }
                other => other,
            },
            prompt_timeout_secs: self.prompt_timeout_secs.unwrap_or(base.prompt_timeout_secs),
            quiet_secs: base.quiet_secs,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// Patient: deny when there is no UI to ask, wait a full minute before
    /// denying an unanswered prompt, and reject unmatched inbound flows.
    Relaxed,
    /// Default: deny when there is no UI to ask, and deny an unanswered
    /// prompt after 30s.
    Balanced,
    /// Lock down: deny when there is no UI to ask, and deny an unanswered
    /// prompt after 15s. Needs rules for every always-on service.
    Strict,
}

impl Profile {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "relaxed" => Some(Profile::Relaxed),
            "balanced" => Some(Profile::Balanced),
            "strict" => Some(Profile::Strict),
            _ => None,
        }
    }

    /// **No profile ever produces an Allow by itself.** Not on timeout, not
    /// when there is nobody to ask. Only a rule, or a person answering a
    /// prompt, can permit a connection.
    ///
    /// A timeout means the question *was* put to the user and went
    /// unanswered - walking away from a prompt must not be a way to grant
    /// access, or an attacker's best move is simply to connect while nobody
    /// is at the keyboard.
    ///
    /// `no_ui_action` is the other half of the same principle, and it used to
    /// break it: Relaxed and Balanced answered Allow when no client was
    /// connected, on the theory that a desktop booting before its session
    /// starts should keep working. That theory quietly gave away the whole
    /// product on any machine where a session never starts at all. A headless
    /// server, a VM, anything administered over SSH - `cfc-ui` and the tray
    /// never run there, so "there is nobody to ask" is not a window during
    /// boot, it is the permanent condition, and Allow meant those hosts had no
    /// outbound firewall whatsoever. Denying is the only answer consistent
    /// with what this program is for.
    ///
    /// What the profiles still differ on is how long to wait for an answer.
    ///
    /// The outbound table cannot lock an operator out of a remote machine: it
    /// queues only `ct state new` and connections a conntrack helper expected,
    /// so an inbound SSH session's replies are `ct state established` and are
    /// never queued. A session older than the tables is new to a kernel that
    /// did not track connections before them; the daemon then recognises it by
    /// its established socket. While the
    /// daemon runs, new loopback flows follow explicit policy and unmatched
    /// local IPC is allowed without prompting; while no daemon listens, the
    /// snippet's `bypass` on `lo` allows them. Rules can still be added with `cfc` from that
    /// session. What it *does* mean on a fresh headless install is that
    /// outbound traffic - package updates, NTP, backups - is denied until
    /// rules exist for it.
    ///
    /// The *inbound* table can, which is why it is in a unit of its own that
    /// an upgrade never switches on, with an `ExecStartPre` lockout guard. The
    /// daemon loads it for `cfc inbound on` and at its first start after a
    /// first installation, with a rule for SSH. Once it is loaded,
    /// `inbound_action` below applies to every new inbound flow that no rule
    /// admits - including the next SSH connection.
    /// See `packaging/systemd/nftables-inbound.conf`.
    pub fn policy(self) -> DefaultPolicy {
        match self {
            // `Reject` on the relaxed profile: on a LAN an immediate refusal
            // is kinder than a timeout, and a desktop that is not trying to
            // hide answers faster. Still a refusal - the profile changes the
            // *manner*, never the answer.
            Profile::Relaxed => DefaultPolicy {
                no_ui_action: Action::Deny,
                timeout_action: Action::Deny,
                inbound_action: Action::Reject,
                prompt_timeout_secs: 60,
                quiet_secs: DEFAULT_QUIET_SECS,
            },
            Profile::Balanced => DefaultPolicy {
                no_ui_action: Action::Deny,
                timeout_action: Action::Deny,
                inbound_action: Action::Deny,
                prompt_timeout_secs: 30,
                quiet_secs: DEFAULT_QUIET_SECS,
            },
            // Strict drops rather than rejects: a refusal tells a scanner the
            // host is there.
            Profile::Strict => DefaultPolicy {
                no_ui_action: Action::Deny,
                timeout_action: Action::Deny,
                inbound_action: Action::Deny,
                prompt_timeout_secs: 15,
                quiet_secs: DEFAULT_QUIET_SECS,
            },
        }
    }
}

/// Ten minutes: long enough that "block for now" is worth clicking, short
/// enough that a program refused by mistake asks again the same evening.
const DEFAULT_QUIET_SECS: u32 = 600;
/// Longest quiet period, one day. For longer, a rule is the honest answer: it
/// is listed, and it survives a restart.
const MAX_QUIET_SECS: u32 = 86_400;

/// `[prompts]`. Resolved into [`DefaultPolicy::quiet_secs`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
struct PromptsToml {
    quiet_secs: u64,
}

impl Default for PromptsToml {
    fn default() -> Self {
        Self {
            quiet_secs: DEFAULT_QUIET_SECS.into(),
        }
    }
}

impl PromptsToml {
    /// The configured period, cut to [`MAX_QUIET_SECS`] with a warning.
    fn quiet_secs(self) -> u32 {
        if self.quiet_secs > MAX_QUIET_SECS.into() {
            tracing::warn!(
                quiet_secs = self.quiet_secs,
                "[prompts] quiet_secs is longer than a day; using {MAX_QUIET_SECS}"
            );
        }
        self.quiet_secs.min(MAX_QUIET_SECS.into()) as u32
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NfqConfig {
    /// NFQUEUE number; must match the nftables/iptables rule.
    pub queue_num: u16,
    /// Kernel queue length before packets overflow.
    pub queue_max_len: u32,
    /// What happens to packets when the queue overflows or the daemon cannot
    /// keep up. Must be false so overflow cannot bypass the verdict audit.
    pub fail_open: bool,
}

impl Default for NfqConfig {
    fn default() -> Self {
        Self {
            queue_num: 0,
            queue_max_len: 4096,
            fail_open: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub path: PathBuf,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("/var/lib/colony-firewall/rules.db"),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
pub struct PauseConfig {
    /// Default duration for `cfc pause` when no explicit duration is given,
    /// in seconds. (A hard cap is enforced by the pause implementation.)
    pub default_secs: u64,
}

impl Default for PauseConfig {
    fn default() -> Self {
        Self { default_secs: 600 }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
pub struct EventsConfig {
    /// Maximum number of verdict events retained in the database; the oldest
    /// beyond this cap are pruned.
    pub max_rows: u32,
}

impl Default for EventsConfig {
    fn default() -> Self {
        Self { max_rows: 100_000 }
    }
}

/// Access control for the gRPC control socket. See the module comment in
/// `ipc/mod.rs` for the full trust model.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IpcConfig {
    /// Unix group granted access to the control socket. After bind the
    /// daemon chowns the socket to `root:<group>` and chmods it 0660, so
    /// group membership is what lets a process connect at all.
    pub group: String,
    /// Require proved membership of `group` before an official client (the
    /// installed app or tray) may change anything. Setting this to false
    /// waives the group check for official clients only; every other
    /// non-root peer stays read-only either way.
    pub require_group: bool,
    /// The installed Colony Firewall app and tray: the only non-root
    /// programs that may answer prompts, edit rules or ask to pause. Each
    /// must be an absolute path to a root-owned file nobody else can write,
    /// in root-owned directories nobody else can write. Bound at startup.
    pub official_clients: Vec<std::path::PathBuf>,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            group: "colony-firewall".to_string(),
            require_group: true,
            official_clients: crate::official::DEFAULT_CLIENTS
                .iter()
                .map(std::path::PathBuf::from)
                .collect(),
        }
    }
}

impl IpcConfig {
    /// One line per `official_clients` entry that can never match, for the
    /// startup log: the app or tray it names will be read-only.
    pub fn official_client_warnings(&self) -> Vec<String> {
        self.official_clients
            .iter()
            .filter_map(|path| {
                let why = if !path.is_absolute() {
                    "is not an absolute path"
                } else if !path.exists() {
                    "does not exist"
                } else if crate::official::sealed_identity(path).is_none() {
                    "is not a root-owned file in root-owned directories that only root can write, \
                     on a mount without nosuid"
                } else {
                    return None;
                };
                Some(format!(
                    "[ipc] official_clients entry {} {why}; that program will be read-only",
                    path.display()
                ))
            })
            .collect()
    }
}

/// Binary package provenance (see `crate::provenance`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
pub struct ProvenanceConfig {
    /// Look every prompted/observed executable up in the system package
    /// database and report whether it still matches what was installed.
    pub enabled: bool,
}

impl Default for ProvenanceConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// Hostname enrichment (see `crate::dns`).
///
/// Needs a **restart**: the cache is built once, at startup.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    /// Look up the reverse (PTR) name of every newly allowed destination,
    /// then confirm it with a forward lookup, to label flows in the feed,
    /// prompts and log.
    ///
    /// Off by default. The names decorate flows and decide nothing, and each
    /// lookup is the daemon's own traffic: two or three queries per new
    /// destination, sent to the system resolver in clear text even when the
    /// application itself used encrypted DNS.
    pub reverse_lookups: bool,
}

/// The eBPF enrichment layer (see `crate::ebpf`).
///
/// Needs a **restart**: programs are loaded and attached once, at startup.
/// SIGHUP deliberately does not touch this - re-attaching a verifier-checked
/// program set while packets are flowing is not something a config reload
/// should be able to do by accident.
///
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct EbpfConfig {
    /// Whether to bring the ring-0 layer up. See [`EbpfMode`].
    pub enabled: EbpfMode,
    /// Where the BPF object built by `cargo xtask build-ebpf` was installed.
    /// `None` means `crate::ebpf::DEFAULT_OBJECT_PATH`.
    pub object_path: Option<PathBuf>,
    /// Legacy key from the removed Fast Allow path. Ignored; it is still
    /// read only so the daemon can warn that it does nothing now (serde
    /// would skip an unknown key silently).
    pub fast_allow: bool,
    /// Legacy key from the removed Fast Allow path. Ignored; a warning is
    /// logged.
    pub fast_allow_mark: Option<u32>,
}

impl Default for EbpfConfig {
    fn default() -> Self {
        Self {
            enabled: EbpfMode::Auto,
            object_path: None,
            fast_allow: false,
            fast_allow_mark: None,
        }
    }
}

/// Whether the eBPF layer comes up, and how loudly it complains if it cannot.
///
/// Three states rather than two because "yes" and "try" want different
/// reporting from the same code path. An operator who wrote `enabled = true`
/// asked for ring 0 and should hear about every reason they did not get it; a
/// machine that is merely *capable* of ring 0 should bring it up and say so
/// once, without turning "this kernel cannot" into a warning on every boot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EbpfMode {
    /// Bring it up if this machine can, and degrade quietly if not. The
    /// default, and the reason the layer is worth shipping: nothing about a
    /// capable host should require the operator to discover a config switch.
    #[default]
    Auto,
    /// Bring it up, and treat every shortfall as an error worth reporting.
    On,
    /// Do not attempt it at all.
    Off,
}

impl EbpfMode {
    /// Whether to try loading at all.
    pub fn wants_load(self) -> bool {
        !matches!(self, Self::Off)
    }
}

impl<'de> Deserialize<'de> for EbpfMode {
    /// Accepts `true` / `false` byte-for-byte as before, plus the strings.
    ///
    /// **An unrecognised string is not an error.** It warns and falls back to
    /// `Auto`, matching how `profile` already treats an unknown value, and for
    /// a reason specific to this daemon: a config parse error propagates out of
    /// `Config::load` and the process exits *before* `READY=1`. The nftables
    /// ruleset is fail-closed for everything except new loopback flows, which
    /// are allowed while no daemon listens: the final `ct state new queue num
    /// 0` has no `bypass`, so a loaded table with no daemon behind it
    /// blackholes every new non-loopback outbound connection on the machine. A typo in an enrichment layer's switch must not cost
    /// someone their network.
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = EbpfMode;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str(r#"true, false, or one of "auto", "on", "off""#)
            }

            fn visit_bool<E>(self, v: bool) -> Result<EbpfMode, E> {
                // Byte-for-byte backward compatible: an existing config saying
                // `enabled = true` keeps meaning "definitely, and tell me if
                // it did not work".
                Ok(if v { EbpfMode::On } else { EbpfMode::Off })
            }

            fn visit_str<E>(self, v: &str) -> Result<EbpfMode, E> {
                Ok(match v.trim().to_ascii_lowercase().as_str() {
                    "auto" => EbpfMode::Auto,
                    "on" | "true" | "yes" | "enabled" => EbpfMode::On,
                    "off" | "false" | "no" | "disabled" => EbpfMode::Off,
                    other => {
                        tracing::warn!(
                            value = other,
                            r#"unrecognised [ebpf] enabled; expected true, false, "auto", "on" or "off". Using "auto"."#
                        );
                        EbpfMode::Auto
                    }
                })
            }
        }
        d.deserialize_any(V)
    }
}

/// Raw on-disk shape. Only `[default_policy]` needs Option-per-field (it
/// interacts with `profile`); the other sections carry their own defaults.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct ConfigToml {
    profile: Option<String>,
    default_policy: DefaultPolicyToml,
    prompts: PromptsToml,
    nfqueue: NfqConfig,
    storage: StorageConfig,
    pause: PauseConfig,
    events: EventsConfig,
    ipc: IpcConfig,
    provenance: ProvenanceConfig,
    ebpf: EbpfConfig,
    dns: DnsConfig,
}

impl ConfigToml {
    fn resolve(self) -> Config {
        let base = match self.profile.as_deref() {
            Some(s) => match Profile::parse(s) {
                Some(p) => p.policy(),
                None => {
                    tracing::warn!(
                        profile = s,
                        "unrecognized profile, falling back to \"balanced\" base"
                    );
                    Profile::Balanced.policy()
                }
            },
            None => Profile::Balanced.policy(),
        };
        let base = DefaultPolicy {
            quiet_secs: self.prompts.quiet_secs(),
            ..base
        };
        Config {
            default_policy: self.default_policy.resolve(base),
            profile: self.profile,
            nfqueue: self.nfqueue,
            storage: self.storage,
            pause: self.pause,
            events: self.events,
            ipc: self.ipc,
            provenance: self.provenance,
            ebpf: self.ebpf,
            dns: self.dns,
        }
    }
}

impl Config {
    /// Loads the config file, or the built-in defaults when it is absent.
    /// The startup path.
    ///
    /// Also publishes the process-wide switches that are not carried by a
    /// value anyone threads through the call graph - currently just
    /// `[provenance] enabled`, consumed deep inside process resolution.
    /// Doing it here rather than in `main` is what makes those switches
    /// hot-reload: SIGHUP loads the file through [`Config::load`] (see
    /// `reload_policy` in `maintenance.rs`), which applies them the same way.
    pub fn load_or_default(path: &Path) -> anyhow::Result<Self> {
        Self::read(path, true)
    }

    /// Loads the config file; a missing file is an error. The SIGHUP path:
    /// a file moved aside, or replaced by unlink-then-write with the signal
    /// in the gap, must keep the running policy rather than reset it to the
    /// built-in defaults.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        Self::read(path, false)
    }

    fn read(path: &Path, missing_is_default: bool) -> anyhow::Result<Self> {
        let cfg = match std::fs::read_to_string(path) {
            Ok(txt) => {
                Self::from_toml_str(&txt).with_context(|| format!("parsing {}", path.display()))?
            }
            Err(e) if missing_is_default && e.kind() == std::io::ErrorKind::NotFound => {
                Self::default()
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        cfg.apply_runtime_switches();
        Ok(cfg)
    }

    /// Pushes config values that live in process-wide state into it. Kept
    /// separate from parsing so `from_toml_str` stays a pure function.
    pub fn apply_runtime_switches(&self) {
        crate::provenance::set_enabled(self.provenance.enabled);
    }

    /// Parses and resolves a TOML document (see the module docs for the
    /// profile / `[default_policy]` precedence rules).
    pub fn from_toml_str(txt: &str) -> anyhow::Result<Self> {
        let raw: ConfigToml = toml::from_str(txt)?;
        anyhow::ensure!(
            !raw.nfqueue.fail_open,
            "[nfqueue] fail_open = true bypasses mandatory verdict auditing and is unsupported"
        );
        Ok(raw.resolve())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_overflow_cannot_bypass_the_verdict_audit_gate() {
        assert!(Config::from_toml_str("[nfqueue]\nfail_open = true\n").is_err());
        assert!(
            !Config::from_toml_str("[nfqueue]\nfail_open = false\n")
                .unwrap()
                .nfqueue
                .fail_open
        );
    }

    #[test]
    fn empty_file_yields_balanced_defaults() {
        let cfg = Config::from_toml_str("").unwrap();
        // Neither half of "we could not ask" may grant access: not a prompt
        // that expired, and not the absence of anyone to prompt. A shipped
        // default that allows is the whole product handed away on any host
        // without a graphical session.
        assert_eq!(cfg.default_policy.no_ui_action, Action::Deny);
        assert_eq!(cfg.default_policy.timeout_action, Action::Deny);
        assert_eq!(cfg.default_policy.prompt_timeout_secs, 30);
        assert_eq!(cfg.nfqueue.queue_num, 0);
        assert_eq!(cfg.nfqueue.queue_max_len, 4096);
        assert!(!cfg.nfqueue.fail_open);
        assert_eq!(cfg.pause.default_secs, 600);
        assert_eq!(cfg.events.max_rows, 100_000);
        assert_eq!(cfg.ipc.group, "colony-firewall");
        assert!(cfg.ipc.require_group);
        assert!(cfg.provenance.enabled);
        assert_eq!(cfg.ebpf.enabled, EbpfMode::Auto);
        assert_eq!(cfg.ebpf.object_path, None);
        assert_eq!(
            cfg.storage.path,
            PathBuf::from("/var/lib/colony-firewall/rules.db")
        );
    }

    /// The tri-state, including the compatibility the booleans still have.
    /// `Allow` is refused as a *value* but must not be refused as a *config*.
    /// Aborting startup would leave the fail-closed ruleset with nothing
    /// answering the queue - a machine with no network - so the daemon warns
    /// and uses Deny instead.
    #[test]
    fn inbound_action_allow_is_coerced_to_deny_without_failing_the_parse() {
        let cfg = Config::from_toml_str("[default_policy]\ninbound_action = \"Allow\"\n")
            .expect("a bad inbound_action must not abort startup");
        assert_eq!(cfg.default_policy.inbound_action, Action::Deny);
    }

    #[test]
    fn inbound_action_deny_and_reject_are_both_honoured() {
        let action = |v: &str| {
            Config::from_toml_str(&format!("[default_policy]\ninbound_action = \"{v}\"\n"))
                .unwrap()
                .default_policy
                .inbound_action
        };
        assert_eq!(action("Deny"), Action::Deny);
        assert_eq!(action("Reject"), Action::Reject);
    }

    /// No profile may ship an inbound default that admits traffic - the whole
    /// premise is that nothing enters unless a rule says so.
    #[test]
    fn no_profile_allows_inbound_by_default() {
        for p in [Profile::Relaxed, Profile::Balanced, Profile::Strict] {
            assert_ne!(
                p.policy().inbound_action,
                Action::Allow,
                "{p:?} would admit unauthorised inbound traffic"
            );
        }
    }

    #[test]
    fn ebpf_enabled_is_a_tri_state_defaulting_to_auto() {
        let mode = |toml: &str| Config::from_toml_str(toml).unwrap().ebpf.enabled;

        assert_eq!(mode(""), EbpfMode::Auto, "absent means auto");
        assert_eq!(
            mode("[ebpf]\n"),
            EbpfMode::Auto,
            "an empty section keeps the default"
        );
        assert_eq!(
            mode(
                r#"[ebpf]
enabled = "auto""#
            ),
            EbpfMode::Auto
        );

        // Existing configs keep working byte-for-byte. `true` means "I asked
        // for this", which is louder than auto, not merely equal to it.
        assert_eq!(mode("[ebpf]\nenabled = true\n"), EbpfMode::On);
        assert_eq!(mode("[ebpf]\nenabled = false\n"), EbpfMode::Off);
        assert_eq!(
            mode(
                r#"[ebpf]
enabled = "on""#
            ),
            EbpfMode::On
        );
        assert_eq!(
            mode(
                r#"[ebpf]
enabled = "off""#
            ),
            EbpfMode::Off
        );
        // Case and stray whitespace are a typo, not a different intent.
        assert_eq!(
            mode(
                r#"[ebpf]
enabled = " Auto ""#
            ),
            EbpfMode::Auto
        );

        let cfg = Config::from_toml_str(
            r#"
            [ebpf]
            enabled = true
            object_path = "/opt/cfc/cfc-ebpf.o"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.ebpf.enabled, EbpfMode::On);
        assert_eq!(
            cfg.ebpf.object_path,
            Some(PathBuf::from("/opt/cfc/cfc-ebpf.o"))
        );
    }

    /// A typo must not be able to take the machine's network away.
    ///
    /// A config parse error propagates out of `Config::load` and the daemon
    /// exits *before* `READY=1`. `packaging/systemd/nftables-snippet.conf` ends with
    /// `ct state new queue num 0` with **no** `bypass` (only the two loopback
    /// rules above it have one), so a loaded table with no daemon behind it drops
    /// every new non-loopback outbound connection. Refusing to
    /// start over a misspelled enrichment-layer switch would turn a one-letter
    /// mistake into an outage, so an unknown value warns and falls back -
    /// exactly as `profile` already does.
    #[test]
    fn an_unrecognised_ebpf_mode_falls_back_instead_of_failing_to_start() {
        let cfg = Config::from_toml_str("[ebpf]\nenabled = \"maybe\"\n")
            .expect("an unknown value must parse, not abort startup");
        assert_eq!(cfg.ebpf.enabled, EbpfMode::Auto);

        // Same for a value of an entirely wrong shape.
        let cfg = Config::from_toml_str("[ebpf]\nenabled = \"\"\n")
            .expect("an empty value must parse too");
        assert_eq!(cfg.ebpf.enabled, EbpfMode::Auto);
    }

    /// The removed Fast Allow keys are still read, so the daemon can warn
    /// that they do nothing.
    #[test]
    fn the_legacy_fast_allow_keys_still_parse() {
        let cfg =
            Config::from_toml_str("[ebpf]\nfast_allow = true\nfast_allow_mark = 0x00033331\n")
                .expect("legacy keys must not abort startup");
        assert!(cfg.ebpf.fast_allow);
        assert_eq!(cfg.ebpf.fast_allow_mark, Some(0x0003_3331));
    }

    #[test]
    fn ebpf_mode_helpers_match_their_names() {
        assert!(EbpfMode::Auto.wants_load());
        assert!(EbpfMode::On.wants_load());
        assert!(!EbpfMode::Off.wants_load());
    }

    #[test]
    fn provenance_is_on_by_default_and_can_be_switched_off() {
        assert!(Config::from_toml_str("").unwrap().provenance.enabled);
        assert!(
            Config::from_toml_str("[provenance]\n")
                .unwrap()
                .provenance
                .enabled,
            "an empty section keeps the default"
        );
        assert!(
            !Config::from_toml_str("[provenance]\nenabled = false\n")
                .unwrap()
                .provenance
                .enabled
        );
    }

    #[test]
    fn quiet_secs_defaults_to_ten_minutes_and_is_capped_at_a_day() {
        let quiet = |text: &str| {
            Config::from_toml_str(text)
                .unwrap()
                .default_policy
                .quiet_secs
        };
        assert_eq!(quiet(""), 600);
        assert_eq!(quiet("profile = \"strict\"\n[prompts]\n"), 600);
        assert_eq!(quiet("[prompts]\nquiet_secs = 0\n"), 0);
        assert_eq!(quiet("[prompts]\nquiet_secs = 90\n"), 90);
        assert_eq!(quiet("[prompts]\nquiet_secs = 9999999999\n"), 86_400);
    }

    #[test]
    fn missing_file_yields_defaults() {
        // Loading applies the defaults' provenance switch process-wide.
        let _switch = crate::provenance::enabled_test_lock();
        let cfg = Config::load_or_default(Path::new("/nonexistent/cfc/daemon.toml")).unwrap();
        assert_eq!(cfg.default_policy.prompt_timeout_secs, 30);
        assert_eq!(cfg.pause.default_secs, 600);
    }

    #[test]
    fn a_reload_of_a_missing_file_is_an_error_not_the_defaults() {
        let error = Config::load(Path::new("/nonexistent/cfc/daemon.toml")).unwrap_err();
        assert!(format!("{error:#}").contains("reading"), "{error:#}");
    }

    #[test]
    fn actions_read_in_any_case_and_an_unknown_word_reads_as_deny() {
        let policy = |toml: &str| Config::from_toml_str(toml).unwrap().default_policy;
        let p = policy(
            "[default_policy]\nno_ui_action = \"allow\"\ntimeout_action = \"REJECT\"\n\
             inbound_action = \" reject \"\n",
        );
        assert_eq!(p.no_ui_action, Action::Allow);
        assert_eq!(p.timeout_action, Action::Reject);
        assert_eq!(p.inbound_action, Action::Reject);
        let p = policy("profile = \"relaxed\"\n[default_policy]\nno_ui_action = \"permit\"\n");
        assert_eq!(p.no_ui_action, Action::Deny, "fail closed, keep running");
        assert_eq!(p.timeout_action, Action::Deny, "the profile still applies");
        // Still refused: a value of the wrong type.
        assert!(Config::from_toml_str("[default_policy]\nno_ui_action = 1\n").is_err());
    }

    #[test]
    fn profile_only_applies_profile_policy() {
        let cfg = Config::from_toml_str(r#"profile = "strict""#).unwrap();
        assert_eq!(cfg.default_policy.no_ui_action, Action::Deny);
        assert_eq!(cfg.default_policy.timeout_action, Action::Deny);
        assert_eq!(cfg.default_policy.prompt_timeout_secs, 15);
        assert_eq!(cfg.profile.as_deref(), Some("strict"));
    }

    #[test]
    fn profile_plus_partial_override_mixes_per_field() {
        let cfg = Config::from_toml_str(
            r#"
            profile = "strict"

            [default_policy]
            prompt_timeout_secs = 30
            "#,
        )
        .unwrap();
        // Explicit field wins; absent fields come from the profile.
        assert_eq!(cfg.default_policy.prompt_timeout_secs, 30);
        assert_eq!(cfg.default_policy.no_ui_action, Action::Deny);
        assert_eq!(cfg.default_policy.timeout_action, Action::Deny);
    }

    #[test]
    fn explicit_block_without_profile_uses_explicit_values() {
        let cfg = Config::from_toml_str(
            r#"
            [default_policy]
            no_ui_action = "Deny"
            timeout_action = "Reject"
            prompt_timeout_secs = 42
            "#,
        )
        .unwrap();
        assert_eq!(cfg.default_policy.no_ui_action, Action::Deny);
        assert_eq!(cfg.default_policy.timeout_action, Action::Reject);
        assert_eq!(cfg.default_policy.prompt_timeout_secs, 42);
    }

    #[test]
    fn explicit_balanced_values_beat_strict_profile() {
        // The old heuristic couldn't tell "explicitly written balanced
        // values" from "absent" and silently applied the strict profile.
        // Explicit fields must win.
        let cfg = Config::from_toml_str(
            r#"
            profile = "strict"

            [default_policy]
            no_ui_action = "Allow"
            timeout_action = "Allow"
            prompt_timeout_secs = 15
            "#,
        )
        .unwrap();
        assert_eq!(cfg.default_policy.no_ui_action, Action::Allow);
        assert_eq!(cfg.default_policy.timeout_action, Action::Allow);
        assert_eq!(cfg.default_policy.prompt_timeout_secs, 15);
    }

    /// The invariant the whole product rests on, asserted over every profile
    /// rather than over the one that happens to be the default.
    ///
    /// A profile decides how *long* to wait for an answer. It must never
    /// decide to permit a connection on its own: only a stored rule or a
    /// person answering a prompt may do that. An explicit
    /// `[default_policy] no_ui_action = "Allow"` in an operator's config is a
    /// different matter and is still honoured - see
    /// `explicit_balanced_values_beat_strict_profile`.
    #[test]
    fn no_profile_ever_permits_by_itself() {
        for profile in [Profile::Relaxed, Profile::Balanced, Profile::Strict] {
            let p = profile.policy();
            assert_ne!(
                p.no_ui_action,
                Action::Allow,
                "{profile:?} would allow when no client is connected -- on a \
                 headless or SSH-only host that is the permanent state, not a \
                 boot-time window, so this is 'no outbound firewall at all'"
            );
            assert_ne!(
                p.timeout_action,
                Action::Allow,
                "{profile:?} would allow an unanswered prompt, making 'connect \
                 while nobody is at the keyboard' a winning move"
            );
        }
    }

    #[test]
    fn unrecognized_profile_falls_back_to_balanced_base() {
        let cfg = Config::from_toml_str(r#"profile = "paranoid""#).unwrap();
        assert_eq!(cfg.default_policy.no_ui_action, Action::Deny);
        assert_eq!(cfg.default_policy.prompt_timeout_secs, 30);
    }

    #[test]
    fn new_sections_parse_and_default() {
        let cfg = Config::from_toml_str(
            r#"
            [nfqueue]
            queue_num = 3
            queue_max_len = 8192
            fail_open = false

            [pause]
            default_secs = 120

            [events]
            max_rows = 5000

            [ipc]
            group = "wheel"
            require_group = false
            "#,
        )
        .unwrap();
        assert_eq!(cfg.nfqueue.queue_num, 3);
        assert_eq!(cfg.nfqueue.queue_max_len, 8192);
        assert!(!cfg.nfqueue.fail_open);
        assert_eq!(cfg.pause.default_secs, 120);
        assert_eq!(cfg.events.max_rows, 5000);
        assert_eq!(cfg.ipc.group, "wheel");
        assert!(!cfg.ipc.require_group);

        assert_eq!(
            cfg.ipc.official_clients,
            IpcConfig::default().official_clients,
            "official_clients keeps its packaged default"
        );

        // A partial [ipc] section keeps per-field defaults.
        let cfg = Config::from_toml_str("[ipc]\ngroup = \"wheel\"\n").unwrap();
        assert_eq!(cfg.ipc.group, "wheel");
        assert!(cfg.ipc.require_group);

        // Partial sections keep per-field defaults.
        let cfg = Config::from_toml_str("[nfqueue]\nqueue_num = 7\n").unwrap();
        assert_eq!(cfg.nfqueue.queue_num, 7);
        assert_eq!(cfg.nfqueue.queue_max_len, 4096);
        assert!(!cfg.nfqueue.fail_open);
    }

    #[test]
    fn official_clients_default_to_the_installed_app_and_tray() {
        assert_eq!(
            IpcConfig::default().official_clients,
            [
                std::path::PathBuf::from("/usr/bin/colony-firewall"),
                std::path::PathBuf::from("/usr/bin/colony-firewall-tray")
            ]
        );
        let cfg = Config::from_toml_str(
            "[ipc]\nofficial_clients = [\"bin/gui\", \"/nonexistent/cfc-gui\", \"/tmp\"]\n",
        )
        .unwrap();
        let warnings = cfg.ipc.official_client_warnings();
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(warnings[0].contains("bin/gui is not an absolute path"));
        assert!(warnings[1].contains("does not exist"));
        assert!(warnings[2].contains("root-owned"));
        assert!(warnings.iter().all(|w| w.ends_with("will be read-only")));
    }

    #[test]
    fn sample_config_file_parses() {
        // Permanently parse-checks the shipped sample.
        let sample = include_str!("../../../packaging/systemd/daemon.toml.sample");
        let cfg = Config::from_toml_str(sample).unwrap();
        assert_eq!(cfg.profile.as_deref(), Some("balanced"));
        assert_eq!(cfg.default_policy.prompt_timeout_secs, 30);
        assert_eq!(cfg.default_policy.quiet_secs, DEFAULT_QUIET_SECS);
        assert_eq!(cfg.nfqueue.queue_num, 0);
        assert_eq!(cfg.nfqueue.queue_max_len, 4096);
        assert!(!cfg.nfqueue.fail_open);
        assert_eq!(cfg.pause.default_secs, 600);
        assert_eq!(cfg.events.max_rows, 100_000);
        assert_eq!(cfg.ipc.group, "colony-firewall");
        assert!(cfg.ipc.require_group);
        assert!(cfg.provenance.enabled);
        assert_eq!(
            cfg.ebpf.enabled,
            EbpfMode::Auto,
            "the sample must leave the [ebpf] block commented out, so a shipped \
             config resolves to the automatic default"
        );
        assert!(
            !cfg.ebpf.fast_allow && cfg.ebpf.fast_allow_mark.is_none(),
            "a shipped config must not set the legacy Fast Allow keys"
        );
        assert_eq!(
            cfg.storage.path,
            PathBuf::from("/var/lib/colony-firewall/rules.db")
        );
    }

    #[test]
    fn loading_publishes_the_provenance_switch() {
        // The sample documents [provenance] as reloading on SIGHUP, which
        // is only true because Config::load (the function SIGHUP re-enters
        // via reload_policy) re-applies it every time. load_or_default, the
        // startup path, does the same. Assert the wiring rather than
        // trusting the comment.
        let _switch = crate::provenance::enabled_test_lock();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.toml");

        std::fs::write(&path, "[provenance]\nenabled = false\n").unwrap();
        Config::load_or_default(&path).unwrap();
        assert!(!crate::provenance::enabled());

        std::fs::write(&path, "[provenance]\nenabled = true\n").unwrap();
        Config::load(&path).unwrap();
        assert!(crate::provenance::enabled());
    }
}
