//! Colony Firewall daemon internals.
//!
//! The daemon ships as the `colony-firewalld` binary (`src/main.rs`). This
//! library target exists so the same internals can be assembled by
//! integration tests (`tests/ipc_integration.rs`) - a real `RuleStore`,
//! `Engine`, `PromptRouter` and `ipc::spawn` on a socket in a temp dir -
//! without root and without binding NFQUEUE. `main.rs` is a thin wrapper
//! that wires these modules together exactly as before.
//!
//! This is **not** a stable public API. The modules are `pub` only so the
//! test harness can build the same graph `main` does; nothing outside this
//! crate (and its tests) should depend on it.

pub mod blocked;
pub mod config;
pub mod confinement;
pub mod convert;
pub mod decision;
pub mod dns;
pub mod ebpf;
pub mod inbound;
pub mod ipc;
pub mod local_net;
pub mod maintenance;
pub mod nfqueue;
pub mod nft;
pub mod official;
pub mod packet;
pub mod polkit;
pub mod process_resolve;
pub mod prompts;
pub mod provenance;
pub mod question;
pub mod quiet;
pub mod reachable;
pub mod receivers;
pub mod reject;
pub mod rule_change;
pub mod sd_notify;
pub mod sock_diag;
pub mod ssh_ports;
pub mod stats;
pub mod storage;
pub mod systemctl;
