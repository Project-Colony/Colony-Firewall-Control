//! Colony Firewall Control - gRPC IPC bindings.
//!
//! Generated from `proto/cfc.proto`. Speaks daemon <-> UI/CLI over a Unix
//! domain socket (typically `/run/colony-firewall/cfc.sock`).

// Generated code. Clippy 1.99's double_must_use fires inside the
// #[async_trait] that tonic emits for the server trait; nothing here can
// change that. unknown_lints keeps older clippy versions quiet about the name.
#[allow(unknown_lints, clippy::double_must_use)]
pub mod v1 {
    tonic::include_proto!("cfc.v1");
}

pub use v1::{
    firewall_client::FirewallClient, firewall_server::FirewallServer, Action as ProtoAction,
    ConnectionInfo, Direction as ProtoDirection, Duration as ProtoDuration, ProcessInfo,
    PromptEvent, Protocol as ProtoProtocol, RuleInfo, RuleScope as ProtoRuleScope, VerdictRequest,
    VerdictResponse,
};

/// Default socket path used by the daemon and clients.
pub const DEFAULT_SOCKET_PATH: &str = "/run/colony-firewall/cfc.sock";

/// How the daemon's refusal of a change from a peer that may only read
/// begins. The app shows a lasting read-only notice when a refusal starts
/// with it, so the daemon builds that refusal from this constant.
pub const READ_ONLY_DENIAL: &str = "read-only access";

/// The daemon's refusal of an answer to a prompt it has no delivery record
/// for, usually because another UI answered it first. `cfc prompts` matches
/// it to keep answering later prompts.
pub const PROMPT_NOT_DELIVERED_DENIAL: &str = "this prompt was not delivered to you";

/// How the daemon's error begins when `SetInbound` has switched the filtering
/// off and could not do so for the next boots. The reason follows. The clients
/// match it, because any other error may have left everything filtered.
pub const OFF_UNTIL_BOOT: &str =
    "nothing is filtered now, but incoming connections may be filtered again at the next boot: ";

#[cfg(test)]
mod tests {
    use super::v1;
    use prost::Message as _;

    /// Fields removed from the schema are `reserved`, and a build that still
    /// sends them must decode cleanly: a package upgrade runs old clients
    /// against a new daemon and the other way round.
    #[test]
    fn messages_from_a_build_with_the_removed_fields_still_decode() {
        // Field 1 (`client_id`), string "tray".
        let subscribe = [0x0a, 4, b't', b'r', b'a', b'y'];
        assert_eq!(
            v1::SubscribeRequest::decode(&subscribe[..]).unwrap(),
            v1::SubscribeRequest::default()
        );
        // `accepted` = true, then field 2 (`error`), string "x".
        let verdict = [0x08, 1, 0x12, 1, b'x'];
        assert!(v1::VerdictResponse::decode(&verdict[..]).unwrap().accepted);
        // `id` = "r", then field 2 (`error`), empty.
        let upsert = [0x0a, 1, b'r', 0x12, 0];
        assert_eq!(v1::UpsertRuleResponse::decode(&upsert[..]).unwrap().id, "r");
        // Field 2 (`total_returned`) = 3, no events.
        let events = [0x10, 3];
        assert!(v1::ListEventsResponse::decode(&events[..])
            .unwrap()
            .events
            .is_empty());
    }

    /// A daemon that predates prompt states sends none of the grouping
    /// fields, and its events must read as plain questions.
    #[test]
    fn a_prompt_from_a_daemon_without_states_reads_as_open_and_ungrouped() {
        // Field 1 (`prompt_id`), string "7".
        let event = v1::PromptEvent::decode(&[0x0a, 1, b'7'][..]).unwrap();
        assert_eq!(event.state(), v1::PromptState::Open);
        assert_eq!(event.waiting_connections, 0);
        assert!(!event.cannot_allow_program);
    }
}
