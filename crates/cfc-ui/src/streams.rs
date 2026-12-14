//! iced Subscriptions over cfc-client's self-reconnecting gRPC streams.
//!
//! Reconnection itself - connect, subscribe, exponential backoff capped at
//! `cfc_client::RECONNECT_MAX`, and reporting the connection lifecycle -
//! lives in cfc-client so the CLI and the GUI behave identically. All that
//! is left here is mapping [`StreamItem`] onto App [`Message`]s.

use crate::app::Message;
use cfc_client::{proto, StreamItem};
use futures::{stream, Stream, StreamExt};
use iced::Subscription;
use std::path::PathBuf;

/// How this client names itself to the daemon's subscriber bookkeeping.
const CLIENT_ID: &str = "cfc-ui";

/// Both feeds hand iced the same `PathBuf`, and stay two subscriptions:
/// iced identifies one by its builder's type and function pointer as well
/// as by the data.
pub fn live_subscription(path: PathBuf) -> Subscription<Message> {
    Subscription::run_with(path, |path| live_stream(path.clone()))
}

pub fn prompts_subscription(path: PathBuf) -> Subscription<Message> {
    Subscription::run_with(path, |path| prompts_stream(path.clone()))
}

fn map_live(item: StreamItem<proto::ConnectionEvent>) -> Message {
    match item {
        StreamItem::Connected => Message::StreamConnected,
        StreamItem::Event(ev) => Message::LiveEvent(ev),
        StreamItem::Disconnected(err) => Message::LiveStreamEnded(err.to_string()),
    }
}

fn map_prompts(item: StreamItem<proto::PromptEvent>) -> Message {
    match item {
        StreamItem::Connected => Message::StreamConnected,
        StreamItem::Event(ev) => Message::PromptEvent(ev),
        StreamItem::Disconnected(err) => Message::PromptStreamEnded(err.to_string()),
    }
}

/// The resilient streams drive their pump from a `tokio::spawn`, so building
/// one is deferred to the first poll: by then iced is polling us from inside
/// its executor and a runtime is guaranteed to be in context.
fn live_stream(path: PathBuf) -> impl Stream<Item = Message> + Send {
    stream::once(async move {
        cfc_client::stream_connections_resilient(path, CLIENT_ID.to_string()).map(map_live)
    })
    .flatten()
}

/// See [`live_stream`] for why construction is deferred.
fn prompts_stream(path: PathBuf) -> impl Stream<Item = Message> + Send {
    stream::once(async move {
        cfc_client::stream_prompts_resilient(path, CLIENT_ID.to_string()).map(map_prompts)
    })
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfc_client::ClientError;

    #[test]
    fn live_items_map_onto_the_ui_messages() {
        assert!(matches!(
            map_live(StreamItem::Connected),
            Message::StreamConnected
        ));
        assert!(matches!(
            map_live(StreamItem::Event(proto::ConnectionEvent::default())),
            Message::LiveEvent(_)
        ));
        match map_live(StreamItem::Disconnected(ClientError::StreamClosed)) {
            Message::LiveStreamEnded(e) => assert!(e.contains("stream closed"), "{e}"),
            other => panic!("expected LiveStreamEnded, got {other:?}"),
        }
    }

    #[test]
    fn prompt_items_map_onto_the_ui_messages() {
        assert!(matches!(
            map_prompts(StreamItem::Connected),
            Message::StreamConnected
        ));
        assert!(matches!(
            map_prompts(StreamItem::Event(proto::PromptEvent::default())),
            Message::PromptEvent(_)
        ));
        match map_prompts(StreamItem::Disconnected(ClientError::StreamClosed)) {
            Message::PromptStreamEnded(e) => assert!(e.contains("stream closed"), "{e}"),
            other => panic!("expected PromptStreamEnded, got {other:?}"),
        }
    }

    /// iced keeps one stream per identity, so two feeds on one socket must
    /// not hash alike, or one of them would never run.
    #[test]
    fn the_two_feeds_on_one_socket_are_two_subscriptions() {
        use iced::advanced::subscription::{into_recipes, Hasher};
        use std::hash::Hasher as _;
        let identity = |subscription: Subscription<Message>| {
            let recipes = into_recipes(subscription);
            assert_eq!(recipes.len(), 1);
            let mut hasher = Hasher::default();
            recipes[0].hash(&mut hasher);
            hasher.finish()
        };
        let path = PathBuf::from("/run/colony-firewall/cfc.sock");
        assert_ne!(
            identity(live_subscription(path.clone())),
            identity(prompts_subscription(path.clone()))
        );
        assert_eq!(
            identity(live_subscription(path.clone())),
            identity(live_subscription(path))
        );
    }
}
