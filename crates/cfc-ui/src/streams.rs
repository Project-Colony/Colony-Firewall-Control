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
        StreamItem::Connected => Message::PromptStreamConnected,
        StreamItem::Event(ev) => Message::PromptEvent(ev),
        StreamItem::Disconnected(err) => Message::PromptStreamEnded(err.to_string()),
    }
}

/// The resilient streams drive their pump from a `tokio::spawn`, so building
/// one is deferred to the first poll: by then iced is polling us from inside
/// its executor and a runtime is guaranteed to be in context.
fn live_stream(path: PathBuf) -> impl Stream<Item = Message> + Send {
    stream::once(async move {
        cfc_client::stream_resilient::<proto::ConnectionEvent>(path).map(map_live)
    })
    .flatten()
}

/// See [`live_stream`] for why construction is deferred. `updates` keeps a
/// card current and tells when its prompt is over; a daemon that predates it
/// sends each prompt once.
fn prompts_stream(path: PathBuf) -> impl Stream<Item = Message> + Send {
    let options = proto::SubscribeRequest {
        updates: true,
        unattended: false,
        // The cards have the answers for an incoming connection too. A daemon
        // before 0.12 does not know the field, and asks about none.
        inbound: true,
    };
    stream::once(async move {
        cfc_client::stream_resilient_with::<proto::PromptEvent>(path, options).map(map_prompts)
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
            Message::PromptStreamConnected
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

    /// Without `updates` the daemon never says that a prompt is over, and an
    /// answer given by the tray would leave its card up until the deadline.
    /// Without `inbound` nobody is asked about an incoming connection, and with
    /// `unattended` the daemon refuses the subscription.
    #[test]
    fn the_prompt_feed_asks_for_updates_and_incoming_ones_for_a_person() {
        use tokio::io::AsyncReadExt;
        let dir = std::env::temp_dir().join(format!("cfc-ui-feed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cfc.sock");
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            let feed = prompts_stream(path.clone());
            let requested = async {
                let (mut daemon, _) = listener.accept().await.unwrap();
                let mut sent = Vec::new();
                // The gRPC frame of `SubscribeRequest { updates: true, inbound:
                // true }`: not compressed, four bytes long, fields 2 and 4
                // set to 1.
                let asked = [0, 0, 0, 0, 4, 0x10, 1, 0x20, 1];
                while !sent.windows(asked.len()).any(|w| w == asked) {
                    assert_ne!(daemon.read_buf(&mut sent).await.unwrap(), 0, "{sent:?}");
                }
            };
            let limit = std::time::Duration::from_secs(10);
            tokio::select! {
                () = requested => {}
                () = feed.for_each(|_| async {}) => unreachable!("the feed reconnects forever"),
                () = tokio::time::sleep(limit) => panic!("no request asking for updates"),
            }
        });
        std::fs::remove_dir_all(&dir).unwrap();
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
