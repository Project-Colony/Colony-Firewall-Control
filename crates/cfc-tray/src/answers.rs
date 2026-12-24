//! The tray's bubbles, shown through the notification server and answered
//! only by it.
//!
//! `ActionInvoked` is a signal, and any program on the session bus may emit
//! one with any notification id, broadcast or sent straight to the tray.
//! notify-rust's `wait_for_action` matched it with no sender, so a program
//! could press "Always allow app" on its own prompt through the tray, which
//! the daemon trusts. Here the server's unique name is looked up once (a
//! method reply, which no other client can forge), the bus is asked for
//! that sender's signals only, and every message's sender is checked again,
//! since a signal addressed to the tray reaches it whatever it subscribed to.
//!
//! The bubble itself is sent to that unique name from the connection that
//! subscribed. dunst and GNOME Shell send `ActionInvoked` and
//! `NotificationClosed` only to the client that called `Notify`, so a bubble
//! shown from any other connection never hears back.
//!
//! The sender check does not say whose bubble was clicked. The spec lets any
//! client pass the tray's id as `replaces_id` and put its own buttons under
//! the tray's text. Servers that send the click only to the client that
//! called `Notify` last (dunst, GNOME Shell) then send it to that client, not
//! to the tray. Servers that broadcast it (mako) let the relabelled click
//! reach the tray, so [`Answer::addressed`] tells the two apart.
//!
//! The server itself is still trusted: a same-user program that replaces it
//! answers for the user (see docs/guide/hardening.md).

use crate::model::KEY_CLOSED;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::OnceLock;
use tokio_stream::StreamExt as _;
use zbus::message::Type;
use zbus::names::{OwnedUniqueName, UniqueName};
use zbus::{Message, MessageStream};
use zbus::{Structure, Variant};

const SERVER: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";

/// One bubble, as `Notify` takes it. [`Answers::show`] adds the tray's app
/// name and icon, and the image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bubble {
    /// The server id of the bubble this one replaces, 0 for a new one. A
    /// replacement asks the server not to play its sound again.
    pub replaces_id: u32,
    pub summary: String,
    pub body: String,
    /// `(key, label)` pairs, in button order.
    pub actions: Vec<(&'static str, &'static str)>,
    /// The spec's `expire_timeout`, in milliseconds.
    pub timeout_ms: i32,
}

/// What the server said about one bubble.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The action key, or [`KEY_CLOSED`].
    pub key: String,
    /// The server sent it to this connection only. A broadcast answer may
    /// come from a relabelled copy of the bubble (see the module docs).
    pub addressed: bool,
}

impl Answer {
    /// The answer that ends a wait with no word from the server.
    pub fn closed() -> Self {
        Self {
            key: KEY_CLOSED.to_string(),
            addressed: false,
        }
    }
}

/// Signals of the notification server that owned its name at subscription.
pub struct Answers {
    conn: zbus::Connection,
    owner: OwnedUniqueName,
    stream: MessageStream,
    /// Signals read while a call waited for its reply, for [`Self::next_for`].
    early: VecDeque<Message>,
    /// The icon of the program the bubble is about, a `file:` URI. Shown in
    /// place of the shield image; the shield stays the bubble's app icon.
    pub program_icon: Option<String>,
}

impl Answers {
    /// Subscribes on `conn`. Call it before showing the bubble, so a click
    /// that comes before the wait starts is queued, not lost.
    pub async fn subscribe(conn: &zbus::Connection) -> zbus::Result<Self> {
        let owner = zbus::fdo::DBusProxy::new(conn)
            .await?
            .get_name_owner(SERVER.try_into()?)
            .await?;
        let rule = zbus::MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(owner.as_ref())
            .path(PATH)
            .interface(SERVER)
            .build()?;
        let stream = MessageStream::for_match_rule(rule, conn, None).await?;
        Ok(Self {
            conn: conn.clone(),
            owner,
            stream,
            early: VecDeque::new(),
            program_icon: None,
        })
    }

    /// Shows `bubble` and returns the server's id for it. Sent to the server
    /// this subscription listens to, from the connection it listens on (see
    /// the module docs).
    pub async fn show(&mut self, bubble: &Bubble) -> zbus::Result<u32> {
        let actions: Vec<&str> = bubble
            .actions
            .iter()
            .flat_map(|&(key, label)| [key, label])
            .collect();
        // One or the other: servers prefer `image-data` when both are there.
        let mut hints = HashMap::from([match &self.program_icon {
            Some(uri) => ("image-path", Variant::from(uri.clone())),
            None => ("image-data", image_data()),
        }]);
        if bubble.replaces_id != 0 {
            // Servers without sounds ignore it.
            hints.insert("suppress-sound", Variant::from(true));
        }
        let (conn, owner) = (self.conn.clone(), self.owner.clone());
        let call = async move {
            conn.call_method(
                Some(owner.as_ref()),
                PATH,
                Some(SERVER),
                "Notify",
                &(
                    crate::notify::APP_NAME,
                    bubble.replaces_id,
                    crate::notify::NOTIFY_ICON,
                    &bubble.summary,
                    &bubble.body,
                    actions,
                    hints,
                    bubble.timeout_ms,
                ),
            )
            .await
        };
        self.until_reply(call).await?.body().deserialize()
    }

    /// Closes bubble `id`; the server then reports it closed.
    pub async fn close(&mut self, id: u32) -> zbus::Result<()> {
        let (conn, owner) = (self.conn.clone(), self.owner.clone());
        let call = async move {
            conn.call_method(
                Some(owner.as_ref()),
                PATH,
                Some(SERVER),
                "CloseNotification",
                &(id,),
            )
            .await
        };
        self.until_reply(call).await?;
        Ok(())
    }

    /// Awaits `call` while still reading this subscription: zbus stops
    /// reading the whole connection, replies included, while a stream holds
    /// 64 unread messages, and other notifications' signals can fill it
    /// before the reply comes. Every signal read here is kept, in order, for
    /// [`Self::next_for`]: one that follows the reply can still be read here
    /// first, and it may be the answer to the bubble the call created.
    async fn until_reply<T>(
        &mut self,
        call: impl Future<Output = zbus::Result<T>>,
    ) -> zbus::Result<T> {
        tokio::pin!(call);
        loop {
            tokio::select! {
                biased;
                reply = &mut call => return reply,
                Some(message) = self.stream.next() => {
                    if let Ok(message) = message {
                        self.early.push_back(message);
                    }
                }
            }
        }
    }

    /// The action picked on notification `id`, or [`KEY_CLOSED`] once it
    /// closed. `None` when the bus connection ended first.
    pub async fn next_for(&mut self, id: u32) -> Option<Answer> {
        while let Some(message) = self.early.pop_front() {
            if let Some(answer) = self.read(&message, id) {
                return Some(answer);
            }
        }
        while let Some(message) = self.stream.next().await {
            let Ok(message) = message else { continue };
            if let Some(answer) = self.read(&message, id) {
                return Some(answer);
            }
        }
        None
    }

    fn read(&self, message: &Message, id: u32) -> Option<Answer> {
        let key = answer(message, &self.owner, id)?;
        let us = self.conn.unique_name().map(|n| n.as_str());
        let addressed = message
            .header()
            .destination()
            .is_some_and(|to| Some(to.as_str()) == us);
        Some(Answer { key, addressed })
    }
}

/// The embedded shield as the `image-data` hint: width, height, rowstride,
/// alpha, bits per sample, channels, then the RGBA bytes. "image-data" is
/// the key since version 1.2 of the notification spec.
fn image_data() -> Variant<'static> {
    static RGBA: OnceLock<(i32, i32, Vec<u8>)> = OnceLock::new();
    let (width, height, rgba) = RGBA.get_or_init(crate::icon::notification_rgba);
    Variant::from(Structure::from((
        *width,
        *height,
        width * 4,
        true,
        8i32,
        4i32,
        rgba.clone(),
    )))
}

/// What `message` says about notification `id`, if it comes from `owner`.
fn answer(message: &Message, owner: &UniqueName<'_>, id: u32) -> Option<String> {
    let header = message.header();
    if header.message_type() != Type::Signal || header.sender() != Some(owner) {
        return None;
    }
    match header.member()?.as_str() {
        "ActionInvoked" => {
            let (nid, key): (u32, String) = message.body().deserialize().ok()?;
            (nid == id).then_some(key)
        }
        "NotificationClosed" => {
            let (nid, _reason): (u32, u32) = message.body().deserialize().ok()?;
            (nid == id).then(|| KEY_CLOSED.to_string())
        }
        _ => None,
    }
}

/// A private session bus and a fake notification server, for the tests here
/// and in [`crate::notify`].
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::io::BufRead as _;
    use std::process::{Child, Command, Stdio};
    use tokio::sync::mpsc;
    use zbus::connection::Builder;
    use zbus::names::BusName;
    use zbus::OwnedVariant;

    /// A private session bus, killed on drop.
    pub(crate) struct Bus {
        child: Child,
        pub(crate) address: String,
        _dir: tempfile::TempDir,
    }

    impl Drop for Bus {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// The session config, minus its service directories: a call to a name
    /// nobody owns must fail here, not start the host's own notification
    /// daemon on the test bus.
    const CONFIG: &str = r#"<!DOCTYPE busconfig PUBLIC
 "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path=@SOCKET@</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
  @EXTRA@
</busconfig>
"#;

    pub(crate) fn private_bus() -> Option<Bus> {
        private_bus_with("")
    }

    /// A private bus with `extra` added to its config, such as a
    /// `<servicedir>`.
    pub(crate) fn private_bus_with(extra: &str) -> Option<Bus> {
        let dir = tempfile::tempdir().ok()?;
        let config = dir.path().join("bus.conf");
        let socket = dir.path().join("bus");
        let config_text = CONFIG
            .replace("@SOCKET@", socket.to_str()?)
            .replace("@EXTRA@", extra);
        std::fs::write(&config, config_text).ok()?;
        let mut child = Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .arg("--nofork")
            .arg("--print-address=1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut address = String::new();
        std::io::BufReader::new(child.stdout.take()?)
            .read_line(&mut address)
            .ok()?;
        let address = address.trim().to_string();
        let bus = Bus {
            child,
            address,
            _dir: dir,
        };
        (!bus.address.is_empty()).then_some(bus)
    }

    pub(crate) async fn connect(bus: &Bus) -> zbus::Connection {
        Builder::address(bus.address.as_str())
            .build()
            .await
            .unwrap()
    }

    /// The body of a `Notify` call.
    pub(crate) type NotifyArgs = (
        String,
        u32,
        String,
        String,
        String,
        Vec<String>,
        HashMap<String, OwnedVariant>,
        i32,
    );

    /// A notification server that numbers bubbles from 1 and reports every
    /// method call it gets. Like dunst, it sends `ActionInvoked` and
    /// `NotificationClosed` only to the client that called `Notify` for that
    /// bubble. `click` is the key it sends right after showing a bubble.
    pub(crate) async fn fake_server(
        bus: &Bus,
        click: Option<&'static str>,
    ) -> (zbus::Connection, mpsc::UnboundedReceiver<Message>) {
        let server = Builder::address(bus.address.as_str())
            .name(SERVER)
            .build()
            .await
            .unwrap();
        let (calls_tx, calls) = mpsc::unbounded_channel();
        let mut stream = MessageStream::from(&server);
        let conn = server.clone();
        tokio::spawn(async move {
            let mut callers: HashMap<u32, BusName<'static>> = HashMap::new();
            let mut last = 0;
            while let Some(Ok(call)) = stream.next().await {
                let header = call.header();
                if header.message_type() != Type::MethodCall {
                    continue;
                }
                match header.member().map(|m| m.as_str()) {
                    Some("Notify") => {
                        let args: NotifyArgs = call.body().deserialize().unwrap();
                        let id = if args.1 != 0 {
                            args.1
                        } else {
                            last += 1;
                            last
                        };
                        let caller = BusName::from(header.sender().unwrap().to_owned());
                        callers.insert(id, caller.clone());
                        conn.reply(&header, &(id,)).await.unwrap();
                        if let Some(key) = click {
                            conn.emit_signal(
                                Some(caller),
                                PATH,
                                SERVER,
                                "ActionInvoked",
                                &(id, key),
                            )
                            .await
                            .unwrap();
                        }
                    }
                    Some("CloseNotification") => {
                        let id: u32 = call.body().deserialize().unwrap();
                        conn.reply(&header, &()).await.unwrap();
                        let to = callers.get(&id).cloned();
                        conn.emit_signal(to, PATH, SERVER, "NotificationClosed", &(id, 3u32))
                            .await
                            .unwrap();
                    }
                    Some("GetCapabilities") => conn
                        .reply(&header, &(vec!["actions", "body"],))
                        .await
                        .unwrap(),
                    _ => {}
                }
                let _ = calls_tx.send(call);
            }
        });
        (server, calls)
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use zbus::connection::Builder;
    use zbus::names::BusName;

    async fn emit(
        from: &zbus::Connection,
        to: Option<BusName<'_>>,
        member: &str,
        body: &(u32, &str),
    ) {
        from.emit_signal(to, PATH, SERVER, member, body)
            .await
            .unwrap();
    }

    fn prompt_bubble() -> Bubble {
        Bubble {
            replaces_id: 0,
            summary: "curl wants to connect".into(),
            body: "example.com:443 (tcp)".into(),
            actions: vec![("allow-once", "Allow once"), ("default", "Details")],
            timeout_ms: 30_000,
        }
    }

    /// dunst sends the click only to the connection that called `Notify`.
    /// The tray used to show the bubble from a throwaway connection and
    /// listen on another one, so no button on any bubble did anything.
    #[tokio::test]
    async fn the_click_reaches_the_connection_that_showed_the_bubble() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let (server, mut calls) = fake_server(&bus, Some("deny")).await;
        let tray = connect(&bus).await;
        let elsewhere = connect(&bus).await;
        let mut answers = Answers::subscribe(&tray).await.unwrap();
        let mut overheard = Answers::subscribe(&elsewhere).await.unwrap();

        let id = answers.show(&prompt_bubble()).await.unwrap();
        assert_eq!(
            answers.next_for(id).await,
            Some(Answer {
                key: "deny".into(),
                addressed: true
            })
        );

        // A listener on any other connection gets nothing until a broadcast.
        server
            .emit_signal(
                None::<BusName<'_>>,
                PATH,
                SERVER,
                "NotificationClosed",
                &(id, 2u32),
            )
            .await
            .unwrap();
        assert_eq!(
            overheard.next_for(id).await.map(|a| a.key).as_deref(),
            Some(KEY_CLOSED)
        );

        // The call itself: sent from the listening connection, with the
        // tray's name and icon, the buttons in order and the shield image.
        let call = calls.recv().await.unwrap();
        assert_eq!(
            call.header().sender(),
            tray.unique_name().map(|n| n.inner())
        );
        let (app, replaces, icon, summary, _, actions, hints, timeout): NotifyArgs =
            call.body().deserialize().unwrap();
        assert_eq!(
            (app.as_str(), replaces, icon.as_str()),
            (crate::notify::APP_NAME, 0, crate::notify::NOTIFY_ICON)
        );
        assert_eq!(summary, "curl wants to connect");
        assert_eq!(actions, ["allow-once", "Allow once", "default", "Details"]);
        assert_eq!(timeout, 30_000);
        let image = Structure::try_from(hints["image-data"].try_clone().unwrap()).unwrap();
        let (width, height, rowstride, alpha, bits, channels, data): (
            i32,
            i32,
            i32,
            bool,
            i32,
            i32,
            Vec<u8>,
        ) = image.try_into().unwrap();
        assert_eq!((rowstride, alpha, bits, channels), (width * 4, true, 8, 4));
        assert_eq!(data.len(), (width * height * 4) as usize);
    }

    #[tokio::test]
    async fn a_program_icon_takes_the_place_of_the_image_and_not_of_the_shield() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let (_server, mut calls) = fake_server(&bus, None).await;
        let mut answers = Answers::subscribe(&connect(&bus).await).await.unwrap();
        let uri = "file:///usr/share/icons/hicolor/64x64/apps/firefox.png";
        answers.program_icon = Some(uri.into());
        answers.show(&prompt_bubble()).await.unwrap();
        let args: NotifyArgs = calls.recv().await.unwrap().body().deserialize().unwrap();
        let (icon, hints) = (args.2, args.6);
        assert_eq!(icon, crate::notify::NOTIFY_ICON);
        assert_eq!(<&str>::try_from(&hints["image-path"]), Ok(uri));
        assert!(!hints.contains_key("image-data"), "servers would prefer it");
    }

    #[tokio::test]
    async fn only_the_notification_server_answers() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let server = Builder::address(bus.address.as_str())
            .name(SERVER)
            .build()
            .await
            .unwrap();
        let tray = connect(&bus).await;
        let intruder = connect(&bus).await;
        let mut answers = Answers::subscribe(&tray).await.unwrap();

        // Forged, broadcast and addressed to the tray, with the right id.
        let tray_name = BusName::from(tray.unique_name().unwrap().clone());
        emit(&intruder, None, "ActionInvoked", &(7, "allow")).await;
        emit(
            &intruder,
            Some(tray_name.clone()),
            "ActionInvoked",
            &(7, "allow"),
        )
        .await;
        let closed: (u32, u32) = (7, 2);
        intruder
            .emit_signal(Some(tray_name), PATH, SERVER, "NotificationClosed", &closed)
            .await
            .unwrap();
        // A round trip on the intruder's connection: the bus has routed
        // everything it sent before this reply, so the forgeries come first.
        zbus::fdo::DBusProxy::new(&intruder)
            .await
            .unwrap()
            .get_id()
            .await
            .unwrap();

        // The server: another bubble first, then this one, broadcast and
        // then sent to the tray only.
        emit(&server, None, "ActionInvoked", &(8, "allow")).await;
        emit(&server, None, "ActionInvoked", &(7, "deny")).await;
        let broadcast = answers.next_for(7).await.unwrap();
        assert_eq!(
            (broadcast.key.as_str(), broadcast.addressed),
            ("deny", false)
        );
        emit(
            &server,
            Some(BusName::from(tray.unique_name().unwrap().clone())),
            "ActionInvoked",
            &(7, "allow"),
        )
        .await;
        let addressed = answers.next_for(7).await.unwrap();
        assert_eq!(
            (addressed.key.as_str(), addressed.addressed),
            ("allow", true)
        );

        server
            .emit_signal(
                None::<BusName<'_>>,
                PATH,
                SERVER,
                "NotificationClosed",
                &closed,
            )
            .await
            .unwrap();
        assert_eq!(answers.next_for(7).await, Some(Answer::closed()));
    }

    /// zbus stops reading a connection while one of its streams has 64
    /// unread messages, method replies included. A burst of other
    /// notifications' signals while the tray waits for its Notify reply must
    /// not leave that reply unread.
    #[tokio::test]
    async fn a_burst_of_other_signals_does_not_stall_the_notify_reply() {
        show_after_a_burst(false).await;
    }

    /// The click on the new bubble can be read while the Notify call still
    /// waits (here the server sends it before its reply). It used to be
    /// dropped there, since the bubble had no id yet, and the wait then ran
    /// out.
    #[tokio::test]
    async fn a_click_read_before_the_notify_reply_is_kept() {
        show_after_a_burst(true).await;
    }

    async fn show_after_a_burst(click_before_reply: bool) {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        let server = Builder::address(bus.address.as_str())
            .name(SERVER)
            .build()
            .await
            .unwrap();
        let mut calls = MessageStream::from(&server);
        let conn = server.clone();
        tokio::spawn(async move {
            while let Some(Ok(call)) = calls.next().await {
                let header = call.header();
                if header.member().is_none_or(|m| m != "Notify") {
                    continue;
                }
                for other in 100..300u32 {
                    conn.emit_signal(
                        None::<BusName<'_>>,
                        PATH,
                        SERVER,
                        "NotificationClosed",
                        &(other, 1u32),
                    )
                    .await
                    .unwrap();
                }
                let click = conn.emit_signal(
                    None::<BusName<'_>>,
                    PATH,
                    SERVER,
                    "ActionInvoked",
                    &(7u32, "deny"),
                );
                if click_before_reply {
                    click.await.unwrap();
                    // Time for the tray's wait to read the click.
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    conn.reply(&header, &(7u32,)).await.unwrap();
                } else {
                    conn.reply(&header, &(7u32,)).await.unwrap();
                    click.await.unwrap();
                }
            }
        });
        let tray = connect(&bus).await;
        let mut answers = Answers::subscribe(&tray).await.unwrap();
        let shown = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            answers.show(&prompt_bubble()),
        )
        .await;
        assert_eq!(shown.expect("the reply was never read").unwrap(), 7);
        let click =
            tokio::time::timeout(std::time::Duration::from_secs(5), answers.next_for(7)).await;
        assert_eq!(
            click.expect("the click was lost").map(|a| a.key).as_deref(),
            Some("deny")
        );
    }

    #[tokio::test]
    async fn no_notification_server_is_an_error() {
        let Some(bus) = private_bus() else {
            eprintln!("skipped: dbus-daemon is not available");
            return;
        };
        assert!(Answers::subscribe(&connect(&bus).await).await.is_err());
    }
}
