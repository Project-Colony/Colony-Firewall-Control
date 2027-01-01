//! The tray item itself: what the StatusNotifierItem shows and what its
//! menu offers. Clicks only send a [`Cmd`] to the main loop in [`crate::app`].

use ksni::menu::{StandardItem, Submenu};
use ksni::MenuItem;
use std::path::PathBuf;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::app::now_unix_ms;
use crate::i18n::t;
use crate::model::{self, DaemonView, PauseControl};
use crate::theme;

/// What a menu click or a resolved notification asks the main loop to do.
/// Menu callbacks run on the tray service task and notification waits on
/// tasks or threads of their own; neither may touch the client, so they
/// only send.
#[derive(Debug, Clone)]
pub enum Cmd {
    Pause(u32),
    Resume,
    OpenGui,
    /// The GUI, on its tab with the prompts.
    OpenPrompts,
    /// The GUI, on its tab about incoming connections.
    OpenIncoming,
    Quit,
    /// An actionable prompt notification resolved: a button, the body
    /// (the `default` action), or dismissed/expired (`__closed`).
    PromptResult {
        prompt_id: String,
        /// The bubble's [`crate::model::Slot::serial`].
        serial: u64,
        asked: crate::model::Asked,
        answer: crate::answers::Answer,
    },
    /// An actionable prompt notification was shown; `id` is the server id
    /// needed to close it once its prompt is over.
    PromptShown {
        prompt_id: String,
        serial: u64,
        id: u32,
    },
    /// The collapsed overflow notification resolved.
    OverflowResult {
        key: String,
    },
    /// A pause or resume request finished; `Err` is the reason to show.
    PauseDone(Result<(), String>),
    /// A capability probe finished: whether the server renders buttons,
    /// `None` when no server answered.
    Probed(Option<bool>),
}

pub struct TrayApp {
    pub view: DaemonView,
    /// Prompts are asked by the tray, not only in the app.
    pub asks: bool,
    pub tx: mpsc::UnboundedSender<Cmd>,
    pub icons: Vec<ksni::Icon>,
    /// Runtime directory exported as the SNI `IconThemePath`. See [`theme`].
    pub icon_theme_path: Option<PathBuf>,
}

impl TrayApp {
    fn send(&self, cmd: Cmd) {
        // The only way this fails is the main loop being gone, and then
        // the whole process is on its way out anyway.
        let _ = self.tx.send(cmd);
    }
}

impl ksni::Tray for TrayApp {
    fn id(&self) -> String {
        "colony-firewall-tray".into()
    }

    fn title(&self) -> String {
        "Colony Firewall".into()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::SystemServices
    }

    fn status(&self) -> ksni::Status {
        match &self.view {
            DaemonView::Reachable {
                prompts_pending: 1..,
                ..
            } => ksni::Status::NeedsAttention,
            DaemonView::Reachable { .. } => ksni::Status::Active,
            // Muted while there is nothing to report on; hosts may hide
            // or dim a Passive item.
            DaemonView::Connecting | DaemonView::Unreachable { .. } => ksni::Status::Passive,
        }
    }

    fn icon_name(&self) -> String {
        theme::ICON_NAME.into()
    }

    fn icon_theme_path(&self) -> String {
        // For hosts that honour icon_name only and never read the pixmap.
        self.icon_theme_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        // Embedded fallback for hosts/setups without the theme icon.
        self.icons.clone()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            icon_name: theme::ICON_NAME.into(),
            icon_pixmap: Vec::new(),
            title: "Colony Firewall".into(),
            description: model::tooltip_description(&self.view, now_unix_ms()),
        }
    }

    fn activate(&mut self, _x: i32, _y: i32, _xdg_token: Option<String>) {
        self.send(Cmd::OpenGui);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let m = model::menu_model(&self.view, now_unix_ms());

        let mut items: Vec<MenuItem<Self>> = vec![StandardItem {
            label: m.status_line,
            enabled: false,
            ..Default::default()
        }
        .into()];

        for (line, cmd) in [
            (m.prompts_line, Cmd::OpenPrompts),
            (m.blocked_line, Cmd::OpenGui),
        ] {
            items.extend(line.map(|line| {
                StandardItem {
                    label: line,
                    activate: Box::new(move |t: &mut Self, _| t.send(cmd.clone())),
                    ..Default::default()
                }
                .into()
            }));
        }

        for line in m.incoming_lines {
            items.push(
                StandardItem {
                    label: line,
                    activate: Box::new(|t: &mut Self, _| t.send(Cmd::OpenIncoming)),
                    ..Default::default()
                }
                .into(),
            );
        }

        match m.pause {
            Some(PauseControl::Offer) => items.push(
                Submenu {
                    label: t("menu_pause").into(),
                    submenu: model::PAUSE_CHOICES
                        .iter()
                        .map(|&(key, secs)| {
                            StandardItem {
                                label: t(key).into(),
                                activate: Box::new(move |t: &mut Self, _| t.send(Cmd::Pause(secs))),
                                ..Default::default()
                            }
                            .into()
                        })
                        .collect(),
                    ..Default::default()
                }
                .into(),
            ),
            Some(PauseControl::ResumeNow) => items.push(
                StandardItem {
                    label: t("menu_resume_now").into(),
                    activate: Box::new(|t: &mut Self, _| t.send(Cmd::Resume)),
                    ..Default::default()
                }
                .into(),
            ),
            None => {}
        }

        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: t("menu_open").into(),
                activate: Box::new(|t: &mut Self, _| t.send(Cmd::OpenGui)),
                ..Default::default()
            }
            .into(),
        );
        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: t(if self.asks {
                    "menu_quit_asking"
                } else {
                    "menu_quit"
                })
                .into(),
                activate: Box::new(|t: &mut Self, _| t.send(Cmd::Quit)),
                ..Default::default()
            }
            .into(),
        );
        items
    }

    fn tray_available(&self) {
        info!("tray registered with the StatusNotifierWatcher");
    }

    fn tray_unavailable(&self, reason: ksni::Error) -> bool {
        // Keep waiting: at login the tray often starts before the desktop
        // finishes bringing its SNI host up.
        warn!(
            "tray not shown ({reason}) - waiting for the desktop to show it \
             (GNOME needs the AppIndicator extension for SNI trays)"
        );
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{set_locale, Locale};
    use ksni::Tray as _;

    fn app(view: DaemonView) -> TrayApp {
        TrayApp {
            view,
            asks: true,
            tx: mpsc::unbounded_channel().0,
            icons: Vec::new(),
            icon_theme_path: None,
        }
    }

    /// Every label of a menu, submenus included.
    fn labels(items: &[MenuItem<TrayApp>]) -> Vec<String> {
        items
            .iter()
            .flat_map(|item| match item {
                MenuItem::Standard(s) => vec![s.label.clone()],
                MenuItem::Submenu(s) => std::iter::once(s.label.clone())
                    .chain(labels(&s.submenu))
                    .collect(),
                _ => Vec::new(),
            })
            .collect()
    }

    #[test]
    fn the_menu_builds_in_both_locales() {
        let views = [
            DaemonView::Connecting,
            DaemonView::Unreachable { hint: "x".into() },
            DaemonView::Reachable {
                enforcing: true,
                paused: false,
                resume_at_unix_ms: 0,
                prompts_pending: 2,
                blocked_programs: 1,
                quiet_seconds: 600,
                refuses_unasked: true,
                inbound: None,
            },
            DaemonView::Reachable {
                enforcing: true,
                paused: true,
                resume_at_unix_ms: 0,
                prompts_pending: 1,
                blocked_programs: 3,
                quiet_seconds: 600,
                refuses_unasked: true,
                // Two lines: nothing reads the queue, and sshd has no rule.
                inbound: Some(cfc_client::proto::InboundStatus {
                    state: cfc_client::proto::InboundState::DropsAll as i32,
                    ssh_ports_without_rule: vec![2222],
                    ..Default::default()
                }),
            },
        ];
        for view in views {
            set_locale(Locale::En);
            let english = labels(&app(view.clone()).menu());
            set_locale(Locale::Fr);
            let french = labels(&app(view.clone()).menu());
            set_locale(Locale::En);

            assert_eq!(english.len(), french.len(), "{view:?}");
            for label in english.iter().chain(&french) {
                assert!(!label.is_empty(), "{view:?}");
                // A key left untranslated would show as itself, and ksni
                // would also eat its underscores.
                assert!(!label.contains('_'), "{label:?} in {view:?}");
            }
            assert_eq!(english.last().unwrap(), "Quit and stop asking");
            assert_eq!(french.last().unwrap(), "Quitter et ne plus demander");
            assert_ne!(english[0], french[0], "the status line follows the locale");
            assert_eq!(
                english.iter().any(|l| l.contains("blocked without a rule")),
                matches!(view, DaemonView::Reachable { .. }),
                "{english:?}"
            );
        }
    }

    /// With prompts in the app only, quitting the tray changes nothing.
    #[test]
    fn quitting_says_that_nobody_is_asked_any_more() {
        use cfc_client::proto::{Action, StatusResponse};
        let view = |enforcing, no_ui_action| {
            DaemonView::from(StatusResponse {
                enforcing,
                no_ui_action: no_ui_action as i32,
                ..Default::default()
            })
        };
        let filters = view(true, Action::Deny);
        let said = model::quit_body(&filters, true).unwrap();
        assert!(said.contains("a program without a rule is blocked"));
        assert_eq!(model::quit_body(&filters, false), None);
        assert_eq!(model::quit_body(&view(false, Action::Deny), true), None);
        assert_eq!(model::quit_body(&view(true, Action::Allow), true), None);
        assert_eq!(model::quit_body(&DaemonView::Connecting, true), None);
        let tray = TrayApp {
            asks: false,
            ..app(filters)
        };
        assert_eq!(labels(&tray.menu()).last().unwrap(), "Quit tray");
    }

    /// The switch needs room for what would be lost, and any program of the
    /// user can click here.
    #[test]
    fn a_line_about_incoming_connections_opens_their_tab_and_nothing_switches() {
        let (tx, mut clicks) = mpsc::unbounded_channel();
        let mut tray = TrayApp {
            tx,
            ..app(DaemonView::Reachable {
                enforcing: true,
                paused: false,
                resume_at_unix_ms: 0,
                prompts_pending: 0,
                blocked_programs: 0,
                quiet_seconds: 0,
                refuses_unasked: true,
                inbound: Some(cfc_client::proto::InboundStatus {
                    state: cfc_client::proto::InboundState::Off as i32,
                    on_at_boot: true,
                    ..Default::default()
                }),
            })
        };
        let mut sent = Vec::new();
        for item in tray.menu() {
            if let MenuItem::Standard(item) = item {
                if item.enabled {
                    (item.activate)(&mut tray, None);
                    sent.push((item.label, format!("{:?}", clicks.try_recv().unwrap())));
                }
            }
        }
        let about: Vec<_> = sent.iter().filter(|(l, _)| l.contains("ncoming")).collect();
        assert_eq!(about.len(), 1, "{sent:?}");
        assert_eq!(about[0].1, "OpenIncoming");
    }
}
