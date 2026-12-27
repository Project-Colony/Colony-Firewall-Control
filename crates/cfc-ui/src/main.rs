//! Colony Firewall Control - UI entry point.

mod app;
mod editor;
mod format;
mod i18n;
mod icons;
mod incoming;
mod layer;
mod one_app;
mod preferences;
mod prompt_window;
mod session_stats;
mod status_log;
mod streams;
mod theme;
mod views;

use app::{App, Startup};
use cfc_client::asking::PROMPTS_FLAG;
use one_app::{Request, Start};
use preferences::Config;
use std::sync::Arc;
use tracing_subscriber::fmt::writer::BoxMakeWriter;

/// The size the app opens with. The columns of the Rules list need 1171 px in
/// French, where iced's own 1024 px left none to drag.
const WINDOW: iced::Size = iced::Size::new(1200.0, 768.0);

/// Where the daemon accepts the app from (see `cfc-daemon`'s `official`).
const INSTALLED_PATH: &str = "/usr/bin/colony-firewall";

/// The app's window, of this size.
fn window(size: iced::Size) -> iced::window::Settings {
    iced::window::Settings {
        size,
        platform_specific: iced::window::settings::PlatformSpecific {
            // The name of the .desktop file, by which a desktop finds the icon.
            application_id: "colony-firewall".into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn main() -> iced::Result {
    if let Some(line) = cfc_client::version_line(
        std::env::args_os(),
        env!("CARGO_BIN_NAME"),
        env!("CARGO_PKG_VERSION"),
    ) {
        println!("{line}");
        return Ok(());
    }
    // First, before any thread, display or daemon connection exists: the
    // daemon accepts changes only from a sealed, installed copy of this app.
    let sealed = cfc_client::seal_official_process();
    let argument = std::env::args_os().nth(1).unwrap_or_default();
    let prompts_only = argument == PROMPTS_FLAG;
    tracing_subscriber::fmt()
        .with_writer(if prompts_only {
            // The tray reads the output of the prompt window.
            BoxMakeWriter::new(std::io::stderr)
        } else {
            BoxMakeWriter::new(std::io::stdout)
        })
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,cfc_ui=info")),
        )
        .init();
    if let Err(error) = &sealed {
        tracing::warn!(
            "could not seal the process ({error}); the daemon will treat this app as read-only"
        );
    }

    let request = Request::of_this_process();
    let requests = if prompts_only {
        None
    } else {
        match one_app::start(&request) {
            Start::Elsewhere => {
                tracing::info!("the app is open already and has come forward");
                return Ok(());
            }
            Start::Here(requests) => requests,
        }
    };

    // Before the first frame: theme, sizes, fonts, motion and language.
    let config = Config::load();
    config.apply();
    let startup = Startup {
        config,
        prefs_file: Config::locate()
            .inspect_err(|e| tracing::warn!("preferences will not be saved: {e}"))
            .ok(),
        official: sealed.is_ok()
            && std::env::current_exe().is_ok_and(|exe| exe == std::path::Path::new(INSTALLED_PATH)),
        tab: request.tab().unwrap_or_default(),
        requests: requests.map(Arc::new),
    };

    if prompts_only {
        std::process::exit(prompt_window::run(startup));
    }

    colony_ui::fonts::BYTES
        .into_iter()
        .fold(
            iced::application(move || App::new(startup.clone()), App::update, App::view),
            |app, font| app.font(font),
        )
        .default_font(colony_ui::ui_font())
        .title(App::title)
        .window(window(WINDOW))
        .theme(App::theme)
        .subscription(App::subscription)
        .run()
}
