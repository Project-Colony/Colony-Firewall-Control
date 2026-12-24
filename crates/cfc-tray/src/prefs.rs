//! The two preferences the tray follows, read from the app's file when the
//! tray starts (`cfc_client::preferences_file`): the language, and how to ask
//! about prompts. The app writes them; the tray never does.

use cfc_client::asking::AskWith;
use serde_json::Value;
use tracing::warn;

use crate::i18n::{self, Locale};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrayPreferences {
    /// `None` follows the environment, like the app's "System language".
    pub locale: Option<Locale>,
    /// With [`AskWith::App`] the tray neither asks nor subscribes to prompts,
    /// so with no app window open the daemon applies its policy at once.
    pub ask_with: AskWith,
}

impl TrayPreferences {
    /// Leniently, like the app: a value that is missing, unknown or of the
    /// wrong type keeps its default.
    pub fn from_json(text: &str) -> Self {
        let value = serde_json::from_str::<Value>(text).unwrap_or(Value::Null);
        Self {
            locale: match value.get("language").and_then(Value::as_str) {
                Some("en") => Some(Locale::En),
                Some("fr") => Some(Locale::Fr),
                _ => None,
            },
            ask_with: AskWith::from_saved(
                value.get("ask_with").and_then(Value::as_str),
                value.get("tray_notifications").and_then(Value::as_bool),
            ),
        }
    }

    /// The saved preferences, or the defaults when the app never saved any.
    pub fn load() -> Self {
        let Some(path) = cfc_client::preferences_file() else {
            return Self::default();
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => Self::from_json(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(e) => {
                warn!("reading {}: {e}; using the defaults", path.display());
                Self::default()
            }
        }
    }

    pub fn apply_language(&self) {
        match self.locale {
            Some(locale) => i18n::set_locale(locale),
            None => i18n::init_from_env(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_app_file_is_read_leniently() {
        assert_eq!(TrayPreferences::from_json(""), TrayPreferences::default());
        assert_eq!(TrayPreferences::from_json("{}"), TrayPreferences::default());
        assert_eq!(
            TrayPreferences::from_json(
                r#"{"selected_theme": "gruvbox", "language": "fr", "ask_with": "notification"}"#
            ),
            TrayPreferences {
                locale: Some(Locale::Fr),
                ask_with: AskWith::Notification,
            }
        );
        // Written by 0.10 or older, where it was the only way not to be asked.
        let off = TrayPreferences::from_json(r#"{"tray_notifications": false}"#);
        assert_eq!(off.ask_with, AskWith::App);
        // "system", or anything unknown, follows the environment.
        let odd = TrayPreferences::from_json(r#"{"language": "system", "ask_with": 1}"#);
        assert_eq!(odd, TrayPreferences::default());
    }
}
