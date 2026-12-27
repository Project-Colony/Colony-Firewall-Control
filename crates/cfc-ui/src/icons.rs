//! The icons of the programs on screen: loaded once each, off the interface
//! thread, and drawn in a place that has the same size with and without one.

use cfc_client::app_icon::{self, WANTED_PIXELS};
use iced::widget::{container, image::Handle};
use iced::Element;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use crate::theme;

/// Programs remembered at once: more than the daemon lists for one user.
const MAX_PROGRAMS: usize = 256;

/// The side of an icon's place on a card and in a list, at a text scale of 1.0.
pub const SIDE: f32 = app_icon::DRAWN_PIXELS as f32;

/// Stands for every program without an icon: that of Colony Firewall itself.
/// Drawn from `colony-firewall.svg`, see the tray's `icon.rs`.
static OWN: LazyLock<Handle> = LazyLock::new(|| {
    let png = include_bytes!("../../../assets/icons/colony-firewall-128.png");
    decode(png, u32::MAX).expect("the embedded icon is a PNG")
});

#[derive(Debug)]
pub struct Icons {
    /// What was found for each program, by path. `None` while it is looked
    /// for and when it has no icon.
    found: HashMap<String, Option<Handle>>,
    /// The size of icon to look for (see [`load`]).
    pub pixels: u32,
}

impl Default for Icons {
    fn default() -> Self {
        Self {
            found: HashMap::new(),
            pixels: WANTED_PIXELS,
        }
    }
}

impl Icons {
    pub fn get(&self, exe: &str) -> Option<&Handle> {
        self.found.get(exe)?.as_ref()
    }

    /// Notes the programs `on_screen` that were never looked up and returns
    /// them. When the cache is full, the programs no longer on screen go.
    pub fn missing(&mut self, on_screen: &HashSet<String>) -> Vec<String> {
        let unknown = on_screen
            .iter()
            .filter(|exe| !self.found.contains_key(*exe));
        let mut missing: Vec<String> = unknown.cloned().collect();
        if self.found.len() + missing.len() > MAX_PROGRAMS {
            self.found.retain(|exe, _| on_screen.contains(exe));
            missing.truncate(MAX_PROGRAMS.saturating_sub(self.found.len()));
        }
        let looked_for = missing.iter().map(|exe| (exe.clone(), None));
        self.found.extend(looked_for);
        missing
    }

    pub fn loaded(&mut self, exe: &str, icon: Option<Handle>) {
        if let Some(entry) = self.found.get_mut(exe) {
            *entry = icon;
        }
    }
}

/// Finds and decodes the icon of the program at `exe`, at most `pixels` wide.
pub async fn load(exe: String, pixels: u32) -> Option<Handle> {
    app_icon::off_thread(move || decode(&app_icon::find(exe.as_ref(), pixels)?.png, pixels)).await
}

/// Decodes a PNG here and not in the renderer, which would draw nothing for a
/// broken one, and skips pixels when it shrinks a large one.
fn decode(png: &[u8], pixels: u32) -> Option<Handle> {
    let mut icon = image::load_from_memory_with_format(png, image::ImageFormat::Png).ok()?;
    if icon.width().max(icon.height()) > pixels {
        icon = icon.thumbnail(pixels, pixels);
    }
    let icon = icon.into_rgba8();
    Some(Handle::from_rgba(
        icon.width(),
        icon.height(),
        icon.into_raw(),
    ))
}

/// The place of a program's icon, with our own when it has none, a little
/// smaller than one of a program.
pub fn place<'a, Message: 'a>(icon: Option<&Handle>, side: f32) -> Element<'a, Message> {
    let (icon, drawn) = match icon {
        Some(icon) => (icon, side),
        None => (&*OWN, side * 0.85),
    };
    let (side, drawn) = (theme::scaled(side), theme::scaled(drawn));
    let content = iced::widget::image(icon.clone()).width(drawn).height(drawn);
    container(content).center(side).into()
}

/// A whole PNG of one opaque pixel.
#[cfg(test)]
const PIXEL: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0xda, 0x63, 0x10, 0x50, 0x30, 0xf8,
    0x0f, 0x00, 0x02, 0x04, 0x01, 0x60, 0x52, 0xe2, 0xa9, 0x61, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
];

/// A cache that holds an icon for the program at `exe`.
#[cfg(test)]
pub fn with(exe: &str) -> Icons {
    Icons {
        found: HashMap::from([(exe.to_string(), decode(PIXEL, WANTED_PIXELS))]),
        ..Icons::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broken_file_is_no_icon() {
        assert!(decode(PIXEL, WANTED_PIXELS).is_some());
        assert!(
            decode(&PIXEL[..50], WANTED_PIXELS).is_none(),
            "cut in its pixels"
        );
        assert!(decode(b"", WANTED_PIXELS).is_none());
    }

    #[test]
    fn a_large_icon_is_kept_at_the_size_it_is_drawn_at() {
        for (width, height, kept) in [(512, 256, (64, 32)), (64, 64, (64, 64)), (16, 16, (16, 16))]
        {
            let mut png = std::io::Cursor::new(Vec::new());
            image::RgbaImage::new(width, height)
                .write_to(&mut png, image::ImageFormat::Png)
                .unwrap();
            let Some(Handle::Rgba { width, height, .. }) = decode(png.get_ref(), WANTED_PIXELS)
            else {
                panic!("not decoded");
            };
            assert_eq!((width, height), kept);
        }
    }

    #[test]
    fn a_program_is_looked_up_once_and_the_cache_is_bounded() {
        let screen = |programs: std::ops::Range<usize>| -> HashSet<String> {
            programs.map(|n| format!("/usr/bin/{n}")).collect()
        };
        let mut icons = Icons::default();
        assert_eq!(icons.missing(&screen(0..1)), ["/usr/bin/0"]);
        assert!(icons.missing(&screen(0..1)).is_empty(), "on its way");
        icons.loaded("/usr/bin/0", decode(PIXEL, WANTED_PIXELS));
        assert!(icons.get("/usr/bin/0").is_some());
        icons.loaded("/usr/bin/1", decode(PIXEL, WANTED_PIXELS));
        assert!(icons.get("/usr/bin/1").is_none(), "nobody asked");

        assert_eq!(icons.missing(&screen(0..MAX_PROGRAMS)).len(), 255);
        // Full: what is no longer on screen makes room, the rest stays.
        assert_eq!(
            icons
                .missing(&screen(0..1).union(&screen(300..310)).cloned().collect())
                .len(),
            10
        );
        assert_eq!(icons.found.len(), 11);
        assert!(icons.get("/usr/bin/0").is_some());
        // More on screen than fits.
        icons.missing(&screen(1000..2000));
        assert_eq!(icons.found.len(), MAX_PROGRAMS);
    }

    #[test]
    fn the_place_has_one_size_with_and_without_an_icon() {
        let size =
            |icon: Option<&Handle>| crate::views::lay_out::<()>(place(icon, SIDE), 420.0).size();
        let side = SIDE * colony_ui::font_scale();
        assert_eq!(size(None), iced::Size::new(side, side));
        assert_eq!(size(decode(PIXEL, WANTED_PIXELS).as_ref()), size(None));
    }
}
