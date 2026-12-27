//! The app icon as rasters, embedded so that the tray has it when the
//! "colony-firewall" theme icon is not installed (e.g. running from a build
//! tree) and on hosts that take the raster before the name.
//!
//! `assets/icons/colony-firewall.svg` drawn at each size, and again whenever
//! that file changes:
//!
//! ```sh
//! for n in 22 48 64 128; do
//!     rsvg-convert -w $n -h $n colony-firewall.svg -o colony-firewall-$n.png
//! done
//! ```

/// The rasters handed to the StatusNotifierItem host, smallest first. 22 px is
/// the common tray size, 48 px covers HiDPI hosts that pick the largest.
const TRAY: [&[u8]; 2] = [
    include_bytes!("../../../assets/icons/colony-firewall-22.png"),
    include_bytes!("../../../assets/icons/colony-firewall-48.png"),
];

/// Servers scale it down; a larger source keeps it crisp on HiDPI.
const NOTIFICATION: &[u8] = include_bytes!("../../../assets/icons/colony-firewall-64.png");

/// One ARGB32 raster (network byte order: A, R, G, B per pixel), the
/// format the StatusNotifierItem spec wants for `IconPixmap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pixmap {
    pub width: i32,
    pub height: i32,
    pub argb: Vec<u8>,
}

/// With the decoder for PNG by its name: the functions that choose one by the
/// format bring all of them into the program, 2 MB of code.
fn rgba(png: &[u8]) -> image::RgbaImage {
    image::codecs::png::PngDecoder::new(std::io::Cursor::new(png))
        .and_then(image::DynamicImage::from_decoder)
        .expect("the embedded icon is a PNG")
        .into_rgba8()
}

/// All rasters for the tray, smallest first.
pub fn all() -> Vec<Pixmap> {
    TRAY.iter()
        .map(|png| {
            let mut icon = rgba(png);
            icon.pixels_mut().for_each(|p| p.0.rotate_right(1));
            Pixmap {
                width: icon.width() as i32,
                height: icon.height() as i32,
                argb: icon.into_raw(),
            }
        })
        .collect()
}

/// Raster for notification bubbles, as the RGBA bytes that their servers want
/// (`image-data`): embedded rather than looked up by theme name, so the icon
/// shows even before the package installs it into hicolor (and on desktops
/// whose icon cache has not caught up).
pub fn notification_rgba() -> (i32, i32, Vec<u8>) {
    let icon = rgba(NOTIFICATION);
    (icon.width() as i32, icon.height() as i32, icon.into_raw())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BURGUNDY: [u8; 3] = [0x6d, 0x1a, 0x2d];
    const PARCHMENT: [u8; 3] = [0xf3, 0xe9, 0xd2];

    #[test]
    fn the_tray_gets_the_app_icon_as_argb() {
        let rasters = all();
        assert_eq!(
            rasters.iter().map(|p| p.width).collect::<Vec<_>>(),
            [22, 48]
        );
        for p in rasters {
            assert_eq!(p.width, p.height);
            assert_eq!(p.argb.len() as i32, p.width * p.height * 4);
            let at = |x: i32, y: i32| {
                let i = ((y * p.width + x) * 4) as usize;
                <[u8; 4]>::try_from(&p.argb[i..i + 4]).unwrap()
            };
            let n = p.width;
            assert_eq!(at(0, 0)[0], 0, "outside of the disc");
            assert_eq!(at(n - 1, n - 1)[0], 0);
            // The keyhole is what the icon is known by.
            assert_eq!(
                at(n / 2, n * 9 / 20),
                [[0xff].as_slice(), &PARCHMENT].concat()[..]
            );
            let burgundy = [[0xff].as_slice(), &BURGUNDY].concat();
            assert!(p.argb.as_chunks::<4>().0.iter().any(|c| c[..] == burgundy));
        }
    }

    #[test]
    fn a_bubble_gets_it_as_rgba() {
        let (width, height, rgba) = notification_rgba();
        assert_eq!((width, height, rgba.len()), (64, 64, 64 * 64 * 4));
        assert_eq!(rgba[3], 0, "the first corner is outside of the disc");
        let keyhole = (28 * 64 + 32) * 4;
        assert_eq!(rgba[keyhole..keyhole + 3], PARCHMENT);
    }
}
