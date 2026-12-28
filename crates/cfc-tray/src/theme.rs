//! The icon's folder, for SNI hosts that honour `icon_name` only.
//!
//! `icon_pixmap` carries an embedded raster, and some hosts never look at it.
//! Observed on quickshell (Noctalia, DankMaterialShell): the host resolves
//! `icon_name` against the icon theme and, failing that, shows a broken-image
//! placeholder instead of falling back to the pixmap. It fails before the
//! package has installed the theme SVG, and after that too in a panel that has
//! been running since before: Qt keeps the list of icons it read at the start,
//! so the placeholder stayed until the next login. The spec's escape hatch is
//! `IconThemePath`, an extra directory the host adds to its icon search path.
//! So the packaged SVG is always written under
//! `$XDG_RUNTIME_DIR/cfc-tray/icons` and that path is exported.

use std::path::{Path, PathBuf};
use tracing::warn;

/// The themed icon name, installed by the package to
/// `hicolor/scalable/apps`. The probe and the runtime theme both key on
/// it, so it lives here and `main` borrows it.
pub const ICON_NAME: &str = "colony-firewall";

/// The packaged theme icon. `include_str!` reaches outside the crate on
/// purpose: `assets/icons/colony-firewall.svg` is the file `PKGBUILD` installs
/// into hicolor, and embedding *that* file keeps one artwork - the tray
/// shows the same icon whether the package installed it or this module
/// wrote it at runtime. If the asset moves, this stops compiling, which
/// is the right way to find out.
const ICON_SVG: &str = include_str!("../../../assets/icons/colony-firewall.svg");

/// The index a strict host needs. Qt only treats a search path as
/// holding a theme once `<path>/hicolor/index.theme` names its
/// directories; without it a host that *replaces* its search paths with
/// ours (rather than appending) would resolve nothing. GTK is looser
/// and also finds the flat copy written next to it.
const INDEX_THEME: &str = "\
[Icon Theme]
Name=Hicolor
Comment=Runtime fallback written by colony-firewall-tray
Hidden=true
Directories=scalable/apps

[scalable/apps]
Size=64
MinSize=8
MaxSize=512
Type=Scalable
Context=Applications
";

/// Writes the embedded SVG as a small self-contained icon theme at
/// `root`, in both layouts hosts are known to use:
///
/// ```text
/// root/colony-firewall.svg                       flat, GTK unthemed lookup
/// root/hicolor/index.theme
/// root/hicolor/scalable/apps/colony-firewall.svg
/// ```
///
/// Rewritten on every start, so upgraded artwork replaces stale copies.
fn write_runtime_theme(root: &Path) -> std::io::Result<()> {
    let apps = root.join("hicolor/scalable/apps");
    std::fs::create_dir_all(&apps)?;
    std::fs::write(root.join(format!("{ICON_NAME}.svg")), ICON_SVG)?;
    std::fs::write(root.join("hicolor/index.theme"), INDEX_THEME)?;
    std::fs::write(apps.join(format!("{ICON_NAME}.svg")), ICON_SVG)?;
    Ok(())
}

/// The directory to export as the SNI `IconThemePath`, or `None` to export
/// nothing, with a warning. `$XDG_RUNTIME_DIR` is the only place considered,
/// deliberately not `/tmp`: a predictable name in a world-shared directory is
/// a symlink game waiting to happen, and a session without a runtime dir has
/// bigger problems than an icon.
pub fn runtime_icon_theme_path() -> Option<PathBuf> {
    let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) else {
        warn!("$XDG_RUNTIME_DIR is not set: a panel that does not know the icon yet shows a placeholder");
        return None;
    };
    let root = PathBuf::from(runtime).join("cfc-tray/icons");
    write_runtime_theme(&root)
        .inspect_err(|e| {
            warn!(
                "writing the icon to {}: {e}; a panel that does not know it yet shows a placeholder",
                root.display()
            );
        })
        .ok()?;
    Some(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_svg_is_the_real_artwork() {
        assert!(ICON_SVG.contains("<svg"), "not an SVG at all");
        assert!(
            ICON_SVG.trim_end().ends_with("</svg>"),
            "truncated or not the whole file"
        );
    }

    #[test]
    fn runtime_theme_writes_both_layouts() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("icons");
        write_runtime_theme(&root).unwrap();

        let flat = std::fs::read_to_string(root.join(format!("{ICON_NAME}.svg"))).unwrap();
        let themed =
            std::fs::read_to_string(root.join(format!("hicolor/scalable/apps/{ICON_NAME}.svg")))
                .unwrap();
        assert_eq!(flat, ICON_SVG);
        assert_eq!(themed, ICON_SVG);
    }

    #[test]
    fn index_theme_names_the_directory_the_svg_lands_in() {
        // Guards INDEX_THEME and write_runtime_theme against drifting
        // apart: every directory the index promises must hold the icon.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        write_runtime_theme(&root).unwrap();

        let index = std::fs::read_to_string(root.join("hicolor/index.theme")).unwrap();
        let dirs = index
            .lines()
            .find_map(|l| l.strip_prefix("Directories="))
            .expect("index.theme lists no Directories=");
        assert!(!dirs.is_empty());
        for dir in dirs.split(',') {
            let icon = root
                .join("hicolor")
                .join(dir)
                .join(format!("{ICON_NAME}.svg"));
            assert!(
                icon.is_file(),
                "index promises {dir} but {icon:?} is missing"
            );
            // And the per-directory section Qt requires exists.
            assert!(index.contains(&format!("[{dir}]")));
        }
    }

    #[test]
    fn runtime_theme_overwrites_a_stale_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(format!("{ICON_NAME}.svg")), "stale artwork").unwrap();
        write_runtime_theme(&root).unwrap();
        let flat = std::fs::read_to_string(root.join(format!("{ICON_NAME}.svg"))).unwrap();
        assert_eq!(flat, ICON_SVG);
    }
}
