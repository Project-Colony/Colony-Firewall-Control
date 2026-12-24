//! The icon of an installed application, for a question about its program.
//!
//! People recognise an icon before they read a path, so a wrong one is worse
//! than none. It is found from the program's file, and only when the daemon
//! says that no ordinary user can replace that file. Desktop entries and
//! icons are read from system directories only: an entry in a home directory
//! can claim any program. A program that nothing here identifies for certain
//! has no icon, and the caller shows its neutral symbol.

use crate::proto;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// The side an icon is drawn at, in logical pixels.
pub const DRAWN_PIXELS: u32 = 32;

/// The size looked for, enough for a 2x screen.
const WANTED_PIXELS: u32 = 2 * DRAWN_PIXELS;

/// A PNG wider or taller than this is not decoded.
const MAX_PIXELS: u32 = 512;

/// A larger desktop entry or icon is not read.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Programs that run the code of other programs, without their version
/// number. Their own icon would say nothing about who is asking.
const INTERPRETERS: [&str; 26] = [
    "bash",
    "bun",
    "dash",
    "deno",
    "dotnet",
    "electron",
    "fish",
    "gjs",
    "gjs-console",
    "java",
    "ksh",
    "lua",
    "luajit",
    "mono",
    "node",
    "nodejs",
    "perl",
    "php",
    "pypy",
    "python",
    "ruby",
    "sh",
    "tclsh",
    "wine",
    "wish",
    "zsh",
];

/// An icon file that was read and has the header of a PNG of a sane size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppIcon {
    /// With its links followed.
    pub path: PathBuf,
    pub png: Vec<u8>,
}

/// The program `ev` is about, when the daemon says that no ordinary user can
/// replace its file.
///
/// `binds_to_hash` is how it says the opposite. A daemon that predates
/// grouping may predate that field too, and its silence is no statement.
pub fn vouched_exe(ev: &proto::PromptEvent) -> Option<&str> {
    let vouched = ev.waiting_connections > 0 && !ev.binds_to_hash;
    ev.process
        .as_ref()
        .filter(|_| vouched)
        .map(|p| p.exe.as_str())
}

/// The icon of the installed application that starts `exe`, a path the daemon
/// vouched for. Reads files: not for an interface thread.
pub fn find(exe: &Path) -> Option<AppIcon> {
    System {
        usr: "/usr".into(),
        opt: "/opt".into(),
    }
    .find(exe)
}

/// The directories programs are installed to by an administrator only.
struct System {
    usr: PathBuf,
    opt: PathBuf,
}

/// What a desktop entry says about the program it starts.
struct Entry {
    /// The file its command runs, with links followed.
    file: PathBuf,
    /// The file name of the command as written.
    name: String,
    icon: String,
}

impl System {
    fn find(&self, exe: &Path) -> Option<AppIcon> {
        let name = exe.file_name()?.to_str()?;
        let unversioned = name.trim_end_matches(|c: char| c.is_ascii_digit() || "-.".contains(c));
        if INTERPRETERS.contains(&unversioned) || self.installed(exe)? != exe {
            return None;
        }
        let entries = self.entries();
        let mut same_file = entries.iter().filter(|e| e.file == exe);
        let icon = if let Some(first) = same_file.next() {
            // Several entries may start one program, but not under two icons.
            same_file.all(|e| e.icon == first.icon).then_some(first)?
        } else {
            // Started through a wrapper of the same name (/usr/bin/chromium
            // for /usr/lib/chromium/chromium).
            let mut same_name = entries.iter().filter(|e| e.name == name);
            same_name.next().filter(|_| same_name.next().is_none())?
        };
        self.icon_files(&icon.icon)
            .iter()
            .find_map(|file| self.png(file))
    }

    /// `path` with its links followed, if it ends in a system directory.
    fn installed(&self, path: &Path) -> Option<PathBuf> {
        let real = std::fs::canonicalize(path).ok()?;
        (real.starts_with(&self.usr) || real.starts_with(&self.opt)).then_some(real)
    }

    /// The real path and the content of an installed file of a sane size.
    fn read(&self, path: &Path) -> Option<(PathBuf, Vec<u8>)> {
        let real = self.installed(path)?;
        let meta = std::fs::metadata(&real).ok()?;
        if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            return None;
        }
        let content = std::fs::read(&real).ok()?;
        Some((real, content))
    }

    fn entries(&self) -> Vec<Entry> {
        let mut entries = HashMap::new();
        // An entry in /usr/local replaces the one of the same file name.
        for share in ["share", "local/share"] {
            let dir = self.usr.join(share).join("applications");
            for file in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let path = file.path();
                if path.extension().is_some_and(|ext| ext == "desktop") {
                    entries.insert(file.file_name(), self.entry(&path));
                }
            }
        }
        entries.into_values().flatten().collect()
    }

    fn entry(&self, path: &Path) -> Option<Entry> {
        let (_, content) = self.read(path)?;
        let content = String::from_utf8_lossy(&content);
        let keys: HashMap<&str, &str> = content
            .lines()
            .skip_while(|line| line.trim_end() != "[Desktop Entry]")
            .skip(1)
            .take_while(|line| !line.starts_with('['))
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.trim(), value.trim()))
            .collect();
        if keys.get("Hidden") == Some(&"true") {
            return None;
        }
        let words = words(keys.get("Exec")?)?;
        let (command, args) = words.split_first()?;
        // An argument that is neither an option nor a field code is what the
        // command is started for: a script, a page, another program. The icon
        // is then that one's, not the command's.
        if args.iter().any(|arg| !arg.starts_with(['-', '%'])) {
            return None;
        }
        Some(Entry {
            file: self.command(command)?,
            name: Path::new(command).file_name()?.to_str()?.to_string(),
            icon: keys.get("Icon").copied().unwrap_or_default().to_string(),
        })
    }

    /// The file `command` runs. Looked up in the system's own directories, not
    /// in this user's `$PATH`.
    fn command(&self, command: &str) -> Option<PathBuf> {
        if command.starts_with('/') {
            return self.installed(Path::new(command));
        }
        ["local/bin", "bin", "local/games", "games"]
            .iter()
            .filter(|_| !command.contains('/'))
            .find_map(|dir| self.installed(&self.usr.join(dir).join(command)))
    }

    /// Where the icon called `icon` may be, best first: in the hicolor theme
    /// the nearest size above the wanted one, then the nearest below, then
    /// `/usr/share/pixmaps`. PNG only.
    fn icon_files(&self, icon: &str) -> Vec<PathBuf> {
        if icon.starts_with('/') {
            return vec![icon.into()];
        }
        let file = format!("{}.png", icon.strip_suffix(".png").unwrap_or(icon));
        let mut themed: Vec<(u32, PathBuf)> = ["share", "local/share"]
            .iter()
            .filter_map(|share| std::fs::read_dir(self.usr.join(share).join("icons/hicolor")).ok())
            .flatten()
            .flatten()
            .filter_map(|dir| {
                let pixels = theme_dir_pixels(dir.file_name().to_str()?)?;
                Some((pixels, dir.path().join("apps").join(&file)))
            })
            .collect();
        themed.sort_by_key(|(pixels, _)| (*pixels < WANTED_PIXELS, pixels.abs_diff(WANTED_PIXELS)));
        themed
            .into_iter()
            .map(|(_, path)| path)
            .chain([self.usr.join("share/pixmaps").join(&file)])
            .collect()
    }

    /// `file`, if its header is that of a PNG small enough to decode.
    fn png(&self, file: &Path) -> Option<AppIcon> {
        let (path, png) = self.read(file)?;
        // The signature, the length and name of the first chunk, then the
        // width and the height.
        let header = png.first_chunk::<24>()?;
        let side = |at: usize| u32::from_be_bytes([0, 1, 2, 3].map(|i| header[at + i]));
        let fits = |side| (1..=MAX_PIXELS).contains(&side);
        (header.starts_with(b"\x89PNG\r\n\x1a\n")
            && header[12..].starts_with(b"IHDR")
            && fits(side(16))
            && fits(side(20)))
        .then_some(AppIcon { path, png })
    }
}

/// The size of the icons in a theme directory: 48 for `48x48`, 96 for
/// `48x48@2`. `None` for `scalable` and the like.
fn theme_dir_pixels(name: &str) -> Option<u32> {
    let (size, scale) = name.split_once('@').unwrap_or((name, "1"));
    let (width, _) = size.split_once('x')?;
    width.parse::<u32>().ok()?.checked_mul(scale.parse().ok()?)
}

/// The words of an `Exec` line, quotes and the escapes inside them removed.
/// `None` when a quote is left open.
fn words(exec: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quoted = false;
    let mut chars = exec.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                word.get_or_insert_default();
            }
            '\\' if quoted => word.get_or_insert_default().push(chars.next()?),
            c if c.is_whitespace() && !quoted => words.extend(word.take()),
            c => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    (!quoted).then_some(words)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// A machine in a temporary directory.
    struct Machine {
        dir: tempfile::TempDir,
        system: System,
    }

    /// As much of a PNG as [`System::png`] looks at.
    fn png_of(width: u32, height: u32) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        png.extend(width.to_be_bytes());
        png.extend(height.to_be_bytes());
        png
    }

    fn png(side: u32) -> Vec<u8> {
        png_of(side, side)
    }

    impl Machine {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(dir.path()).unwrap();
            let system = System {
                usr: root.join("usr"),
                opt: root.join("opt"),
            };
            Self { dir, system }
        }

        fn path(&self, path: &str) -> PathBuf {
            std::fs::canonicalize(self.dir.path()).unwrap().join(path)
        }

        fn file(&self, path: &str, content: impl AsRef<[u8]>) -> PathBuf {
            let path = self.path(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, content).unwrap();
            path
        }

        fn link(&self, path: &str, to: &str) {
            let path = self.path(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            symlink(self.path(to), path).unwrap();
        }

        fn entry(&self, name: &str, exec: &str, icon: &str) {
            self.file(
                &format!("usr/share/applications/{name}.desktop"),
                format!("[Desktop Entry]\nType=Application\nExec={exec}\nIcon={icon}\n"),
            );
        }

        fn icon(&self, name: &str) -> PathBuf {
            self.file(
                &format!("usr/share/icons/hicolor/64x64/apps/{name}.png"),
                png(64),
            )
        }

        /// The icon file found for the program at `exe`.
        fn found(&self, exe: &str) -> Option<PathBuf> {
            self.system.find(&self.path(exe)).map(|icon| icon.path)
        }
    }

    /// Firefox as Arch packages it: the entry names the file itself.
    fn firefox() -> (Machine, PathBuf) {
        let m = Machine::new();
        let exe = m.file("usr/lib/firefox/firefox", "");
        m.entry("firefox", &format!("{} %u", exe.display()), "firefox");
        let icon = m.icon("firefox");
        (m, icon)
    }

    #[test]
    fn the_program_an_entry_starts_gets_its_icon() {
        let (m, icon) = firefox();
        let found = m.system.find(&m.path("usr/lib/firefox/firefox")).unwrap();
        assert_eq!((found.path, found.png), (icon, png(64)));

        // Through the search path and a link, whatever the link is called.
        m.file("opt/discord/Discord", "");
        m.link("usr/bin/discord", "opt/discord/Discord");
        m.entry("discord", "discord", "discord");
        let icon = m.icon("discord");
        assert_eq!(m.found("opt/discord/Discord"), Some(icon));
        // The daemon reports real paths only.
        assert_eq!(m.found("usr/bin/discord"), None);
    }

    #[test]
    fn a_program_behind_a_wrapper_is_known_by_its_file_name() {
        let m = Machine::new();
        m.file("usr/bin/chromium", "#!/bin/sh");
        m.file("usr/lib/chromium/chromium", "");
        m.file("usr/lib/chromium/crashpad", "");
        m.entry("chromium", "chromium %U", "chromium");
        let icon = m.icon("chromium");
        assert_eq!(m.found("usr/lib/chromium/chromium"), Some(icon));
        assert_eq!(m.found("usr/lib/chromium/crashpad"), None);

        // A second entry that could be meant makes it a guess.
        m.file("opt/other/chromium", "#!/bin/sh");
        let other = m.path("opt/other/chromium");
        m.entry("other", &other.display().to_string(), "chromium");
        assert_eq!(m.found("usr/lib/chromium/chromium"), None);
    }

    #[test]
    fn two_entries_for_one_file_must_agree_on_the_icon() {
        let (m, icon) = firefox();
        let exe = m.path("usr/lib/firefox/firefox");
        m.entry(
            "private",
            &format!("{} --private", exe.display()),
            "firefox",
        );
        assert_eq!(m.found("usr/lib/firefox/firefox"), Some(icon));
        m.icon("bank");
        m.entry("bank", &format!("{} --app=bank", exe.display()), "bank");
        assert_eq!(m.found("usr/lib/firefox/firefox"), None);
    }

    #[test]
    fn an_impostor_in_a_home_directory_gets_nothing() {
        let (m, _) = firefox();
        m.file("home/alex/.cache/firefox", "");
        assert_eq!(m.found("home/alex/.cache/firefox"), None);
        // Nor when a system directory links to it.
        m.link("usr/bin/firefox", "home/alex/.cache/firefox");
        m.entry("firefox", "firefox %u", "firefox");
        assert_eq!(m.found("home/alex/.cache/firefox"), None);
        assert_eq!(m.found("usr/bin/firefox"), None);
    }

    #[test]
    fn an_entry_or_an_icon_in_a_home_directory_is_not_read() {
        let m = Machine::new();
        let exe = m.file("usr/bin/tool", "");
        let entry = format!("[Desktop Entry]\nExec={}\nIcon=bank\n", exe.display());
        m.file("home/alex/.local/share/applications/tool.desktop", &entry);
        m.icon("bank");
        assert_eq!(m.found("usr/bin/tool"), None);
        // Nor through a link from a system directory.
        m.link(
            "usr/share/applications/tool.desktop",
            "home/alex/.local/share/applications/tool.desktop",
        );
        assert_eq!(m.found("usr/bin/tool"), None);

        let (m, icon) = firefox();
        let stolen = m.file("home/alex/firefox.png", png(64));
        std::fs::remove_file(&icon).unwrap();
        symlink(&stolen, &icon).unwrap();
        assert_eq!(m.found("usr/lib/firefox/firefox"), None);
        let exe = m.path("usr/lib/firefox/firefox");
        let (exe, stolen) = (exe.display().to_string(), stolen.display().to_string());
        m.entry("firefox", &exe, &stolen);
        assert_eq!(m.found("usr/lib/firefox/firefox"), None);
        m.entry("firefox", &exe, "../../../../../../home/alex/firefox");
        assert_eq!(m.found("usr/lib/firefox/firefox"), None);
    }

    #[test]
    fn an_interpreter_has_no_icon_and_lends_none() {
        let m = Machine::new();
        for name in ["python3.14", "electron", "java"] {
            let exe = m.file(&format!("usr/lib/{name}/{name}"), "");
            m.entry(name, &format!("{} %F", exe.display()), name);
            m.icon(name);
            assert_eq!(m.found(&format!("usr/lib/{name}/{name}")), None, "{name}");
        }
        // Not in the list, but started for a file of its own.
        m.file("usr/bin/love", "");
        m.entry("game", "love /usr/share/game.love", "game");
        m.icon("game");
        assert_eq!(m.found("usr/bin/love"), None);
    }

    #[test]
    fn a_huge_a_broken_or_a_missing_icon_is_no_icon() {
        let (m, icon) = firefox();
        let found = || m.found("usr/lib/firefox/firefox");
        let mut huge = png(64);
        huge.resize(MAX_FILE_BYTES as usize + 1, 0);
        let broken: [Vec<u8>; 7] = [
            huge,
            png_of(MAX_PIXELS + 1, 64),
            png_of(64, MAX_PIXELS + 1),
            png_of(0, 64),
            png(64)[..20].to_vec(),
            b"<svg xmlns='http://www.w3.org/2000/svg'/>".to_vec(),
            Vec::new(),
        ];
        for content in broken {
            std::fs::write(&icon, content).unwrap();
            assert_eq!(found(), None);
        }
        std::fs::remove_file(&icon).unwrap();
        assert_eq!(found(), None);
        std::fs::create_dir(&icon).unwrap();
        assert_eq!(found(), None);
        // The last resort.
        let pixmap = m.file("usr/share/pixmaps/firefox.png", png(48));
        assert_eq!(found(), Some(pixmap));
    }

    #[test]
    fn the_nearest_size_above_the_wanted_one_wins() {
        let m = Machine::new();
        m.file("usr/bin/tool", "");
        m.entry("tool", "tool", "tool");
        // From the last choice to the first.
        for dir in ["16x16", "48x48", "256x256", "48x48@2", "64x64"] {
            let icon = m.file(
                &format!("usr/share/icons/hicolor/{dir}/apps/tool.png"),
                png(64),
            );
            m.file("usr/share/icons/hicolor/scalable/apps/tool.svg", "<svg/>");
            assert_eq!(m.found("usr/bin/tool"), Some(icon), "{dir}");
        }
    }

    #[test]
    fn exec_is_read_with_its_quotes_and_field_codes() {
        let split = |exec| words(exec).unwrap();
        assert_eq!(split("firefox  %u "), ["firefox", "%u"]);
        assert_eq!(
            split(r#""/opt/My \"App\"/app" --name="a b" "" %U"#),
            [r#"/opt/My "App"/app"#, "--name=a b", "", "%U"]
        );
        assert_eq!(words(r#""/opt/app"#), None);

        let m = Machine::new();
        let exe = m.file("opt/My App/app", "");
        let quoted = format!("\"{}\" --class=app -- %U", exe.display());
        m.entry("app", &quoted, "app.png");
        let icon = m.icon("app");
        assert_eq!(m.found("opt/My App/app"), Some(icon));
        // Unquoted, it starts something else.
        m.entry("app", &exe.display().to_string(), "app");
        assert_eq!(m.found("opt/My App/app"), None);
    }

    #[test]
    fn only_the_main_group_of_a_visible_entry_counts() {
        let (m, icon) = firefox();
        let exe = m.path("usr/lib/firefox/firefox");
        let exe = exe.display();
        m.file(
            "usr/share/applications/firefox.desktop",
            format!(
                "# c\n[Desktop Entry]\nExec = {exe} %u\nIcon[fr]=x\nIcon = firefox\n\
                 [Desktop Action new]\nExec=/usr/bin/other\nIcon=other\n"
            ),
        );
        assert_eq!(m.found("usr/lib/firefox/firefox"), Some(icon));
        // An administrator hides the packaged entry.
        m.file(
            "usr/local/share/applications/firefox.desktop",
            "[Desktop Entry]\nHidden=true\n",
        );
        assert_eq!(m.found("usr/lib/firefox/firefox"), None);
    }

    #[test]
    fn only_a_path_the_daemon_vouches_for_is_looked_up() {
        let mut ev = proto::PromptEvent {
            process: Some(proto::ProcessInfo {
                exe: "/usr/bin/curl".into(),
                ..Default::default()
            }),
            waiting_connections: 1,
            ..Default::default()
        };
        assert_eq!(vouched_exe(&ev), Some("/usr/bin/curl"));
        ev.binds_to_hash = true;
        assert_eq!(vouched_exe(&ev), None, "a user can replace the file");
        ev.binds_to_hash = false;
        ev.waiting_connections = 0;
        assert_eq!(vouched_exe(&ev), None, "an old daemon");
    }
}
