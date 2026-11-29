//! Pieces `navctl uninstall` and `navctl update` share: output styling,
//! failure reporting, shell quoting and the install receipt (§13).
//!
//! Debug builds read `NAV_TEST_ROOT` (act as root).

use std::fs;
use std::io::IsTerminal;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};

pub(crate) const RECEIPT_REL: &str = ".local/share/nav/install-receipt.json";
pub(crate) const RECEIPT_MAX: u64 = 64 * 1024;

#[derive(Deserialize)]
pub(crate) struct Receipt {
    pub(crate) schema: u32,
    #[serde(default)]
    pub(crate) target: String,
    pub(crate) binary_path: String,
    pub(crate) binary_sha256: String,
    pub(crate) path_edit: Option<String>,
}

/// A failure: one `error:` line, optional detail lines, then the next step.
pub(crate) struct Failure {
    pub(crate) msg: String,
    pub(crate) detail: Vec<String>,
    pub(crate) next: String,
    pub(crate) cmd: Option<String>,
}

impl Failure {
    pub(crate) fn new(msg: impl Into<String>, next: impl Into<String>) -> Self {
        Failure {
            msg: msg.into(),
            detail: Vec::new(),
            next: next.into(),
            cmd: None,
        }
    }

    pub(crate) fn cmd(mut self, cmd: String) -> Self {
        self.cmd = Some(cmd);
        self
    }
}

/// `s` with control characters replaced, for text from paths and I/O errors.
pub(crate) fn san(s: &str) -> String {
    nav_core::terminal_safe(s).into_owned()
}

/// An I/O error's text without Rust's ` (os error N)` suffix.
pub(crate) fn io_text(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.rfind(" (os error ") {
        Some(i) if s.ends_with(')') => s[..i].to_string(),
        _ => s,
    }
}

/// True if `e` is a permissions failure, which a plain rerun repeats.
pub(crate) fn denied(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied
}

/// Output styling: colour per stream, only on a terminal with `NO_COLOR` unset.
pub(crate) struct Ui {
    pub(crate) out_tty: bool,
    pub(crate) out_color: bool,
    pub(crate) err_color: bool,
}

impl Ui {
    pub(crate) fn detect() -> Ui {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let out_tty = std::io::stdout().is_terminal();
        Ui {
            out_tty,
            out_color: out_tty && !no_color,
            err_color: std::io::stderr().is_terminal() && !no_color,
        }
    }

    pub(crate) fn paint(on: bool, code: &str, s: &str) -> String {
        if on {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }

    pub(crate) fn out(&self, line: &str) {
        nav_core::raw_println!("{line}");
    }

    pub(crate) fn head(&self, s: &str) {
        self.out(&Self::paint(self.out_color, "1", s));
    }

    pub(crate) fn step(&self, s: &str) {
        let tick = if self.out_tty { "✓" } else { "-" };
        self.out(&format!(
            "  {} {s}",
            Self::paint(self.out_color, "32", tick)
        ));
    }

    pub(crate) fn note(&self, s: &str) {
        let dot = if self.out_tty { "·" } else { "-" };
        self.out(&format!("  {} {s}", Self::paint(self.out_color, "33", dot)));
    }

    pub(crate) fn detail(&self, s: &str) {
        self.out(&format!("    {}", Self::paint(self.out_color, "2", s)));
    }

    /// A command to copy, highlighted for stdout.
    pub(crate) fn cmd(&self, s: &str) -> String {
        Self::paint(self.out_color, "36", &san(s))
    }

    pub(crate) fn error(&self, f: &Failure) {
        let mut text = format!(
            "{} {}\n",
            Self::paint(self.err_color, "1;31", "error:"),
            f.msg
        );
        for d in &f.detail {
            text.push_str(&format!("  {d}\n"));
        }
        text.push_str(&f.next);
        if let Some(c) = &f.cmd {
            text.push(' ');
            text.push_str(&Self::paint(self.err_color, "36", &san(c)));
        }
        text.push('\n');
        nav_core::presentation::emit(true, &text);
    }
}

pub(crate) fn is_root() -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("NAV_TEST_ROOT").is_some() {
        return true;
    }
    crate::service::is_root()
}

/// True if `s` needs no quoting as a shell word (a leading `~` expands).
pub(crate) fn plain_word(s: &str) -> bool {
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-+@:,=~".contains(c))
}

/// `s` as one shell word, single-quoted unless plain.
pub(crate) fn shell_word(s: &str) -> String {
    if plain_word(s) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

pub(crate) enum ReceiptState {
    Missing,
    Unreadable(String),
    Found(Receipt),
}

pub(crate) fn load_receipt(env: &Who) -> ReceiptState {
    let path = env.receipt_path();
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ReceiptState::Missing,
        Err(e) => return ReceiptState::Unreadable(io_text(&e)),
    };
    if !meta.file_type().is_file() {
        return ReceiptState::Unreadable("not a regular file".into());
    }
    if meta.len() > RECEIPT_MAX {
        return ReceiptState::Unreadable("too large".into());
    }
    if !env.owned(&meta) {
        return ReceiptState::Unreadable("not owned by you".into());
    }
    if !env.within_home(path.parent().unwrap_or(&path)) {
        return ReceiptState::Unreadable("outside your home directory".into());
    }
    match fs::read(&path) {
        Ok(b) => match serde_json::from_slice::<Receipt>(&b) {
            Ok(r) if r.schema == 1 && Path::new(&r.binary_path).is_absolute() => {
                ReceiptState::Found(r)
            }
            Ok(_) => ReceiptState::Unreadable("unsupported contents".into()),
            Err(e) => ReceiptState::Unreadable(e.to_string()),
        },
        Err(e) => ReceiptState::Unreadable(io_text(&e)),
    }
}

pub(crate) fn sha256_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Whose files are being worked on: the invoking user, or under root the
/// `sudo` user (§8).
pub(crate) struct Who {
    pub(crate) root: bool,
    pub(crate) uid: Option<u32>,
    pub(crate) home: PathBuf,
    pub(crate) home_canon: PathBuf,
}

impl Who {
    pub(crate) fn receipt_path(&self) -> PathBuf {
        self.home.join(RECEIPT_REL)
    }

    /// `p` with the home directory shown as `~`, safe to print.
    pub(crate) fn show(&self, p: &Path) -> String {
        for h in [&self.home, &self.home_canon] {
            if let Ok(rest) = p.strip_prefix(h) {
                return san(&format!("~/{}", rest.display()));
            }
        }
        san(&p.display().to_string())
    }

    /// `p` as a shell word: `~/…` or bare when plain, else single-quoted.
    pub(crate) fn shell_arg(&self, p: &Path) -> String {
        for h in [&self.home, &self.home_canon] {
            if let Ok(rest) = p.strip_prefix(h) {
                let t = format!("~/{}", rest.display());
                if plain_word(&t) {
                    return t;
                }
            }
        }
        shell_word(&p.display().to_string())
    }

    /// `p` is inside the user's home, with symlinks resolved.
    pub(crate) fn within_home(&self, p: &Path) -> bool {
        fs::canonicalize(p).is_ok_and(|c| c.starts_with(&self.home_canon))
    }

    /// Under root, `meta` must belong to the invoking user.
    pub(crate) fn owned(&self, meta: &fs::Metadata) -> bool {
        !self.root || Some(meta.uid()) == self.uid
    }
}

/// The Homebrew formula name when `exe` sits in a `Cellar/<name>/…` path.
pub(crate) fn brew_formula(exe: &Path) -> Option<String> {
    let comps: Vec<_> = exe.components().collect();
    let i = comps.iter().position(|c| c.as_os_str() == "Cellar")?;
    let name = comps.get(i + 1)?.as_os_str().to_str()?;
    let plain = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.@+".contains(c));
    plain.then(|| name.to_string())
}

/// Name prefix of `update`'s scratch directory, `<prefix><pid>.<n>`.
pub(crate) const SCRATCH_PREFIX: &str = ".navctl-update.";
/// Name prefix of `update`'s staged receipt, `<prefix><pid>`.
pub(crate) const RECEIPT_TMP_PREFIX: &str = ".receipt.nav-update.";

/// Removes what a killed `update` left: its scratch directory in `bin_dir`
/// and its staged receipt. Only entries of the right type that this euid
/// owns and whose pid is gone (#338). Best effort. Call it before this
/// process stages anything: an entry with its own pid then counts as stale.
pub(crate) fn sweep_update_leftovers(who: &Who, bin_dir: &Path) {
    let receipt = who.receipt_path();
    let receipt_dir = receipt.parent().unwrap_or(&receipt);
    // SAFETY: geteuid and getpid take no arguments and never fail.
    let (euid, me) = unsafe { (libc::geteuid(), libc::getpid()) };
    for (dir, scratch) in [(bin_dir, true), (receipt_dir, false)] {
        let Ok(rd) = fs::read_dir(dir) else { continue };
        for e in rd.filter_map(Result::ok) {
            let Some(pid) = e
                .file_name()
                .to_str()
                .and_then(|n| leftover_pid(n, scratch))
            else {
                continue;
            };
            // DirEntry::metadata does not follow symlinks.
            let Ok(m) = e.metadata() else { continue };
            let kind_ok = if scratch { m.is_dir() } else { m.is_file() };
            if !kind_ok || m.uid() != euid || (pid != me && pid_alive(pid)) {
                continue;
            }
            let _ = if scratch {
                fs::remove_dir_all(e.path())
            } else {
                fs::remove_file(e.path())
            };
        }
    }
}

/// The pid in a scratch directory's or staged receipt's name.
fn leftover_pid(name: &str, scratch: bool) -> Option<libc::pid_t> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let pid = if scratch {
        let (pid, n) = name.strip_prefix(SCRATCH_PREFIX)?.split_once('.')?;
        digits(n).then_some(pid)?
    } else {
        name.strip_prefix(RECEIPT_TMP_PREFIX)?
    };
    digits(pid)
        .then(|| pid.parse().ok())
        .flatten()
        .filter(|&p| p > 0)
}

/// `pid` may exist: anything but `ESRCH` from `kill(pid, 0)` counts.
fn pid_alive(pid: libc::pid_t) -> bool {
    // SAFETY: signal 0 sends nothing; it only checks that the pid exists.
    let r = unsafe { libc::kill(pid, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colour_on_tty() {
        let ui = Ui {
            out_tty: true,
            out_color: true,
            err_color: true,
        };
        assert_eq!(Ui::paint(ui.out_color, "1", "x"), "\x1b[1mx\x1b[0m");
        assert_eq!(ui.cmd("sudo navctl"), "\x1b[36msudo navctl\x1b[0m");
        let plain = Ui {
            out_tty: false,
            out_color: false,
            err_color: false,
        };
        assert_eq!(plain.cmd("a b"), "a b");
        assert_eq!(Ui::paint(false, "1", "x"), "x");
    }

    #[test]
    fn leftover_names() {
        assert_eq!(leftover_pid(".navctl-update.42.7", true), Some(42));
        assert_eq!(leftover_pid(".receipt.nav-update.42", false), Some(42));
        for bad in [
            ".navctl-update.42",
            ".navctl-update.4x.7",
            ".navctl-update.0.7",
            ".navctl-update.42.",
        ] {
            assert_eq!(leftover_pid(bad, true), None, "{bad}");
        }
        assert_eq!(leftover_pid(".receipt.nav-update.+42", false), None);
    }

    #[test]
    fn sweep_dead_only() {
        let tmp = fs::canonicalize(std::env::temp_dir()).unwrap();
        let home = tmp.join(format!("nav-sweep-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let (bin, data) = (home.join(".local/bin"), home.join(".local/share/nav"));
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&data).unwrap();
        // No process has the first pid on macOS or Linux; the parent is live.
        // SAFETY: getppid takes no arguments and never fails.
        let (dead, live) = (2_000_000_000, unsafe { libc::getppid() });
        fs::create_dir_all(bin.join(format!("{SCRATCH_PREFIX}{dead}.1/stage"))).unwrap();
        fs::create_dir(bin.join(format!("{SCRATCH_PREFIX}{live}.1"))).unwrap();
        fs::write(bin.join(format!("{SCRATCH_PREFIX}{dead}.2")), "not a dir").unwrap();
        fs::write(data.join(format!("{RECEIPT_TMP_PREFIX}{dead}")), "").unwrap();
        fs::write(data.join(format!("{RECEIPT_TMP_PREFIX}{live}")), "").unwrap();
        let own = std::process::id();
        fs::write(data.join(format!("{RECEIPT_TMP_PREFIX}{own}")), "").unwrap();
        let who = Who {
            root: false,
            uid: None,
            home: home.clone(),
            home_canon: home.clone(),
        };
        sweep_update_leftovers(&who, &bin);
        let names = |d: &Path| {
            let mut v: Vec<String> = fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            v.sort();
            v
        };
        let mut want = vec![
            format!("{SCRATCH_PREFIX}{dead}.2"),
            format!("{SCRATCH_PREFIX}{live}.1"),
        ];
        want.sort();
        assert_eq!(names(&bin), want);
        assert_eq!(names(&data), [format!("{RECEIPT_TMP_PREFIX}{live}")]);
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn shell_words() {
        assert_eq!(shell_word("/a/b-c.d"), "/a/b-c.d");
        assert_eq!(shell_word("/a b"), "'/a b'");
        assert_eq!(shell_word("/a'b"), "'/a'\\''b'");
    }
}
