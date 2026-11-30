//! `navctl update [--check] [--json]` (§8, §13): replaces a NAV-managed CLI
//! with the latest release, never downgrades, and rewrites the install
//! receipt last.
//!
//! Debug builds read test-only overrides: `NAV_TEST_ROOT` (act as root),
//! `NAV_TEST_LATEST` (the latest version, skipping the lookup) and
//! `NAV_TEST_RELEASE_BASE` (download from this `https` or `file` URL) and
//! `NAV_TEST_VERSION_MS` (the new binary's `--version` time limit).

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::exit;
use crate::lifecycle::{
    denied, io_text, is_root, load_receipt, san, sha256_file, shell_word, sweep_update_leftovers,
    Failure, Receipt, ReceiptState, Who, RECEIPT_TMP_PREFIX, SCRATCH_PREFIX,
};
use crate::ui::Ui;

const REPO: &str = "yatt-ze/Not-An-Anti-Virus";
/// Exact `--cert-identity` for `gh attestation verify` (§13).
const SIGNER: &str =
    "https://github.com/yatt-ze/Not-An-Anti-Virus/.github/workflows/release.yml@refs/heads/main";
const SCRIPT_URL: &str =
    "https://raw.githubusercontent.com/yatt-ze/Not-An-Anti-Virus/main/install.sh";
const REPORT_URL: &str = "https://github.com/yatt-ze/Not-An-Anti-Virus/security/advisories/new";
const CURL: &str = "/usr/bin/curl";
const TAR: &str = "/usr/bin/tar";
/// `gh` older than this matched `--signer-workflow` as a prefix (§13).
const MIN_GH: (u64, u64, u64) = (2, 102, 0);
const TARGETS: [&str; 2] = ["aarch64-apple-darwin", "x86_64-apple-darwin"];
const ARCHIVE_MAX: u64 = 256 * 1024 * 1024;
const SUMS_MAX: u64 = 1024 * 1024;

type Ver = (u64, u64, u64);

/// Parses exactly `X.Y.Z`, digits only.
fn parse_version(s: &str) -> Option<Ver> {
    let mut it = s.split('.');
    let mut next = || {
        let p = it.next()?;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse::<u64>().ok()
    };
    let v = (next()?, next()?, next()?);
    it.next().is_none().then_some(v)
}

/// The receipt as `install.sh` writes it: this field order and
/// `to_string_pretty` layout are a contract (§13).
#[derive(Serialize)]
struct ReceiptOut<'a> {
    schema: u32,
    version: &'a str,
    target: &'a str,
    binary_path: &'a str,
    binary_sha256: &'a str,
    path_edit: Option<&'a str>,
}

/// The receipt file's exact bytes.
fn render_receipt(r: &ReceiptOut) -> String {
    let mut s = serde_json::to_string_pretty(r).unwrap_or_default();
    s.push('\n');
    s
}

/// Everything one run knows: who, where the binary is, and how to print it.
struct Ctx {
    who: Who,
    exe: PathBuf,
}

impl Ctx {
    /// The command that reruns this subcommand, by name: the install puts
    /// navctl on `PATH`.
    fn rerun(&self, check: bool) -> String {
        let flag = if check { " --check" } else { "" };
        format!("navctl update{flag}")
    }

    fn install_dir_is_default(&self) -> bool {
        let dir = self.exe.parent();
        [&self.who.home, &self.who.home_canon]
            .iter()
            .any(|h| dir == Some(h.join(".local/bin").as_path()))
    }

    /// The install script one-liner, aimed at `dir` when it is not the default.
    fn script_cmd(&self, dir: Option<&Path>, force: bool) -> String {
        let mut env = String::new();
        if force {
            env.push_str("NAV_FORCE=1 ");
        }
        if let Some(d) = dir {
            env.push_str(&format!(
                "NAV_INSTALL_DIR={} ",
                shell_word(&d.to_string_lossy())
            ));
        }
        format!("curl -fsSL {SCRIPT_URL} | {env}sh")
    }

    /// Reinstalling a managed copy in place.
    fn reinstall_cmd(&self) -> String {
        let dir = (!self.install_dir_is_default()).then(|| self.exe.parent().unwrap_or(&self.exe));
        self.script_cmd(dir, false)
    }

    /// How to update a navctl this installer doesn't manage: its package
    /// manager, else the script (`NAV_FORCE=1` first where it would refuse).
    fn unmanaged_hint(&self) -> (String, String) {
        if let Some(name) = crate::lifecycle::brew_formula(&self.exe) {
            return ("Update it with:".into(), format!("brew upgrade {name}"));
        }
        if self.install_dir_is_default() {
            return (
                "Replace it with the latest release:".into(),
                self.script_cmd(None, true),
            );
        }
        // The script refuses to overwrite an unmanaged navctl in its target.
        let taken = fs::symlink_metadata(self.who.home.join(".local/bin/navctl")).is_ok();
        (
            format!(
                "To install the latest release in {} instead, run:",
                self.who.show(&self.who.home.join(".local/bin"))
            ),
            self.script_cmd(None, taken),
        )
    }
}

fn resolve_ctx() -> Result<Ctx, Failure> {
    let exe_raw = std::env::current_exe().map_err(|e| {
        Failure::new(
            format!("cannot locate navctl: {}", san(&io_text(&e))),
            "Nothing was changed. Rerun it by its full path.",
        )
    })?;
    let exe = fs::canonicalize(&exe_raw).unwrap_or(exe_raw);
    if is_root() {
        return Err(Failure::new(
            "update must not run as root",
            "Nothing was changed. Run it as your normal user:",
        )
        .cmd("navctl update".into()));
    }
    let home = match std::env::var_os("HOME").map(PathBuf::from) {
        Some(h) if h.is_absolute() => h,
        _ => {
            return Err(Failure::new(
                "HOME is not set to an absolute path",
                "Set HOME to your home directory and rerun.",
            ))
        }
    };
    let home_canon = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
    Ok(Ctx {
        who: Who {
            root: false,
            uid: None,
            home,
            home_canon,
        },
        exe,
    })
}

/// Download base for `version`, and the curl `--proto` allowing it.
fn release_base(version: &str) -> (String, &'static str) {
    #[cfg(debug_assertions)]
    if let Ok(b) = std::env::var("NAV_TEST_RELEASE_BASE") {
        return (b, "=https,file");
    }
    (
        format!("https://github.com/{REPO}/releases/download/v{version}"),
        "=https",
    )
}

/// Runs curl by absolute path, ignoring `.curlrc`; `Err` carries nothing
/// worth showing, since curl's own text is for terminals.
fn curl(args: &[&str], proto: &str) -> Result<Vec<u8>, ()> {
    let out = Command::new(CURL)
        .args(["-q", "--proto", proto, "--tlsv1.2", "-fsSL"])
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| ())?;
    out.status.success().then_some(out.stdout).ok_or(())
}

/// The newest published version, from the `releases/latest` redirect.
fn latest_version(ctx: &Ctx, check: bool) -> Result<String, Failure> {
    #[cfg(debug_assertions)]
    if let Ok(v) = std::env::var("NAV_TEST_LATEST") {
        return Ok(v);
    }
    let url = format!("https://github.com/{REPO}/releases/latest");
    let out = curl(
        &[
            "--connect-timeout",
            "20",
            "--max-time",
            "60",
            "-I",
            "-o",
            "/dev/null",
            "-w",
            "%{url_effective}",
            &url,
        ],
        "=https",
    )
    .map_err(|()| {
        Failure::new(
            "could not look up the latest release",
            "Nothing was changed. Check your connection, then run:",
        )
        .cmd(ctx.rerun(check))
    })?;
    let url = String::from_utf8_lossy(&out).into_owned();
    let tag = url.rsplit('/').next().unwrap_or("");
    let ver = tag.strip_prefix('v').unwrap_or(tag);
    if parse_version(ver).is_none() {
        return Err(Failure::new(
            "unexpected latest-release URL",
            "Nothing was changed. Install a specific version with:",
        )
        .cmd(format!("curl -fsSL {SCRIPT_URL} | NAV_VERSION=X.Y.Z sh")));
    }
    Ok(ver.to_string())
}

/// A temp directory inside the binary's own directory (same filesystem, so
/// the final rename is atomic), removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn create(dir: &Path) -> std::io::Result<Scratch> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let p = dir.join(format!("{SCRATCH_PREFIX}{}.{nanos}", std::process::id()));
        let mut b = fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(&p)?;
        Ok(Scratch(p))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A release asset that failed a check: nothing was changed and the user
/// should report it.
fn bad_download(msg: String) -> Failure {
    Failure::new(
        msg,
        "Nothing was changed. Don't use this download; please report it at:",
    )
    .cmd(REPORT_URL.into())
}

fn is_hex_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Checks the archive against the one `SHA256SUMS` line naming `asset`.
fn verify_checksum(sums: &Path, archive: &Path, asset: &str) -> Result<(), Failure> {
    let text =
        fs::read_to_string(sums).map_err(|_| bad_download("SHA256SUMS is not text".into()))?;
    let mut wants = text.lines().filter_map(|l| {
        let mut f = l.split_whitespace();
        match (f.next(), f.next(), f.next()) {
            (Some(h), Some(n), None) if n == asset => Some(h),
            _ => None,
        }
    });
    let (Some(want), None) = (wants.next(), wants.next()) else {
        return Err(bad_download(format!(
            "SHA256SUMS must list {asset} exactly once"
        )));
    };
    let got = sha256_file(archive).map_err(|e| {
        Failure::new(
            format!("could not read the download: {}", san(&io_text(&e))),
            "Nothing was changed. Check the disk, then rerun.",
        )
    })?;
    if !is_hex_digest(want) || !want.eq_ignore_ascii_case(&got) {
        return Err(Failure::new(
            format!("checksum mismatch for {asset}"),
            "Nothing was changed. Try again, and if it keeps happening, report it at:",
        )
        .cmd(REPORT_URL.into()));
    }
    Ok(())
}

/// What the attestation check did.
enum Attest {
    Verified,
    /// Not run; the text says what would enable it.
    Skipped(String),
}

fn attest(archive: &Path) -> Result<Attest, Failure> {
    let skip = |why: &str| Ok(Attest::Skipped(why.to_string()));
    let version = Command::new("gh")
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let Ok(version) = version else {
        return skip(&format!(
            "install gh {}.{}.{}+ to also verify the build attestation",
            MIN_GH.0, MIN_GH.1, MIN_GH.2
        ));
    };
    let text = String::from_utf8_lossy(&version.stdout).into_owned();
    let mut words = text.lines().next().unwrap_or("").split_whitespace();
    let ghver = match (words.next(), words.next(), words.next()) {
        (Some("gh"), Some("version"), Some(v)) if version.status.success() => parse_version(v),
        _ => None,
    };
    let Some(ghver) = ghver else {
        return skip(&format!(
            "install a stable gh {}.{}.{}+ to also verify the build attestation",
            MIN_GH.0, MIN_GH.1, MIN_GH.2
        ));
    };
    if ghver < MIN_GH {
        return skip(&format!(
            "gh {}.{}.{} is older than {}.{}.{}; install a newer one to also verify the build attestation",
            ghver.0, ghver.1, ghver.2, MIN_GH.0, MIN_GH.1, MIN_GH.2
        ));
    }
    let logged_in = Command::new("gh")
        .args(["auth", "status"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !logged_in {
        return skip("run gh auth login to also verify the build attestation");
    }
    let ok = Command::new("gh")
        .args(["attestation", "verify"])
        .arg(archive)
        .args(["--repo", REPO, "--cert-identity", SIGNER])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        let name = archive.file_name().unwrap_or_default().to_string_lossy();
        return Err(Failure::new(
            format!("could not verify the build attestation for {}", san(&name)),
            "Nothing was changed. Check gh auth status and your network, then try again; if it keeps failing, report it at:",
        )
        .cmd(REPORT_URL.into()));
    }
    Ok(Attest::Verified)
}

/// Unpacks `navctl` from the archive into `stage` and returns its path.
fn extract(archive: &Path, stage: &Path, asset: &str) -> Result<PathBuf, Failure> {
    let list = Command::new(TAR)
        .arg("-tzf")
        .arg(archive)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    match list {
        Ok(o) if o.status.success() && o.stdout.trim_ascii_end() == b"navctl" => {}
        _ => return Err(bad_download(format!("unexpected contents in {asset}"))),
    }
    fs::create_dir(stage).map_err(|e| {
        Failure::new(
            format!("could not extract {asset}: {}", san(&io_text(&e))),
            "Nothing was changed.",
        )
    })?;
    let ok = Command::new(TAR)
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(stage)
        .arg("navctl")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        return Err(Failure::new(
            format!("could not extract {asset}"),
            "Nothing was changed.",
        ));
    }
    let bin = stage.join("navctl");
    match fs::symlink_metadata(&bin) {
        Ok(m) if m.file_type().is_file() => Ok(bin),
        _ => Err(bad_download(format!(
            "navctl in {asset} is not a regular file"
        ))),
    }
}

/// Runs the new binary's `--version` (4 KiB of output, 10 s for the whole
/// run) and returns what it printed; `None` if it failed or ran over.
fn reported_version(bin: &Path) -> Option<String> {
    #[allow(unused_mut)]
    let mut limit = Duration::from_secs(10);
    #[cfg(debug_assertions)]
    if let Some(ms) = std::env::var("NAV_TEST_VERSION_MS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        limit = Duration::from_millis(ms);
    }
    let deadline = Instant::now() + limit;
    let mut child = Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stdout).take(4096).read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let left = deadline.saturating_duration_since(Instant::now());
    let buf = rx.recv_timeout(left.max(Duration::from_millis(100))).ok()?;
    status
        .success()
        .then(|| String::from_utf8_lossy(&buf).trim_end().to_string())
}

/// Writes `data` to `path` through a new file with mode 0600; the caller
/// renames it into place.
fn write_new(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

/// The managed install this run would replace.
struct Managed<'a> {
    receipt: &'a Receipt,
    target: &'a str,
}

/// Why `exe` is not managed by the receipt state, as a failure with the
/// command that would update it instead.
fn require_managed<'a>(ctx: &Ctx, state: &'a ReceiptState) -> Result<Managed<'a>, Failure> {
    let (why, hint) = match state {
        ReceiptState::Found(r) if Path::new(&r.binary_path) == ctx.exe => {
            if !TARGETS.contains(&r.target.as_str()) {
                return Err(Failure::new(
                    format!(
                        "the install receipt names an unsupported target ({})",
                        san(&r.target)
                    ),
                    "Nothing was changed. Reinstall with:",
                )
                .cmd(ctx.reinstall_cmd()));
            }
            return Ok(Managed {
                receipt: r,
                target: &r.target,
            });
        }
        ReceiptState::Found(r) => {
            let other = Path::new(&r.binary_path);
            if fs::symlink_metadata(other).is_ok_and(|m| m.file_type().is_file()) {
                return Err(Failure::new(
                    format!(
                        "this navctl isn't the one the NAV installer manages ({})",
                        ctx.who.show(other)
                    ),
                    "Update that one with:",
                )
                .cmd(format!("{} update", ctx.who.shell_arg(other))));
            }
            (
                format!(
                    "the install receipt is for {}, which is gone",
                    ctx.who.show(other)
                ),
                ctx.unmanaged_hint(),
            )
        }
        ReceiptState::Unreadable(w) => (
            format!(
                "{} couldn't be read ({})",
                ctx.who.show(&ctx.who.receipt_path()),
                san(w)
            ),
            ctx.unmanaged_hint(),
        ),
        ReceiptState::Missing => (
            "navctl wasn't installed by the NAV installer".to_string(),
            ctx.unmanaged_hint(),
        ),
    };
    Err(Failure::new(format!("{why}, so update can't replace it"), hint.0).cmd(hint.1))
}

/// `require_managed`, then the receipt's hash must match the binary: the
/// checks `update` makes before touching anything.
fn require_current<'a>(ctx: &Ctx, state: &'a ReceiptState) -> Result<Managed<'a>, Failure> {
    let managed = require_managed(ctx, state)?;
    let exe = &ctx.exe;
    match sha256_file(exe) {
        Ok(h) if h == managed.receipt.binary_sha256 => Ok(managed),
        Ok(_) => Err(Failure::new(
            format!("{} was modified since it was installed", ctx.who.show(exe)),
            "Nothing was changed. Reinstall it with:",
        )
        .cmd(ctx.reinstall_cmd())),
        Err(e) => Err(Failure::new(
            format!(
                "could not read {}: {}",
                ctx.who.show(exe),
                san(&io_text(&e))
            ),
            "Nothing was changed. Fix that, then run:",
        )
        .cmd(ctx.rerun(false))),
    }
}

fn arrow(ui: &Ui) -> &'static str {
    if ui.out_tty {
        "→"
    } else {
        "->"
    }
}

/// `--check`: reports the versions and, when newer, how to update.
fn run_check(ctx: &Ctx, ui: &Ui, json: bool, cur: Ver, latest: &str, lv: Ver) {
    let version = env!("CARGO_PKG_VERSION");
    let available = lv > cur;
    if json {
        nav_core::raw_println!(
            "{}",
            serde_json::json!({
                "current": version,
                "latest": latest,
                "update_available": available,
            })
        );
        return;
    }
    if available {
        let state = load_receipt(&ctx.who);
        let (next, cmd) = match require_current(ctx, &state) {
            Ok(_) => ("Update with:".to_string(), ctx.rerun(false)),
            Err(f) => (f.next, f.cmd.unwrap_or_default()),
        };
        ui.head(&format!(
            "navctl {latest} is available (you have {version})"
        ));
        ui.out(&format!("{next} {}", ui.cmd(&cmd)));
    } else {
        up_to_date(ui, version, cur, latest, lv);
    }
}

fn up_to_date(ui: &Ui, version: &str, cur: Ver, latest: &str, lv: Ver) {
    if lv == cur {
        ui.out(&format!("navctl {version} is already up to date."));
    } else {
        ui.out(&format!(
            "navctl {version} is newer than the latest release ({latest})."
        ));
    }
}

fn execute(ui: &Ui, check: bool, json: bool) -> Result<(), Failure> {
    let ctx = resolve_ctx()?;
    let version = env!("CARGO_PKG_VERSION");
    let cur = parse_version(version).ok_or_else(|| {
        Failure::new(
            format!("this navctl's version ({version}) isn't X.Y.Z"),
            "Nothing was changed. Reinstall with:",
        )
        .cmd(ctx.reinstall_cmd())
    })?;
    let latest = latest_version(&ctx, check)?;
    let lv = parse_version(&latest).ok_or_else(|| {
        Failure::new(
            "unexpected latest-release version",
            "Nothing was changed. Try again later.",
        )
    })?;
    if check {
        run_check(&ctx, ui, json, cur, &latest, lv);
        return Ok(());
    }
    if lv <= cur {
        up_to_date(ui, version, cur, &latest, lv);
        return Ok(());
    }

    let state = load_receipt(&ctx.who);
    let managed = require_current(&ctx, &state)?;
    let r = managed.receipt;
    let exe = &ctx.exe;
    let dir = exe.parent().unwrap_or(exe);
    sweep_update_leftovers(&ctx.who, dir);
    let scratch = Scratch::create(dir).map_err(|e| {
        let next = if denied(&e) {
            format!(
                "Nothing was changed. Fix the permissions on {}, then run:",
                ctx.who.show(dir)
            )
        } else {
            "Nothing was changed. Fix that, then run:".into()
        };
        Failure::new(
            format!(
                "cannot write to {}: {}",
                ctx.who.show(dir),
                san(&io_text(&e))
            ),
            next,
        )
        .cmd(ctx.rerun(false))
    })?;

    ui.head(&format!("Updating navctl {version} {} {latest}", arrow(ui)));
    let asset = format!("navctl-{latest}-{}.tar.gz", managed.target);
    let (base, proto) = release_base(&latest);
    let archive = scratch.0.join(&asset);
    let sums = scratch.0.join("SHA256SUMS");
    let fetch = |name: &str, dest: &Path, max: u64| {
        let max = max.to_string();
        curl(
            &[
                "--connect-timeout",
                "20",
                "--max-time",
                "900",
                "--max-filesize",
                &max,
                "-o",
                &dest.to_string_lossy(),
                &format!("{base}/{name}"),
            ],
            proto,
        )
        .map(|_| ())
        .map_err(|()| {
            Failure::new(
                format!("could not download {name}"),
                "Nothing was changed. Check your connection, then run:",
            )
            .cmd(ctx.rerun(false))
        })
    };
    fetch(&asset, &archive, ARCHIVE_MAX)?;
    fetch("SHA256SUMS", &sums, SUMS_MAX)?;
    let size = fs::metadata(&archive).map_or(0, |m| m.len());
    ui.step(&format!(
        "Downloaded {}",
        Ui::paint(ui.out_color, "2", &format!("({:.1} MB)", size as f64 / 1e6))
    ));
    verify_checksum(&sums, &archive, &asset)?;
    ui.step("Verified SHA-256 checksum");
    match attest(&archive)? {
        Attest::Verified => ui.step("Verified build attestation"),
        Attest::Skipped(why) => ui.note(&format!("Only the checksum was checked ({why})")),
    }
    let staged = extract(&archive, &scratch.0.join("stage"), &asset)?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).map_err(|e| {
        Failure::new(
            format!("could not prepare the download: {}", san(&io_text(&e))),
            "Nothing was changed.",
        )
    })?;
    let reported = reported_version(&staged);
    if reported.as_deref() != Some(&format!("navctl {latest}")) {
        return Err(match reported {
            Some(got) => bad_download(format!(
                "downloaded navctl reports '{}', expected 'navctl {latest}'",
                san(&got)
            )),
            None => Failure::new("the downloaded navctl does not run", "Nothing was changed."),
        });
    }
    let sha = sha256_file(&staged).map_err(|e| {
        Failure::new(
            format!("could not read the download: {}", san(&io_text(&e))),
            "Nothing was changed.",
        )
    })?;

    // The new receipt is staged first so that nothing after the binary
    // rename can fail for want of space or permission.
    let receipt_path = ctx.who.receipt_path();
    let binary_path = exe.to_string_lossy();
    let text = render_receipt(&ReceiptOut {
        schema: 1,
        version: &latest,
        target: managed.target,
        binary_path: &binary_path,
        binary_sha256: &sha,
        path_edit: r.path_edit.as_deref(),
    });
    let receipt_tmp =
        receipt_path.with_file_name(format!("{RECEIPT_TMP_PREFIX}{}", std::process::id()));
    write_new(&receipt_tmp, text.as_bytes()).map_err(|e| {
        let _ = fs::remove_file(&receipt_tmp);
        let shown = ctx.who.show(receipt_path.parent().unwrap_or(&receipt_path));
        let next = if denied(&e) {
            format!("Nothing was changed. Fix the permissions on {shown}, then run:")
        } else {
            "Nothing was changed. Fix that, then run:".into()
        };
        Failure::new(
            format!("cannot write the install receipt: {}", san(&io_text(&e))),
            next,
        )
        .cmd(ctx.rerun(false))
    })?;
    let drop_tmp = |_: &Failure| {
        let _ = fs::remove_file(&receipt_tmp);
    };

    // Keep the old binary reachable until the receipt is in place.
    let backup = scratch.0.join("old");
    if let Err(e) = fs::hard_link(exe, &backup).or_else(|_| fs::copy(exe, &backup).map(|_| ())) {
        let f = Failure::new(
            format!(
                "could not back up the current navctl: {}",
                san(&io_text(&e))
            ),
            "Nothing was changed. Fix that, then run:",
        )
        .cmd(ctx.rerun(false));
        drop_tmp(&f);
        return Err(f);
    }
    if let Err(e) = fs::rename(&staged, exe) {
        let next = if denied(&e) {
            format!(
                "Nothing was changed. Fix the permissions on {}, then run:",
                ctx.who.show(dir)
            )
        } else {
            "Nothing was changed. Fix that, then run:".into()
        };
        let f = Failure::new(
            format!(
                "could not replace {}: {}",
                ctx.who.show(exe),
                san(&io_text(&e))
            ),
            next,
        )
        .cmd(ctx.rerun(false));
        drop_tmp(&f);
        return Err(f);
    }
    if let Err(e) = fs::rename(&receipt_tmp, &receipt_path) {
        let _ = fs::remove_file(&receipt_tmp);
        let restored = fs::rename(&backup, exe).is_ok();
        let msg = format!("could not write the install receipt: {}", san(&io_text(&e)));
        return Err(if restored {
            Failure::new(msg, "The old navctl was restored. Fix that, then run:")
                .cmd(ctx.rerun(false))
        } else {
            Failure::new(
                msg,
                "The new navctl is in place but the receipt is stale. Reinstall with:",
            )
            .cmd(ctx.reinstall_cmd())
        });
    }
    ui.step(&format!("Replaced {}", ctx.who.show(exe)));
    ui.out("");
    ui.head(&format!("Updated navctl {version} {} {latest}", arrow(ui)));
    Ok(())
}

pub fn run(check: bool, json: bool) -> ExitCode {
    let ui = Ui::detect();
    match execute(&ui, check, json) {
        Ok(()) => exit::code(exit::CLEAN),
        Err(f) => {
            ui.error(&f);
            exit::code(exit::OPERATIONAL_ERROR)
        }
    }
}
