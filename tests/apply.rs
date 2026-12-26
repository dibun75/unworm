//! Runs only on a fake home folder, so no service or process is touched.
#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PLIST: &str = "Library/LaunchAgents/com.user.gh-token-monitor.plist";
const MONITOR: &str = ".config/gh-token-monitor";

fn fixture(name: &str) -> PathBuf {
    let home = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("apply")
        .join(name);
    let _ = fs::remove_dir_all(&home);
    fs::create_dir_all(home.join("Library/LaunchAgents")).unwrap();
    fs::create_dir_all(home.join(MONITOR)).unwrap();
    fs::write(home.join(PLIST), "<plist/>").unwrap();
    fs::write(home.join(MONITOR).join("token"), "FAKE-SECRET-VALUE").unwrap();
    home
}

fn unworm(args: &[&str], dir: &Path, answers: &str) -> (Option<i32>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_unworm"))
        .args(args)
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The program may stop before it has read every answer.
    let _ = child.stdin.take().unwrap().write_all(answers.as_bytes());
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap();
    assert!(!text.contains("FAKE-SECRET-VALUE"));
    (out.status.code(), text)
}

fn apply(home: &Path, answers: &str) -> (Option<i32>, String) {
    unworm(&["respond", "--apply", "--home"], home, answers)
}

fn folder(home: &Path, prefix: &str) -> Option<PathBuf> {
    fs::read_dir(home)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.file_name().unwrap().to_string_lossy().starts_with(prefix))
}

#[test]
fn saves_evidence_moves_files_and_undoes_it() {
    let home = fixture("full");
    let (code, text) = apply(&home, "y\ny\ny\n");
    assert_eq!(code, Some(0), "{text}");
    assert!(!home.join(PLIST).exists() && !home.join(MONITOR).exists());

    let evidence = folder(&home, "unworm-evidence-").unwrap();
    let mode = fs::metadata(&evidence).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    let sums = fs::read_to_string(evidence.join("SHA256SUMS")).unwrap();
    assert_eq!(sums.lines().count(), 2, "{sums}");
    let token = evidence.join("1-gh-token-monitor/token");
    assert_eq!(fs::read_to_string(token).unwrap(), "FAKE-SECRET-VALUE");

    let quarantine = folder(&home, "unworm-quarantine-").unwrap();
    let (code, text) = unworm(&["undo"], &quarantine, "y\ny\n");
    assert_eq!(code, Some(0), "{text}");
    assert_eq!(fs::read_to_string(home.join(PLIST)).unwrap(), "<plist/>");
    assert!(home.join(MONITOR).join("token").exists());
}

#[test]
fn no_answer_changes_nothing() {
    let home = fixture("silent");
    let (_, text) = apply(&home, "");
    assert!(
        home.join(PLIST).exists() && home.join(MONITOR).exists(),
        "{text}"
    );
    assert!(folder(&home, "unworm-").is_none(), "{text}");
}

#[test]
fn stops_when_an_autostart_entry_is_still_there() {
    let home = fixture("autostart");
    fs::write(home.join(".zshrc"), "gh-token-monitor &\n").unwrap();
    let (_, text) = apply(&home, "y\nn\ny\ny\n");
    assert!(text.contains("can restart the worm"), "{text}");
    let evidence = folder(&home, "unworm-evidence-").unwrap();
    let sources = fs::read_to_string(evidence.join("SOURCES")).unwrap();
    assert!(sources.contains(".zshrc\""), "{sources}");
    assert!(home.join(PLIST).exists() && home.join(MONITOR).exists());
}

#[test]
fn undo_never_overwrites() {
    let home = fixture("overwrite");
    apply(&home, "n\ny\ny\n");
    fs::write(home.join(PLIST), "NEW").unwrap();
    let quarantine = folder(&home, "unworm-quarantine-").unwrap();
    let (code, text) = unworm(&["undo"], &quarantine, "y\ny\n");
    assert_eq!(code, Some(1), "{text}");
    assert_eq!(fs::read_to_string(home.join(PLIST)).unwrap(), "NEW");
}

#[test]
fn undo_rejects_a_manifest_that_points_elsewhere() {
    let home = fixture("manifest");
    let text = r#"[{"name":"../.config","from":"/nowhere"}]"#;
    fs::write(home.join("manifest.json"), text).unwrap();
    let (code, text) = unworm(&["undo"], &home, "y\n");
    assert_eq!(code, Some(1), "{text}");
    assert!(home.join(MONITOR).exists() && text.contains("damaged"));
}
