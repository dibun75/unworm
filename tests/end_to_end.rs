//! From a (fake) infection to a clean check, the way a user would do it.
#![cfg(unix)]

#[path = "../examples/fake_worm.rs"]
mod fake_worm;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn unworm(root: &Path, args: &[&str], answers: &str) -> (Option<i32>, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_unworm"));
    command.args(args).arg("--home").arg(root.join("home"));
    command.arg("--projects").arg(root.join("code"));
    if args[0] != "inventory" {
        command.arg("--advisories").arg(root.join("advisories"));
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The program may stop before it has read every answer.
    let _ = child.stdin.take().unwrap().write_all(answers.as_bytes());
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap();
    assert!(!text.contains("NOT-A-REAL"), "{text}");
    (out.status.code(), text)
}

fn fresh(name: &str) -> PathBuf {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&root);
    root
}

#[test]
fn from_infected_to_clean() {
    let root = fresh("end-to-end");
    fake_worm::plant(&root).unwrap();

    let (code, text) = unworm(&root, &["inventory"], "");
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("5 possible"), "{text}");

    let (code, text) = unworm(&root, &["check"], "");
    assert_eq!(code, Some(3), "{text}");
    assert!(text.contains("10 known worm sign(s), 0 item(s)"), "{text}");

    // Evidence is saved, then it stops until the startup entries are removed.
    let (_, text) = unworm(&root, &["respond", "--apply"], "y\nn\n");
    assert!(text.contains("can restart the worm"), "{text}");
    assert!(root.join("home/.config/gh-token-monitor").exists());

    fs::write(root.join("home/.zshrc"), "export EDITOR=vi\n").unwrap();
    fs::write(root.join("code/shop/.claude/settings.json"), "{}").unwrap();
    let (code, text) = unworm(&root, &["respond", "--apply"], &"y\n".repeat(20));
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("Still to do by hand"), "{text}");

    fs::remove_dir_all(root.join("code/shop/node_modules")).unwrap();
    fs::write(root.join("code/shop/package-lock.json"), "{}").unwrap();
    let (code, text) = unworm(&root, &["check"], "");
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("0 known"), "{text}");
}

#[test]
fn an_existing_folder_is_refused() {
    let root = fresh("existing");
    fs::create_dir_all(&root).unwrap();
    assert!(fake_worm::plant(&root).is_err());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
}
