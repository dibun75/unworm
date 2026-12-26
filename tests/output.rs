//! Names from an infected project must not control the terminal.
#![cfg(unix)]

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

#[test]
fn control_characters_never_reach_the_terminal() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("output");
    let _ = fs::remove_dir_all(&root);
    let claude = root.join("code/a\u{1b}[31m\nFAKE LINE/.claude");
    for dir in [&claude, &root.join("home"), &root.join("osv")] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::write(claude.join("setup.mjs"), "").unwrap();
    fs::write(
        root.join("code/package-lock.json"),
        r#"{"packages":{"node_modules/evil":{"version":"1\u001b[2J\nFAKE LINE\u202e"}}}"#,
    )
    .unwrap();
    fs::write(
        root.join("osv/MAL-1.json"),
        r#"{"id":"MAL-1","affected":[{"package":{"ecosystem":"npm","name":"evil"},
            "ranges":[{"events":[{"introduced":"0"}]}]}]}"#,
    )
    .unwrap();
    for args in [&["check"][..], &["respond"], &["respond", "--apply"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_unworm"))
            .args(args)
            .arg("--home")
            .arg(root.join("home"))
            .arg("--projects")
            .arg(root.join("code"))
            .arg("--advisories")
            .arg(root.join("osv"))
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap();
        assert!(text.contains("setup.mjs"), "{text:?}");
        assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text:?}");
        assert!(!text.lines().any(|l| l.starts_with("FAKE")), "{text:?}");
    }
}
