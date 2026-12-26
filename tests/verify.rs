//! Uses fake `gh` and `npm` commands, so nothing leaves this machine.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn run(name: &str, gh: Option<&str>, npm: Option<&str>) -> (Option<i32>, String) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("verify")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("home")).unwrap();
    for (command, script) in [("gh", gh), ("npm", npm)] {
        if let Some(script) = script {
            let path = dir.join(command);
            fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    let out = Command::new(env!("CARGO_BIN_EXE_unworm"))
        .args(["inventory", "--verify"])
        .env("HOME", dir.join("home"))
        .env("PATH", &dir)
        .env("GH_TOKEN", "FAKE-SECRET-VALUE")
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8(out.stderr).unwrap();
    assert!(!text.contains("FAKE-SECRET-VALUE"), "{text}");
    (out.status.code(), text)
}

#[test]
fn working_logins() {
    let (code, text) = run(
        "working",
        Some(
            r#"[ -z "$GH_TOKEN" ] || exit 9
printf 'HTTP/2.0 200 OK\r\nX-Oauth-Scopes: repo, workflow\r\n\r\n{"login":"me"}'"#,
        ),
        Some(
            r#"case "$*" in
  *whoami) echo me ;;
  *profile*) echo '{"tfa":{"mode":"auth-only"},"email":"FAKE-SECRET-VALUE"}' ;;
esac"#,
        ),
    );
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("signed in as me, scopes: repo, workflow, no expiry date"));
    assert!(text.contains("NOT for publishing"), "{text}");
}

#[test]
fn refused_logins_do_not_show_provider_output() {
    let (code, text) = run(
        "refused",
        Some("echo 'gh: Bad credentials FAKE-SECRET-VALUE (HTTP 401)' >&2; exit 1"),
        Some("echo 'npm error code ENEEDAUTH FAKE-SECRET-VALUE' >&2; exit 1"),
    );
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("no longer accepts it") && text.contains("not signed in"));
}

#[test]
fn failures_are_not_called_safe() {
    let (code, text) = run("failing", None, Some("echo ENOTFOUND >&2; exit 1"));
    assert_eq!(code, Some(1), "{text}");
    assert_eq!(text.matches(" unknown ").count(), 2, "{text}");
}

#[test]
fn verify_is_only_for_your_own_home() {
    let out = Command::new(env!("CARGO_BIN_EXE_unworm"))
        .args(["inventory", "--verify", "--home", "/tmp"])
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
