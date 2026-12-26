//! Uses a fake `npm`, so nothing leaves this machine.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

const FAKE_NPM: &str = r#"#!/bin/sh
echo "$*" >> "$HOME/calls"
case "$*" in
  *" whoami "*) echo '"me"' ;;
  *" access list packages me "*) echo '{"mine":"read-write","one":"read-write","theirs":"read-only","gone":"read-write"}' ;;
  *" view mine name "*) echo '{"name":"mine","versions":["1.0.0","1.0.1","1.0.2"],"time":{
     "created":"2026-12-20T00:00:00Z","modified":"2026-12-20T00:00:00Z","1.0.0":"2020-01-01T00:00:00Z",
     "1.0.1":"2026-12-10T00:00:00Z","1.0.2":"2026-12-11T00:00:00Z","1.0.3":"2026-12-12T00:00:00Z"}}' ;;
  *" view one name "*) echo '{"name":"one","versions":["0.0.0-stage","2.0.0"],"time":{"0.0.0-stage":"2026-12-13T00:00:00Z","2.0.0":"2026-12-13T00:00:00Z"}}' ;;
  *" view gone "*) echo 'npm error code E404 FAKE-SECRET-VALUE' >&2; exit 1 ;;
  *" view mine@1.0.1 "*) echo '{"version":"1.0.1","_npmUser":"me <FAKE-SECRET-VALUE>"}' ;;
  *" view mine@1.0.2 "*) echo '{"version":"1.0.2","_npmUser":"x <y>","scripts":{"preinstall":"node setup_bun.js"}}' ;;
  *" view one@2.0.0 "*) echo '{"version":"2.0.0","scripts":{"postinstall":"node build.js","test":"x"}}' ;;
  *" view one@0.0.0-stage "*) echo '{"version":"0.0.0-stage","_npmUser":"me <x>"}' ;;
  *" token list "*) echo '[{"name":"ci","token":"FAKE-SECRET-VALUE","created":"2026-12-14T00:00:00Z"},
     {"name":"old","created":"2020-01-01T00:00:00Z"}]' ;;
  *) exit 1 ;;
esac
"#;

#[test]
fn lists_published_versions_and_tokens() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("audit-npm");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("npm"), FAKE_NPM).unwrap();
    fs::set_permissions(dir.join("npm"), fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_unworm"))
        .args(["audit", "--npm", "--since", "2026-12-01"])
        .env("HOME", &dir)
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let errors = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(3), "{text}{errors}");
    for expected in [
        "mine@1.0.1 published by me\n",
        "KNOWN SIGN mine@1.0.2 published by x, with an install script used by a worm",
        "mine 1.0.3 appeared, and is not available now",
        "one@2.0.0 published by unknown, runs code when installed",
        "access token \"ci\" created",
        "one@0.0.0-stage published by me, the version npm uses as a placeholder",
        "6 item(s)",
    ] {
        assert!(text.contains(expected), "{expected}\n{text}");
    }
    assert!(errors.contains("gone: npm failed with E404"), "{errors}");
    assert!(!(text + &errors).contains("FAKE-SECRET-VALUE"));

    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    for call in calls.lines() {
        assert!(call.contains("--registry=https://registry.npmjs.org/"));
        let reads = [" whoami ", " access list ", " view ", " token list "];
        assert!(reads.iter().any(|r| call.contains(r)), "{call}");
    }
}
