//! Uses a fake `gh`, so nothing leaves this machine.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

const FAKE_GH: &str = r#"#!/bin/sh
for path; do :; done
echo "$*" >> "$(dirname "$0")/calls"
case "$path" in
  user) echo '{"login":"me"}' ;;
  user/keys*) echo '[{"title":"new key","created_at":"2026-12-10T00:00:00Z"}]'
              echo '[{"title":"old key","created_at":"2020-01-01T00:00:00Z"}]' ;;
  user/gpg_keys*) echo 'gh: needs the read:gpg_key scope (HTTP 404)' >&2; exit 1 ;;
  users/me/events*) echo '[
    {"type":"PushEvent","created_at":"2026-12-11T00:00:00Z","repo":{"name":"me/app"}},
    {"type":"PushEvent","created_at":"2026-12-12T00:00:00Z","repo":{"name":"me/app"}},
    {"type":"PublicEvent","created_at":"2026-12-13T00:00:00Z","repo":{"name":"me/secret"}},
    {"type":"PublicEvent","created_at":"2026-11-01T00:00:00Z","repo":{"name":"me/before"}}]' ;;
  user/repos*) echo '[
    {"full_name":"me/x","description":"Sha1-Hulud: The Second Coming","owner":{"login":"me"},
     "created_at":"2026-12-14T00:00:00Z","pushed_at":"2020-01-01T00:00:00Z","updated_at":"2020-01-01T00:00:00Z"},
    {"full_name":"me/app","owner":{"login":"me"},"permissions":{"admin":true},
     "created_at":"2020-01-01T00:00:00Z","pushed_at":"2026-12-12T00:00:00Z"}]' ;;
  repos/me/app/commits*) echo '[{"sha":"abcdef0123","author":null,
     "commit":{"committer":{"date":"2026-12-12T00:00:00Z"}}}]' ;;
  repos/me/app/hooks*) echo '[{"created_at":"2026-12-12T00:00:00Z",
     "config":{"url":"https://x.invalid/FAKE-SECRET-VALUE"}}]' ;;
  repos/me/app/actions/runners*) echo '{"runners":[{"name":"SHA1HULUD"}]}' ;;
  search/commits*user:me*) echo '{"items":[
    {"sha":"1234567890","repository":{"full_name":"me/x"},
     "commit":{"message":"DontRevokeOrItGoesBoom:FAKE-SECRET-VALUE","committer":{"date":"2026-12-07T00:00:00Z"}}},
    {"sha":"7654321000","repository":{"full_name":"me/notes"},
     "commit":{"message":"Write about DontRevokeOrItGoesBoom","committer":{"date":"2026-12-07T00:00:00Z"}}}]}' ;;
  *) echo '[]' ;;
esac
"#;

#[test]
fn lists_activity_using_only_get_requests() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("audit");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let gh = dir.join("gh");
    fs::write(&gh, FAKE_GH).unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_unworm"))
        .args(["audit", "--github", "--since", "2026-12-01"])
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let errors = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(3), "{text}{errors}");
    for expected in [
        "new key",
        "2 push(es) to me/app",
        "me/secret was made public",
        "me/x is named or described like a worm's",
        "workflow changed in me/app by unknown, commit abcdef0",
        "webhook added to me/app",
        "\"SHA1HULUD\" is registered",
        "commit 1234567 in me/x holds a stolen token",
    ] {
        assert!(text.contains(expected), "{expected}\n{text}");
    }
    for unexpected in ["old key", "me/before", "FAKE-SECRET-VALUE", "me/notes"] {
        assert!(!text.contains(unexpected), "{unexpected}\n{text}");
    }
    assert!(errors.contains("GPG keys") && !errors.contains("older activity"));

    let calls = fs::read_to_string(dir.join("calls")).unwrap();
    assert!(calls.lines().all(|c| c.contains("--method GET")), "{calls}");
}

#[test]
fn needs_an_explicit_opt_in() {
    for args in [
        &["audit"][..],
        &["audit", "--since", "2026-12-01"],
        &["audit", "--github", "--since", "soon"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_unworm"))
            .args(args)
            .env("PATH", "/nonexistent")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
    }
}
