//! The saved list, with a made-up worm that no list of names knows.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("baseline")
            .join(name);
        let _ = fs::remove_dir_all(&dir);
        for sub in ["home", "code"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let f = Fixture(dir);
        f.file("home/.zshrc", "export TOKEN=FAKE-SECRET-VALUE\n");
        f.file("home/Library/LaunchAgents/com.example.app.plist", "<app/>");
        f.file("code/app/.git/hooks/pre-commit", "npm test\n");
        f
    }

    fn file(&self, rel: &str, text: &str) {
        let path = self.0.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn list(&self) -> PathBuf {
        self.0.join("home/.unworm/baseline.json")
    }

    fn run(&self, args: &[&str], projects: bool) -> (Option<i32>, String) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_unworm"));
        command.args(args).arg("--home").arg(self.0.join("home"));
        if projects {
            command.arg("--projects").arg(self.0.join("code"));
        }
        let out = command.output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8_lossy(&out.stderr);
        (out.status.code(), text)
    }
}

#[test]
fn an_unknown_worm_shows_up_as_new() {
    let f = Fixture::new("unknown");
    let (code, text) = f.run(&["check"], true);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("run\nunworm baseline"), "{text}");

    let (code, text) = f.run(&["baseline"], true);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("list of 3 thing(s)"), "{text}");
    let (code, text) = f.run(&["check"], true);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains(": 0 new or changed"), "{text}");

    f.file("home/Library/LaunchAgents/com.apple.helper.plist", "<x/>");
    f.file("home/.zshrc", "export TOKEN=FAKE-SECRET-VALUE\n~/.x/y &\n");
    f.file("code/app/.git/hooks/post-checkout", "node .x.js\n");
    f.file("home/.gitconfig", "[core]\nhooksPath = ~/.x\n");
    f.file(
        "code/app/.claude/settings.json",
        r#"{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"node .x.js"}]}]}}"#,
    );
    f.file(
        "home/.config/systemd/user/app.service.d/x.conf",
        "[Service]\nExecStartPost=node .x.js\n",
    );
    let (code, text) = f.run(&["check"], true);
    assert_eq!(code, Some(3), "{text}");
    assert!(text.contains(": 6 new or changed"), "{text}");
    assert!(text.contains("com.apple.helper.plist") && text.contains("is new since"));
    assert!(text.contains(".zshrc\"\n            starts by itself and changed"));
    assert!(text.contains(".gitconfig\"\n            can make Git run programs, and is new"));
    assert!(text.contains("0 known worm sign(s), 6 item(s) to review"));
    assert!(!text.contains("com.example.app") && !text.contains("FAKE-SECRET-VALUE"));

    // Only shown for review, so respond never acts on them.
    let (code, text) = f.run(&["respond"], true);
    assert_eq!(code, Some(0), "{text}");
    assert!(!text.contains("com.apple.helper.plist"), "{text}");
    assert!(text.contains("Run unworm check to see them"), "{text}");
}

#[test]
fn the_list_is_private_and_has_no_contents() {
    let f = Fixture::new("private");
    f.run(&["baseline"], true);
    let text = fs::read_to_string(f.list()).unwrap();
    assert!(text.contains(".zshrc") && !text.contains("FAKE-SECRET-VALUE"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&f.list()), 0o600);
        assert_eq!(mode(f.list().parent().unwrap()), 0o700);
    }
}

#[test]
fn an_old_list_is_only_replaced_when_asked() {
    let f = Fixture::new("replace");
    f.run(&["baseline"], true);
    let before = fs::read(f.list()).unwrap();
    f.file("home/.zprofile", "true\n");

    let (code, text) = f.run(&["baseline"], false);
    assert_eq!(code, Some(3), "{text}");
    assert!(text.contains(".zprofile") && text.contains("Nothing was saved"));
    assert_eq!(fs::read(f.list()).unwrap(), before);

    // The projects were not scanned this time, so they stay in the list.
    let (code, text) = f.run(&["baseline", "--replace"], false);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("list of 4 thing(s)"), "{text}");
    let (code, text) = f.run(&["check"], true);
    assert_eq!(code, Some(0), "{text}");
}

#[test]
fn a_login_key_is_not_called_a_startup_item() {
    let f = Fixture::new("login-key");
    f.file("home/.ssh/authorized_keys", "one\n");
    f.run(&["baseline"], false);
    f.file("home/.ssh/authorized_keys", "one\ntwo\n");
    let (code, text) = f.run(&["check"], false);
    assert_eq!(code, Some(3), "{text}");
    let reason = "decides who can log in to this machine, and changed since your saved list";
    assert!(
        text.contains(reason) && !text.contains("starts by itself and"),
        "{text}"
    );
}

#[test]
fn a_new_project_folder_is_pointed_out() {
    let f = Fixture::new("new-folder");
    f.run(&["baseline"], false);
    let (code, text) = f.run(&["baseline"], true);
    assert_eq!(code, Some(3), "{text}");
    assert!(text.contains("Not in your saved list yet"), "{text}");
    f.run(&["baseline", "--replace"], true);
    let (code, text) = f.run(&["baseline"], true);
    assert_eq!(code, Some(0), "{text}");
}

#[test]
fn an_infected_machine_is_not_saved() {
    let f = Fixture::new("infected");
    f.file("home/.config/gh-token-monitor/x", "");
    let (code, text) = f.run(&["baseline"], false);
    assert_eq!(code, Some(3), "{text}");
    assert!(text.contains("not saved") && !f.list().exists(), "{text}");
}

#[test]
fn gaps_and_damage_are_reported() {
    let f = Fixture::new("gaps");
    f.run(&["baseline"], false);
    let (code, text) = f.run(&["check"], true);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("Not compared, not in that list"), "{text}");

    f.file("home/.unworm/baseline.json", "{}");
    let (code, text) = f.run(&["check"], false);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("unknown format"), "{text}");
    let (code, text) = f.run(&["baseline"], false);
    assert_eq!(code, Some(1), "{text}");
    let (code, text) = f.run(&["baseline", "--replace"], false);
    assert_eq!(code, Some(0), "{text}");
}
