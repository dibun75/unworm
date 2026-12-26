//! Decoy keys, only ever in a temporary home folder.
#![cfg(unix)]

use std::fs::{self, FileTimes};
use std::path::{Path, PathBuf};
use std::process::Command;

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join("decoy")
            .join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".aws")).unwrap();
        fs::create_dir_all(dir.join(".ssh")).unwrap();
        fs::write(dir.join(".pypirc"), "REAL").unwrap();
        Home(dir)
    }

    fn run(&self, args: &[&str]) -> (Option<i32>, String) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_unworm"));
        let out = command.args(args).arg("--home").arg(&self.0);
        let out = out.output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap() + &String::from_utf8_lossy(&out.stderr);
        (out.status.code(), text)
    }

    fn placed(name: &str) -> Self {
        let home = Self::new(name);
        let (code, text) = home.run(&["decoy", "--apply"]);
        assert_eq!(code, Some(0), "{text}");
        assert!(text.contains("4 decoy(s) in place"), "{text}");
        home
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

#[test]
fn nothing_is_placed_without_apply() {
    let home = Home::new("dry");
    let (code, text) = home.run(&["decoy"]);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains(".aws/credentials") && text.contains("Nothing was changed"));
    assert!(!text.contains(".pypirc"), "{text}");
    assert!(!home.path(".aws/credentials").exists() && !home.path(".unworm").exists());
}

#[test]
fn a_read_is_noticed_and_can_be_watched_again() {
    use std::os::unix::fs::PermissionsExt;
    let home = Home::placed("read");
    let decoy = home.path(".aws/credentials");
    assert_eq!(
        fs::metadata(&decoy).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read(home.path(".pypirc")).unwrap(), b"REAL");

    // Unworm's own commands, and looking at names, do not count as a read.
    for _ in 0..2 {
        let (_, text) = home.run(&["inventory"]);
        assert!(text.contains("[decoy, not a real key]"), "{text}");
        let (_, plan) = home.run(&["respond"]);
        assert!(plan.contains("- PyPI") && !plan.contains("- AWS"), "{plan}");
        home.run(&["baseline", "--replace"]);
        let (code, text) = home.run(&["check"]);
        assert_eq!(code, Some(0), "{text}");
        assert!(text.contains("4 decoy key(s): 0 touched"), "{text}");
    }

    fs::read(&decoy).unwrap();
    let (code, text) = home.run(&["check"]);
    assert_eq!(code, Some(3), "{text}");
    assert!(
        text.contains("was last read less than a minute ago"),
        "{text}"
    );
    assert!(text.contains("4 decoy key(s): 1 touched"), "{text}");

    home.run(&["decoy", "--apply"]);
    assert_eq!(home.run(&["check"]).0, Some(0));
    fs::read(&decoy).unwrap();
    assert_eq!(home.run(&["check"]).0, Some(3));
}

#[test]
fn a_reader_that_puts_the_time_back_is_noticed() {
    let home = Home::placed("hide");
    let decoy = home.path(".env");
    let before = fs::metadata(&decoy).unwrap();
    // Linux keeps change times in steps of a few milliseconds.
    std::thread::sleep(std::time::Duration::from_millis(50));
    fs::read(&decoy).unwrap();
    let times = FileTimes::new()
        .set_accessed(before.accessed().unwrap())
        .set_modified(before.modified().unwrap());
    let file = fs::OpenOptions::new().write(true).open(&decoy).unwrap();
    file.set_times(times).unwrap();
    let (code, text) = home.run(&["check"]);
    assert_eq!(code, Some(3), "{text}");
    assert!(text.contains("may have been read"), "{text}");
}

#[test]
fn remove_only_deletes_decoys() {
    let home = Home::placed("remove");
    // The user started to use this file for a real key.
    fs::write(home.path(".aws/credentials"), "REAL").unwrap();
    let (code, text) = home.run(&["decoy", "--remove"]);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("left alone"), "{text}");
    assert_eq!(fs::read(home.path(".aws/credentials")).unwrap(), b"REAL");
    assert_eq!(fs::read(home.path(".pypirc")).unwrap(), b"REAL");
    for gone in [".env", ".git-credentials", ".ssh/id_rsa_old"] {
        assert!(!home.path(gone).exists());
    }
}

#[test]
fn nothing_is_placed_if_the_list_cannot_be_saved() {
    let home = Home::new("unsaved");
    fs::write(home.path(".unworm"), "a file, not a folder").unwrap();
    let (code, text) = home.run(&["decoy", "--apply"]);
    assert_eq!(code, Some(1), "{text}");
    assert!(!home.path(".env").exists());
}

#[test]
fn a_changed_list_cannot_make_remove_delete_other_files() {
    let home = Home::placed("list");
    let list = home.path(".unworm/decoys.json");
    let text = fs::read_to_string(&list).unwrap();
    fs::write(&list, text.replace(".env", ".pypirc-real")).unwrap();
    let (code, text) = home.run(&["decoy", "--remove"]);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("damaged") && home.path(".env").exists());
    assert_eq!(home.run(&["check"]).0, Some(1));
}
