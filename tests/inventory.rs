use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A throwaway fake home folder. Every value in it is made up.
struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Fixture(dir)
    }

    fn file(&self, rel: &str) -> &Self {
        let path = self.0.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "FAKE-SECRET-VALUE").unwrap();
        self
    }

    fn run(&self, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_unworm"))
            .args(["inventory", "--home"])
            .arg(&self.0)
            .args(extra)
            .output()
            .unwrap()
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn lists_known_files_without_values() {
    let f = Fixture::new("known");
    f.file(".npmrc").file(".config/gh/hosts.yml");
    let out = f.run(&[]);
    let text = stdout(&out);
    assert!(out.status.success());
    assert!(text.contains(".npmrc") && text.contains("GitHub CLI"));
    assert!(text.contains("2 possible"));
    assert!(!text.contains("FAKE-SECRET-VALUE"));
}

#[test]
fn empty_home_finds_nothing() {
    let out = Fixture::new("empty").run(&[]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("0 possible"));
}

#[test]
fn ssh_lists_private_keys_only() {
    let f = Fixture::new("ssh");
    for name in ["id_ed25519", "id_ed25519.pub", "work", "work.pub", "config"] {
        f.file(&format!(".ssh/{name}"));
    }
    let text = stdout(&f.run(&[]));
    assert!(text.contains("2 possible"), "{text}");
    assert!(!text.contains(".pub") && !text.contains("config"));
}

#[test]
fn projects_find_env_files_and_skip_templates_and_dependencies() {
    let f = Fixture::new("projects");
    f.file("code/app/.env")
        .file("code/app/.env.local")
        .file("code/app/.env.example")
        .file("code/app/node_modules/x/.env");
    let dir = f.0.join("code");
    let text = stdout(&f.run(&["--projects", dir.to_str().unwrap()]));
    assert!(text.contains("2 possible"), "{text}");
}

#[cfg(unix)]
#[test]
fn flags_exposed_files_and_does_not_follow_links() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let f = Fixture::new("unix");
    f.file(".npmrc").file(".pypirc").file("outside/.env");
    let mode = |rel: &str, m| {
        fs::set_permissions(f.0.join(rel), fs::Permissions::from_mode(m)).unwrap();
    };
    mode(".npmrc", 0o644);
    mode(".pypirc", 0o600);
    fs::create_dir_all(f.0.join("code")).unwrap();
    symlink(f.0.join("outside"), f.0.join("code/link")).unwrap();
    let dir = f.0.join("code");
    let text = stdout(&f.run(&["--projects", dir.to_str().unwrap()]));
    assert!(text.contains("2 possible"), "{text}");
    assert_eq!(text.matches("other users").count(), 1, "{text}");
}

#[cfg(unix)]
#[test]
fn works_on_files_it_cannot_read() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new("unreadable");
    f.file(".npmrc");
    fs::set_permissions(f.0.join(".npmrc"), fs::Permissions::from_mode(0o000)).unwrap();
    let out = f.run(&[]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("1 possible"));
}

#[test]
fn bad_arguments_fail() {
    let f = Fixture::new("args");
    assert_eq!(f.run(&["--nope"]).status.code(), Some(2));
    assert_eq!(f.run(&["--projects"]).status.code(), Some(2));
}

/// Runs as if the fake home folder were this user's own.
fn run_own(f: &Fixture, command: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_unworm"))
        .arg(command)
        .env_clear()
        .env(if cfg!(windows) { "USERPROFILE" } else { "HOME" }, &f.0)
        .env("FAKE_API_TOKEN", "FAKE-SECRET-VALUE")
        .env("EDITOR", "vi")
        .output()
        .unwrap();
    stdout(&out) + &String::from_utf8(out.stderr).unwrap()
}

#[test]
fn environment_variables_by_name_only() {
    let f = Fixture::new("variables");
    let text = run_own(&f, "inventory");
    assert!(text.contains("FAKE_API_TOKEN"), "{text}");
    assert!(!text.contains("EDITOR") && !text.contains("FAKE-SECRET-VALUE"));
    let plan = run_own(&f, "respond");
    assert!(plan.contains("environment variables"), "{plan}");
    assert!(!plan.contains("FAKE-SECRET-VALUE"));
}

#[test]
fn another_home_folder_does_not_use_this_session() {
    let out = Command::new(env!("CARGO_BIN_EXE_unworm"))
        .args(["inventory", "--home"])
        .arg(&Fixture::new("other-session").0)
        .env("FAKE_API_TOKEN", "FAKE-SECRET-VALUE")
        .output()
        .unwrap();
    assert!(!stdout(&out).contains("FAKE_API_TOKEN"));
}
