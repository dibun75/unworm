//! Decoy keys: fake credential files in places that worms search. Nothing should
//! ever read them, so a read is worth a look, whatever did it.
//!
//! No program runs in the background. A decoy gets an old access time, which the
//! system moves when the file is read. The change time shows if somebody put the
//! access time back. Unworm itself never opens a decoy after placing it.

use std::collections::BTreeMap;
use std::fs::{self, FileTimes, Metadata};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::baseline::{ago, save_private};
use crate::check::{Finding, Level};

/// Only places where a fake key cannot get in the way of a real tool. A fake
/// `.npmrc` or `gh` login would be used, and git reads `.netrc` all the time.
const PLACES: &[&str] = &[
    ".aws/credentials",
    ".env",
    ".git-credentials",
    ".pypirc",
    ".ssh/id_rsa_old",
];
const LIST: &str = "decoys.json";
const DAY: Duration = Duration::from_secs(86400);

/// Inode, access, modification and change time. Times are in nanoseconds.
type Stamp = [i64; 4];

#[cfg(unix)]
fn stamp(meta: &Metadata) -> Stamp {
    use std::os::unix::fs::MetadataExt;
    let nanos = |seconds: i64, rest: i64| seconds.saturating_mul(1_000_000_000) + rest;
    [
        meta.ino() as i64,
        nanos(meta.atime(), meta.atime_nsec()),
        nanos(meta.mtime(), meta.mtime_nsec()),
        nanos(meta.ctime(), meta.ctime_nsec()),
    ]
}

#[cfg(not(unix))]
fn stamp(_: &Metadata) -> Stamp {
    [0; 4]
}

#[derive(Default)]
pub struct Decoys {
    /// Path inside the home folder, to its stamp when it was placed.
    placed: BTreeMap<String, Stamp>,
}

#[derive(PartialEq)]
enum State {
    Untouched,
    /// Seconds since 1970, if the access time tells.
    Read(Option<u64>),
    Changed,
    Gone,
}

fn state(path: &Path, old: &Stamp) -> io::Result<State> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::Gone),
        Err(e) => return Err(e),
    };
    let new = stamp(&meta);
    Ok(if !meta.is_file() || new[0] != old[0] || new[2] != old[2] {
        State::Changed
    } else if new[1] != old[1] {
        State::Read(u64::try_from(new[1] / 1_000_000_000).ok())
    } else if new[3] != old[3] {
        State::Read(None)
    } else {
        State::Untouched
    })
}

/// Text that looks random, but is no real secret.
fn filler(seed: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let text = format!("{seed} {nanos} {}", std::process::id());
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

/// Names such as `backup` keep real tools from picking the fake key up.
fn contents(place: &str) -> String {
    let text = filler(place);
    match place {
        ".aws/credentials" => format!(
            "[backup]\naws_access_key_id = AKIA{}\naws_secret_access_key = {}\n",
            text[..16].to_uppercase(),
            &text[16..56]
        ),
        ".env" => format!("BACKUP_API_KEY={text}\n"),
        ".git-credentials" => format!("https://backup:{}@git.example.com\n", &text[..40]),
        ".pypirc" => format!("[backup]\nusername = __token__\npassword = {text}\n"),
        _ => {
            let line = |kind: &str| format!("-----{kind} OPENSSH PRIVATE KEY-----\n");
            format!("{}{text}\n{}", line("BEGIN"), line("END"))
        }
    }
}

/// Give the file old times, so that the next read moves its access time.
fn arm(path: &Path) -> io::Result<Stamp> {
    let then = SystemTime::now() - 30 * DAY;
    let times = FileTimes::new().set_accessed(then).set_modified(then + DAY);
    fs::OpenOptions::new()
        .write(true)
        .open(path)?
        .set_times(times)?;
    Ok(stamp(&fs::symlink_metadata(path)?))
}

/// Write one decoy, and try out if this disk shows that a file was read.
fn place(path: &Path, name: &str) -> io::Result<Stamp> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    let attempt = file.write_all(contents(name).as_bytes()).and_then(|()| {
        let armed = arm(path)?;
        fs::read(path)?;
        if state(path, &armed)? == State::Untouched {
            return Err(io::Error::other("this disk does not record reads"));
        }
        arm(path)
    });
    if attempt.is_err() {
        // It was created a moment ago by this function.
        let _ = fs::remove_file(path);
    }
    attempt
}

impl Decoys {
    pub fn load(home: &Path) -> io::Result<Self> {
        let Some(text) = crate::check::read(&home.join(".unworm").join(LIST))? else {
            return Ok(Self::default());
        };
        let damaged = || io::Error::other("the list of decoys is damaged");
        let value: Value = serde_json::from_str(&text).map_err(|_| damaged())?;
        let mut placed = BTreeMap::new();
        for (name, old) in value["decoys"].as_object().ok_or_else(damaged)? {
            // The list says which files --remove may delete, so only known places.
            if !PLACES.contains(&name.as_str()) {
                return Err(damaged());
            }
            let old = serde_json::from_value::<Vec<i64>>(old.clone()).map_err(|_| damaged())?;
            placed.insert(name.clone(), old.try_into().map_err(|_| damaged())?);
        }
        Ok(Decoys { placed })
    }

    fn save(&self, home: &Path) -> io::Result<()> {
        save_private(home, LIST, &json!({ "decoys": self.placed }).to_string())?;
        Ok(())
    }

    pub fn count(&self) -> usize {
        self.placed.len()
    }

    pub fn contains(&self, home: &Path, path: &Path) -> bool {
        self.placed.keys().any(|name| home.join(name) == path)
    }

    /// Decoys that were read, changed or removed.
    pub fn check(&self, home: &Path) -> (Vec<Finding>, Vec<(PathBuf, io::Error)>) {
        let (mut findings, mut errors) = (Vec::new(), Vec::new());
        for (name, old) in &self.placed {
            let path = home.join(name);
            let what = match state(&path, old) {
                Ok(State::Untouched) => continue,
                Ok(State::Read(Some(time))) => format!("was last read {}", ago(time)),
                Ok(State::Read(None)) => "was touched, and may have been read".to_string(),
                Ok(State::Changed) => "was changed".to_string(),
                Ok(State::Gone) => "is gone".to_string(),
                Err(e) => {
                    errors.push((path, e));
                    continue;
                }
            };
            findings.push(Finding {
                level: Level::Review,
                place: path.display().to_string(),
                reason: format!(
                    "this decoy key {what}. If that was not you or a backup, \
                     your real keys may be stolen too"
                ),
            });
        }
        (findings, errors)
    }

    /// Places where a decoy fits: the folder exists and the file does not.
    pub fn free(home: &Path) -> Vec<PathBuf> {
        let paths = PLACES.iter().map(|name| home.join(name));
        paths
            .filter(|path| {
                let missing =
                    fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
                missing && path.parent().is_some_and(Path::is_dir)
            })
            .collect()
    }

    /// Place a decoy in every free place and watch the ones that were read again.
    pub fn place(&mut self, home: &Path) -> io::Result<Vec<(PathBuf, io::Result<()>)>> {
        if cfg!(not(unix)) {
            return Err(io::Error::other("decoys are not supported on this system"));
        }
        // Fails here, before anything is placed, if the list cannot be saved.
        self.save(home)?;
        let free = Self::free(home);
        let mut results = Vec::new();
        for name in PLACES {
            let path = home.join(name);
            let attempt = match self.placed.get(*name).map(|old| state(&path, old)) {
                Some(Ok(State::Untouched)) => continue,
                Some(Ok(State::Read(_))) => arm(&path),
                // Now somebody else's file, so it is left alone.
                Some(Ok(State::Changed)) => {
                    self.placed.remove(*name);
                    Err(io::Error::other("changed by something else, left alone"))
                }
                Some(Err(e)) => Err(e),
                Some(Ok(State::Gone)) | None if free.contains(&path) => place(&path, name),
                Some(Ok(State::Gone)) | None => continue,
            };
            let result = attempt.map(|new| {
                self.placed.insert(name.to_string(), new);
            });
            // Saved each time, so that a decoy is never left without a record.
            self.save(home)?;
            results.push((path, result));
        }
        Ok(results)
    }

    /// Delete the decoys. A file that something else changed is left alone.
    pub fn remove(&mut self, home: &Path) -> io::Result<Vec<(PathBuf, io::Result<()>)>> {
        let mut results = Vec::new();
        for (name, old) in self.placed.clone() {
            let path = home.join(&name);
            let result = match state(&path, &old) {
                Ok(State::Untouched | State::Read(_)) => fs::remove_file(&path),
                Ok(State::Gone) => Ok(()),
                Ok(State::Changed) => {
                    Err(io::Error::other("changed by something else, left alone"))
                }
                Err(e) => Err(e),
            };
            if result.is_ok() {
                self.placed.remove(&name);
                self.save(home)?;
            }
            results.push((path, result));
        }
        Ok(results)
    }
}
