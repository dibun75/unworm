//! A saved list of everything that starts by itself, made while the machine is
//! healthy. Comparing with it later shows what is new, also from a worm that
//! nobody has named yet.
//!
//! The list holds paths and SHA-256 hashes, never file contents.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::apply::private_dir;
use crate::check::{Finding, Level};

const LIST: &str = "baseline.json";
const FORMAT: u64 = 1;
/// Stands in for the hash of something that exists but could not be read.
const UNREADABLE: &str = "unreadable";

pub const CRONTAB: &str = "your crontab";

pub fn hash(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

/// What starts by itself in one area: the home folder, the system or a project
/// folder. Areas are compared one by one, because a check may skip some.
#[derive(Default)]
pub struct Area {
    pub name: String,
    root: PathBuf,
    /// Path inside the area, to a hash.
    items: BTreeMap<String, String>,
}

impl Area {
    pub fn new(name: impl Into<String>, root: &Path) -> Self {
        Area {
            name: name.into(),
            root: root.to_path_buf(),
            items: BTreeMap::new(),
        }
    }

    fn place(&self, key: &str) -> String {
        // The crontab is not a file that this user can see.
        if key == CRONTAB {
            return key.to_string();
        }
        self.root.join(key).display().to_string()
    }

    pub fn note(&mut self, path: &Path, hash: Option<String>) {
        let key = path.strip_prefix(&self.root).unwrap_or(path);
        let hash = hash.unwrap_or_else(|| UNREADABLE.to_string());
        self.items.insert(key.to_string_lossy().into_owned(), hash);
    }
}

/// A list that was saved earlier.
pub struct Baseline {
    saved: u64,
    areas: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Default)]
pub struct Changes {
    pub findings: Vec<Finding>,
    /// Areas that are not in the saved list.
    pub not_compared: Vec<String>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// How long ago a time in seconds since 1970 was.
pub(crate) fn ago(time: u64) -> String {
    let count = |number: u64, unit: &str| match number {
        1 => format!("1 {unit} ago"),
        _ => format!("{number} {unit}s ago"),
    };
    match now().saturating_sub(time) {
        seconds if seconds < 60 => "less than a minute ago".to_string(),
        seconds if seconds < 3600 => count(seconds / 60, "minute"),
        seconds if seconds < 86400 => count(seconds / 3600, "hour"),
        seconds => count(seconds / 86400, "day"),
    }
}

/// Why an item is in the list. Most start by themselves, but not all.
fn role(key: &str) -> &'static str {
    match key {
        ".ssh/authorized_keys" => "decides who can log in to this machine, and",
        ".gitconfig" | ".config/git/config" => "can make Git run programs, and",
        _ => "starts by itself and",
    }
}

pub fn file(home: &Path) -> PathBuf {
    home.join(".unworm").join(LIST)
}

impl Baseline {
    /// `None` if no list was saved.
    pub fn load(home: &Path) -> io::Result<Option<Self>> {
        let Some(text) = crate::check::read(&file(home))? else {
            return Ok(None);
        };
        let damaged = || io::Error::other("the saved list is damaged");
        let value: Value = serde_json::from_str(&text).map_err(|_| damaged())?;
        if value["format"] != FORMAT {
            return Err(io::Error::other("the saved list has an unknown format"));
        }
        let mut areas = BTreeMap::new();
        for (name, items) in value["areas"].as_object().ok_or_else(damaged)? {
            let mut hashes = BTreeMap::new();
            for (path, hash) in items.as_object().ok_or_else(damaged)? {
                let hash = hash.as_str().ok_or_else(damaged)?;
                hashes.insert(path.clone(), hash.to_string());
            }
            areas.insert(name.clone(), hashes);
        }
        let saved = value["saved"].as_u64().ok_or_else(damaged)?;
        Ok(Some(Baseline { saved, areas }))
    }

    pub fn age(&self) -> String {
        ago(self.saved)
    }

    pub fn compare(&self, areas: &[Area]) -> Changes {
        let mut changes = Changes::default();
        for area in areas {
            let Some(old) = self.areas.get(&area.name) else {
                changes.not_compared.push(area.name.clone());
                continue;
            };
            for (key, hash) in &area.items {
                let change = match old.get(key) {
                    None => "is new",
                    // The scan reports what it cannot read now. What could not be
                    // read then was reported when the list was saved.
                    Some(old) if old == hash || old == UNREADABLE || hash == UNREADABLE => continue,
                    Some(_) => "changed",
                };
                changes.findings.push(Finding {
                    level: Level::Review,
                    place: area.place(key),
                    reason: format!("{} {change} since your saved list", role(key)),
                });
            }
        }
        changes
    }
}

/// Save the list and return how many items it has. Areas of the old list that
/// were not scanned this time are kept.
pub fn save(home: &Path, areas: &[Area], old: Option<Baseline>) -> io::Result<usize> {
    let mut all = old.map(|old| old.areas).unwrap_or_default();
    for area in areas {
        all.insert(area.name.clone(), area.items.clone());
    }
    let count = all.values().map(BTreeMap::len).sum();
    let text = json!({ "format": FORMAT, "saved": now(), "areas": all }).to_string();
    save_private(home, LIST, &text)?;
    Ok(count)
}

/// Write a file in `~/.unworm` that only this user can read.
pub(crate) fn save_private(home: &Path, name: &str, text: &str) -> io::Result<()> {
    let dir = home.join(".unworm");
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(io::Error::other("~/.unworm is not a folder")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => private_dir(&dir)?,
        Err(e) => return Err(e),
    }
    // Written beside the old file first, so a failure never leaves half a file.
    let new = dir.join(format!("{name}-{}.tmp", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options
        .open(&new)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .and_then(|()| fs::rename(&new, dir.join(name)));
    if written.is_err() {
        let _ = fs::remove_file(&new);
    }
    written
}
