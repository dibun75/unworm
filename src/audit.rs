//! Lists what was done in the user's name on GitHub since a given day.
//!
//! Every request is a GET made by the GitHub CLI (`gh`) with its own login, so
//! this program never reads the token.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use serde_json::Value;

use crate::check::Level;

/// Repositories looked at one by one, most recently pushed first.
const MAX_REPOS: usize = 100;
/// Requests at the same time. Kept low, as GitHub asks of API users.
const WORKERS: usize = 4;

#[derive(Debug)]
pub struct Entry {
    pub level: Level,
    pub time: String,
    pub text: String,
}

#[derive(Default)]
pub struct Audit {
    pub login: String,
    pub entries: Vec<Entry>,
    pub errors: Vec<(String, String)>,
}

/// `YYYY-MM-DD`, which also sorts correctly against GitHub's timestamps.
pub fn is_date(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    let number = |i: usize, len: usize| {
        parts
            .get(i)
            .filter(|p| p.len() == len && p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse::<u32>().ok())
    };
    parts.len() == 3
        && number(0, 4).is_some()
        && number(1, 2).is_some_and(|m| (1..=12).contains(&m))
        && number(2, 2).is_some_and(|d| (1..=31).contains(&d))
}

/// The worms name their repositories, branches and runners after themselves.
fn worm_name(text: &str) -> bool {
    let text = text.to_lowercase();
    text.contains("shai-hulud") || text.contains("sha1-hulud") || text.contains("sha1hulud")
        // The description that AI Hulud gives its repositories.
        || text.contains("abra teams live")
}

/// AI Hulud publishes a stolen token, encrypted, in a commit message after this.
const TOKEN_MARKER: &str = "DontRevokeOrItGoesBoom";

/// `gh api` for a read-only request to github.com, without any side requests.
pub(crate) fn gh() -> Command {
    let mut command = Command::new("gh");
    command
        .args(["api", "--hostname", "github.com", "--method", "GET"])
        .env("GH_PROMPT_DISABLED", "1")
        .env("GH_NO_UPDATE_NOTIFIER", "1")
        .env("GH_NO_EXTENSION_UPDATE_NOTIFIER", "1")
        .env("GH_TELEMETRY", "0")
        .env("DO_NOT_TRACK", "1")
        // Would print request headers.
        .env_remove("GH_DEBUG");
    command
}

fn get(path: &str, paginate: bool) -> Result<Vec<Value>, String> {
    let mut command = gh();
    if paginate {
        command.arg("--paginate");
    }
    command.arg(path);
    let out = command.output().map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => "the GitHub CLI (gh) is not installed".to_string(),
        _ => e.to_string(),
    })?;
    if !out.status.success() {
        let text = String::from_utf8_lossy(&out.stderr);
        return Err(text.lines().next().unwrap_or("gh failed").to_string());
    }
    // Several pages can arrive as several JSON arrays in a row.
    let mut items = Vec::new();
    for value in serde_json::Deserializer::from_slice(&out.stdout).into_iter::<Value>() {
        match value.map_err(|_| "unexpected answer from GitHub")? {
            Value::Array(page) => items.extend(page),
            other => items.push(other),
        }
    }
    Ok(items)
}

pub(crate) fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or("")
}

impl Audit {
    pub(crate) fn sort(&mut self) {
        self.entries
            .sort_by(|a, b| (&a.time, &a.text).cmp(&(&b.time, &b.text)));
        self.errors.sort();
    }

    pub(crate) fn add(&mut self, level: Level, time: &str, text: String) {
        self.entries.push(Entry {
            level,
            time: time.to_string(),
            text,
        });
    }

    fn list(&mut self, what: &str, path: &str) -> Vec<Value> {
        get(path, true).unwrap_or_else(|e| {
            self.errors.push((what.to_string(), e));
            Vec::new()
        })
    }

    pub fn github(since: &str) -> Result<Audit, String> {
        let user = get("user", false)?;
        let login = user.first().map_or("", |u| text(u, "login")).to_string();
        if login.is_empty() {
            return Err("GitHub did not say who is logged in".to_string());
        }
        let mut audit = Audit {
            login,
            ..Audit::default()
        };
        audit.keys(since);
        audit.events(since);
        audit.repositories(since);
        audit.marked_commits();
        audit.sort();
        Ok(audit)
    }

    fn keys(&mut self, since: &str) {
        for (path, what, name) in [
            ("user/keys", "SSH key", "title"),
            ("user/ssh_signing_keys", "SSH signing key", "title"),
            ("user/gpg_keys", "GPG key", "name"),
        ] {
            let keys = get(&format!("{path}?per_page=100"), true).unwrap_or_else(|e| {
                let why = format!("{e}. Your gh login may not be allowed to list them");
                self.errors.push((format!("{what}s"), why));
                Vec::new()
            });
            for key in keys {
                let time = text(&key, "created_at");
                if time >= since {
                    let line = format!("{what} added to your account: {:?}", text(&key, name));
                    self.add(Level::Review, time, line);
                }
            }
        }
    }

    fn events(&mut self, since: &str) {
        let path = format!("users/{}/events?per_page=100", self.login);
        let events = self.list("recent activity", &path);
        let oldest = events.iter().map(|e| text(e, "created_at")).min();
        // GitHub only keeps recent events, so say when the list may start late.
        if oldest.map_or(true, |oldest| oldest >= since) {
            let from = oldest.map_or("none available", |t| t.get(..10).unwrap_or(t));
            self.errors.push((
                "older activity".to_string(),
                format!("GitHub's activity list may be incomplete, oldest entry: {from}"),
            ));
        }
        let mut pushes: BTreeMap<String, (usize, String)> = BTreeMap::new();
        for event in &events {
            let time = text(event, "created_at");
            if time < since {
                continue;
            }
            let repo = text(&event["repo"], "name");
            let payload = &event["payload"];
            let (kind, name) = (text(payload, "ref_type"), text(payload, "ref"));
            let line = match text(event, "type") {
                "PushEvent" => {
                    let entry = pushes.entry(repo.to_string()).or_default();
                    entry.0 += 1;
                    if entry.1.as_str() < time {
                        entry.1 = time.to_string();
                    }
                    continue;
                }
                "PublicEvent" => format!("{repo} was made public"),
                "MemberEvent" => {
                    let member = text(&payload["member"], "login");
                    format!("{member} was added as a collaborator on {repo}")
                }
                "ReleaseEvent" => {
                    let tag = text(&payload["release"], "tag_name");
                    format!("release {tag:?} published in {repo}")
                }
                // New repositories are listed from the account itself.
                "CreateEvent" if kind != "repository" => {
                    format!("{kind} {name:?} created in {repo}")
                }
                "DeleteEvent" => format!("{kind} {name:?} deleted in {repo}"),
                _ => continue,
            };
            let level = if worm_name(name) {
                Level::Known
            } else {
                Level::Review
            };
            self.add(level, time, line);
        }
        for (repo, (count, last)) in pushes {
            let line = format!("{count} push(es) to {repo}, this is the latest");
            self.add(Level::Review, &last, line);
        }
    }

    fn repositories(&mut self, since: &str) {
        let repos = self.list("repositories", "user/repos?per_page=100&sort=pushed");
        for repo in &repos {
            let name = text(repo, "full_name");
            let time = text(repo, "created_at");
            // Only the user's own: others are created by other people.
            let own = text(&repo["owner"], "login").eq_ignore_ascii_case(&self.login);
            if worm_name(name) || worm_name(text(repo, "description")) {
                let line = format!("repository {name} is named or described like a worm's");
                self.add(Level::Known, time, line);
            } else if own && time >= since {
                let visibility = text(repo, "visibility");
                self.add(
                    Level::Review,
                    time,
                    format!("{visibility} repository {name} created"),
                );
            }
        }
        let active: Vec<&Value> = repos
            .iter()
            .filter(|r| text(r, "pushed_at") >= since || text(r, "updated_at") >= since)
            .collect();
        if active.len() > MAX_REPOS {
            self.errors.push((
                format!("{} repositories", active.len() - MAX_REPOS),
                format!("only the {MAX_REPOS} most recently pushed were looked at closely"),
            ));
        }
        let next = AtomicUsize::new(0);
        let active = &active[..active.len().min(MAX_REPOS)];
        let parts: Vec<Audit> = thread::scope(|scope| {
            let workers: Vec<_> = (0..WORKERS)
                .map(|_| {
                    scope.spawn(|| {
                        let mut part = Audit::default();
                        while let Some(repo) = active.get(next.fetch_add(1, Ordering::Relaxed)) {
                            part.repository(repo, since);
                        }
                        part
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|w| w.join().expect("a worker thread failed"))
                .collect()
        });
        for part in parts {
            self.entries.extend(part.entries);
            self.errors.extend(part.errors);
        }
    }

    /// Commits that carry a stolen token, of any date. The message is never shown.
    fn marked_commits(&mut self) {
        let mut seen = BTreeSet::new();
        for whose in ["user", "author"] {
            let path = format!(
                "search/commits?q={TOKEN_MARKER}+{whose}:{}&per_page=100",
                self.login
            );
            for page in self.list("commits with a stolen token", &path) {
                for item in page["items"].as_array().into_iter().flatten() {
                    let sha = text(item, "sha");
                    let message = text(&item["commit"], "message");
                    if !message.starts_with(TOKEN_MARKER) || !seen.insert(sha.to_string()) {
                        continue;
                    }
                    let repo = text(&item["repository"], "full_name");
                    let time = text(&item["commit"]["committer"], "date");
                    let short = sha.get(..7).unwrap_or(sha);
                    let line = format!("commit {short} in {repo} holds a stolen token, encrypted");
                    self.add(Level::Known, time, line);
                }
            }
        }
    }

    fn repository(&mut self, repo: &Value, since: &str) {
        let name = text(repo, "full_name");
        let path = format!(
            "repos/{name}/commits?path=.github/workflows&since={since}T00:00:00Z&per_page=100"
        );
        match get(&path, true) {
            Ok(commits) => {
                for commit in &commits {
                    let sha = text(commit, "sha");
                    let author = commit["author"]["login"].as_str().unwrap_or("unknown");
                    let time = text(&commit["commit"]["committer"], "date");
                    let short = sha.get(..7).unwrap_or(sha);
                    let line = format!("workflow changed in {name} by {author}, commit {short}");
                    self.add(Level::Review, time, line);
                }
            }
            Err(e) if e.contains("repository is empty") || e.contains("HTTP 409") => {}
            Err(e) => self.errors.push((format!("workflows of {name}"), e)),
        }
        // The rest is only visible to administrators.
        if repo["permissions"]["admin"] != true {
            return;
        }
        for (path, what) in [("keys", "deploy key"), ("hooks", "webhook")] {
            let path = format!("repos/{name}/{path}?per_page=100");
            for item in self.list(&format!("{what}s of {name}"), &path) {
                let time = text(&item, "created_at");
                if time >= since {
                    // A webhook address can contain a secret, so it is not shown.
                    self.add(Level::Review, time, format!("{what} added to {name}"));
                }
            }
        }
        let path = format!("repos/{name}/actions/runners?per_page=100");
        for page in self.list(&format!("runners of {name}"), &path) {
            for runner in page["runners"].as_array().into_iter().flatten() {
                let runner = text(runner, "name");
                let level = if worm_name(runner) {
                    Level::Known
                } else {
                    Level::Review
                };
                let line = format!("self-hosted runner {runner:?} is registered on {name}");
                self.add(level, "date unknown", line);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert!(is_date("2026-12-01"));
        for bad in ["2026-13-01", "2026-1-1", "yesterday", "2026-12-01&x=1", ""] {
            assert!(!is_date(bad), "{bad}");
        }
    }
}
