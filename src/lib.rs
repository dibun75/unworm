//! Read-only credential inventory and offline infection scan. The inventory looks
//! at names and metadata only and never opens a credential file.

pub mod ambient;
pub mod apply;
pub mod audit;
mod audit_npm;
pub mod baseline;
pub mod check;
pub mod decoy;
mod lockfile;
mod python;
pub mod respond;
pub mod verify;
mod windows;

use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Removes characters that could move the cursor, change colours or reorder
/// text, so that names from scanned files cannot hide or fake output.
pub fn clean(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{2069}' | '\u{feff}')
        })
        .collect()
}

/// A path or other place, safe to print. Unix file names can hold control
/// characters, so there it is escaped. On Windows escaping would double every
/// backslash, so there the characters are removed instead.
pub fn shown(place: impl AsRef<Path>) -> String {
    let place = place.as_ref();
    if cfg!(windows) {
        let text = place.to_string_lossy().replace('/', "\\");
        format!("\"{}\"", clean(&text))
    } else {
        format!("{place:?}")
    }
}

/// A system command from its fixed location. PATH is not used, because a worm
/// can change it to put a fake command first.
pub(crate) fn system(name: &str) -> Command {
    let folders: &[&str] = if cfg!(windows) {
        &[
            r"C:\Windows\System32",
            r"C:\Windows\System32\WindowsPowerShell\v1.0",
        ]
    } else {
        &["/usr/bin", "/bin", "/run/current-system/sw/bin"]
    };
    let found = folders.iter().map(|dir| Path::new(dir).join(name));
    let found = found.into_iter().find(|path| path.exists());
    Command::new(found.unwrap_or_else(|| Path::new(folders[0]).join(name)))
}

/// Known credential locations, relative to the home folder.
const KNOWN: &[(&str, &str)] = &[
    (".npmrc", "npm"),
    (".yarnrc.yml", "Yarn"),
    (".pypirc", "PyPI"),
    (".cargo/credentials.toml", "crates.io"),
    (".cargo/credentials", "crates.io"),
    (".gem/credentials", "RubyGems"),
    (".m2/settings.xml", "Maven"),
    (".gradle/gradle.properties", "Gradle"),
    (".config/gh/hosts.yml", "GitHub CLI"),
    (".git-credentials", "Git"),
    (".config/git/credentials", "Git"),
    (".netrc", "netrc"),
    (".aws/credentials", "AWS"),
    (".aws/config", "AWS"),
    (".aws/sso/cache", "AWS SSO"),
    (".azure", "Azure"),
    (
        ".config/gcloud/application_default_credentials.json",
        "Google Cloud",
    ),
    (".config/gcloud/credentials.db", "Google Cloud"),
    (".oci/config", "Oracle Cloud"),
    (".kube/config", "Kubernetes"),
    (".docker/config.json", "Docker"),
    (".vault-token", "Vault"),
    (".terraform.d/credentials.tfrc.json", "Terraform"),
    (".claude.json", "Claude Code"),
    (".claude/.credentials.json", "Claude Code"),
    (".codex/auth.json", "Codex"),
    (".gemini/oauth_creds.json", "Gemini CLI"),
    // Windows keeps these elsewhere.
    ("AppData/Roaming/GitHub CLI/hosts.yml", "GitHub CLI"),
    ("_netrc", "netrc"),
    (
        "AppData/Roaming/gcloud/application_default_credentials.json",
        "Google Cloud",
    ),
    ("AppData/Roaming/gcloud/credentials.db", "Google Cloud"),
    (
        "AppData/Roaming/terraform.d/credentials.tfrc.json",
        "Terraform",
    ),
    ("AppData/Roaming/NuGet/NuGet.Config", "NuGet"),
];

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", ".venv", "venv"];
const MAX_DEPTH: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub kind: &'static str,
    pub path: PathBuf,
    /// Other users on this machine may be able to read it.
    pub exposed: bool,
}

#[derive(Debug, Default)]
pub struct Report {
    pub findings: Vec<Finding>,
    /// Places that could not be checked, so gaps are never silent.
    pub errors: Vec<(PathBuf, io::ErrorKind)>,
}

impl Report {
    fn add(&mut self, kind: &'static str, path: PathBuf, meta: &Metadata) {
        if self.findings.iter().any(|f| f.path == path) {
            return;
        }
        let exposed = readable_by_others(meta);
        self.findings.push(Finding {
            kind,
            path,
            exposed,
        });
    }

    fn error(&mut self, path: &Path, err: &io::Error) {
        self.errors.push((path.to_path_buf(), err.kind()));
    }
}

#[cfg(unix)]
fn readable_by_others(meta: &Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o044 != 0
}

#[cfg(not(unix))]
fn readable_by_others(_: &Metadata) -> bool {
    false
}

/// Check the known locations under `home`.
pub fn scan_home(home: &Path, report: &mut Report) {
    for &(rel, kind) in KNOWN {
        let path = home.join(rel);
        match fs::metadata(&path) {
            Ok(meta) => report.add(kind, path, &meta),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => report.error(&path, &e),
        }
    }
    scan_ssh(&home.join(".ssh"), report);
}

/// A private key is recognised by name: `id_*`, `*.pem`, or a file that has a
/// matching `.pub` beside it.
fn scan_ssh(dir: &Path, report: &mut Report) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => return report.error(dir, &e),
    };
    let mut names = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => names.push(entry.file_name().to_string_lossy().into_owned()),
            Err(e) => report.error(dir, &e),
        }
    }
    names.sort();
    for name in &names {
        let is_key = !name.ends_with(".pub")
            && (name.starts_with("id_")
                || name.ends_with(".pem")
                || names.contains(&format!("{name}.pub")));
        if !is_key {
            continue;
        }
        let path = dir.join(name);
        match fs::metadata(&path) {
            Ok(meta) if meta.is_file() => report.add("SSH private key", path, &meta),
            Ok(_) => {}
            Err(e) => report.error(&path, &e),
        }
    }
}

fn project_kind(name: &str) -> Option<&'static str> {
    if name == ".npmrc" {
        return Some("npm (project)");
    }
    let template = [".example", ".sample", ".template"]
        .iter()
        .any(|suffix| name.ends_with(suffix));
    ((name == ".env" || name.starts_with(".env.")) && !template).then_some("env file")
}

/// Look for credential files in project folders below `root`.
pub fn scan_projects(root: &Path, report: &mut Report) {
    walk(root, 0, report);
}

fn walk(dir: &Path, depth: usize, report: &mut Report) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => return report.error(dir, &e),
    };
    let mut paths = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => paths.push(entry.path()),
            Err(e) => report.error(dir, &e),
        }
    }
    paths.sort();
    for path in paths {
        let name = match path.file_name() {
            Some(name) => name.to_string_lossy().into_owned(),
            None => continue,
        };
        // symlink_metadata: never follow links out of the chosen folder.
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) => {
                report.error(&path, &e);
                continue;
            }
        };
        if meta.is_dir() {
            if depth < MAX_DEPTH && !SKIP_DIRS.contains(&name.as_str()) {
                walk(&path, depth + 1, report);
            }
        } else if let Some(kind) = project_kind(&name) {
            report.add(kind, path, &meta);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_commands_do_not_depend_on_path() {
        for name in ["id", "not-a-command"] {
            assert!(Path::new(system(name).get_program()).is_absolute());
        }
    }
}
