//! Credentials that are not files: environment variables and the system keychain or
//! keyring.
//! Only names are looked at, never values.

use std::ffi::OsString;
use std::io;
use std::process::Stdio;

/// Words that mark a variable as a credential, such as in `NPM_TOKEN`.
const WORDS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "CREDENTIALS",
    "APIKEY",
    "PAT",
    "KEY",
];

fn is_credential(name: &str) -> bool {
    name.to_uppercase()
        .split('_')
        .any(|word| WORDS.contains(&word))
}

/// Names of variables that look like credentials, in order.
pub fn variables(names: impl Iterator<Item = OsString>) -> Vec<String> {
    let mut found: Vec<String> = names
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| is_credential(name))
        .collect();
    found.sort();
    found
}

/// Developer logins that tools save in the macOS keychain: the kind, the
/// `security` command that looks for it, and the name it is saved under.
const KEYCHAIN: &[(&str, &str, &str)] = &[
    ("GitHub CLI", GENERIC, "gh:github.com"),
    // A login whose token expires and is renewed by gh.
    ("GitHub CLI", GENERIC, "gh:_refreshable:github.com"),
    ("Git", INTERNET, "github.com"),
    ("Git", INTERNET, "gitlab.com"),
    ("Git", INTERNET, "bitbucket.org"),
    ("PyPI", GENERIC, "https://upload.pypi.org/legacy/"),
    (
        "crates.io",
        GENERIC,
        "cargo-registry:sparse+https://index.crates.io/",
    ),
    (
        "crates.io",
        GENERIC,
        "cargo-registry:https://github.com/rust-lang/crates.io-index",
    ),
    ("Docker", INTERNET, "index.docker.io"),
    ("Claude Code", GENERIC, "Claude Code-credentials"),
    ("Claude Code", GENERIC, "Claude Code"),
    ("Codex", GENERIC, "Codex Auth"),
];
const GENERIC: &str = "find-generic-password";
const INTERNET: &str = "find-internet-password";

/// The same for a Linux keyring: the kind, and the attribute and value the
/// login is saved under.
const KEYRING: &[(&str, &str, &str)] = &[
    ("GitHub CLI", "service", "gh:github.com"),
    ("GitHub CLI", "service", "gh:_refreshable:github.com"),
    ("Git", "server", "github.com"),
    ("Git", "server", "gitlab.com"),
    ("Git", "server", "bitbucket.org"),
    ("PyPI", "service", "https://upload.pypi.org/legacy/"),
    ("crates.io", "url", "sparse+https://index.crates.io/"),
    (
        "crates.io",
        "url",
        "https://github.com/rust-lang/crates.io-index",
    ),
    ("Docker", "server", "https://index.docker.io/v1/"),
    ("Codex", "service", "Codex Auth"),
];

/// Logins saved in the system's own store, as (kind, name). An error says why
/// the store could not be checked.
pub fn saved_logins() -> Result<Vec<(&'static str, &'static str)>, String> {
    if cfg!(target_os = "macos") {
        keychain()
    } else if cfg!(target_os = "linux") {
        keyring()
    } else if cfg!(windows) {
        credential_manager()
    } else {
        Err("not supported on this system".to_string())
    }
}

/// Without `-g` or `-w`, `security` returns no password and shows no prompt.
/// Its output is thrown away in any case.
fn keychain() -> Result<Vec<(&'static str, &'static str)>, String> {
    const NOT_FOUND: i32 = 44;
    let mut found = Vec::new();
    for &(kind, command, name) in KEYCHAIN {
        let status = crate::system("security")
            .args([command, "-s", name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| e.to_string())?;
        match status.code() {
            Some(0) => found.push((kind, name)),
            Some(NOT_FOUND) => {}
            _ => return Err(format!("security failed when looking for {name}")),
        }
    }
    Ok(found)
}

/// `SearchItems` returns only the internal paths of matching items. The secrets
/// would need a separate call, which is never made.
fn keyring() -> Result<Vec<(&'static str, &'static str)>, String> {
    let mut found = Vec::new();
    for &(kind, attribute, name) in KEYRING {
        let out = crate::system("gdbus")
            .args(["call", "--session", "--timeout", "5"])
            .args(["--dest", "org.freedesktop.secrets"])
            .args(["--object-path", "/org/freedesktop/secrets"])
            .args(["--method", "org.freedesktop.Secret.Service.SearchItems"])
            .arg(format!("{{'{attribute}': '{name}'}}"))
            .stdin(Stdio::null())
            .output();
        let out = match out {
            Ok(out) => out,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err("the gdbus command is not installed".to_string())
            }
            Err(e) => return Err(e.to_string()),
        };
        if !out.status.success() {
            return Err("no keyring answered in this session".to_string());
        }
        if has_item(&String::from_utf8_lossy(&out.stdout)) {
            found.push((kind, name));
        }
    }
    Ok(found)
}

/// Windows Credential Manager: the kind, and text in the name of the entry.
const MANAGER: &[(&str, &str)] = &[
    ("GitHub CLI", "gh:github.com"),
    ("GitHub CLI", "gh:_refreshable:github.com"),
    ("Git", "git:https://github.com"),
    ("Git", "git:https://gitlab.com"),
    ("Git", "git:https://bitbucket.org"),
    ("PyPI", "https://upload.pypi.org/legacy/"),
    ("crates.io", "cargo-registry:"),
    ("Docker", "https://index.docker.io/v1/"),
    ("Codex", "Codex Auth"),
];

/// `cmdkey /list` prints the names of saved logins and cannot print passwords.
fn credential_manager() -> Result<Vec<(&'static str, &'static str)>, String> {
    let out = crate::system("cmdkey.exe")
        .arg("/list")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("cmdkey failed".to_string());
    }
    Ok(managed(&String::from_utf8_lossy(&out.stdout)))
}

fn managed(listing: &str) -> Vec<(&'static str, &'static str)> {
    let found = MANAGER.iter().filter(|(_, name)| listing.contains(name));
    found.copied().collect()
}

/// The answer is two lists, unlocked and locked: `([objectpath '/org/…'], @ao [])`.
fn has_item(answer: &str) -> bool {
    answer.contains("'/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_credential_names() {
        let names = [
            "PATH",
            "NPM_TOKEN",
            "AWS_ACCESS_KEY_ID",
            "openai_api_key",
            "KEYTIMEOUT",
            "MAX_TOKENS",
            "SSH_AUTH_SOCK",
        ];
        assert_eq!(
            variables(names.iter().map(OsString::from)),
            ["AWS_ACCESS_KEY_ID", "NPM_TOKEN", "openai_api_key"]
        );
    }

    #[test]
    fn reads_credential_manager_names() {
        let listing = "    Target: LegacyGeneric:target=git:https://github.com\r\n\
                       \x20   Type: Generic\r\n    User: someone\r\n";
        assert_eq!(managed(listing), [("Git", "git:https://github.com")]);
        let listing = "    Target: LegacyGeneric:target=gh:_refreshable:github.com:someone\r\n";
        assert_eq!(
            managed(listing),
            [("GitHub CLI", "gh:_refreshable:github.com")]
        );
        assert_eq!(managed("* NONE *"), []);
    }

    #[test]
    fn reads_keyring_answers() {
        assert!(!has_item("(@ao [], @ao [])\n"));
        let item = "/org/freedesktop/secrets/collection/login/3";
        assert!(has_item(&format!("([objectpath '{item}'], @ao [])\n")));
        assert!(has_item(&format!("(@ao [], [objectpath '{item}'])\n")));
    }
}
