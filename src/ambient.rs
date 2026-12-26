//! Credentials that are not files: environment variables and the macOS keychain.
//! Only names are looked at, never values.

use std::ffi::OsString;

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
#[cfg(target_os = "macos")]
const KEYCHAIN: &[(&str, &str, &str)] = &[
    ("GitHub CLI", GENERIC, "gh:github.com"),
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
#[cfg(target_os = "macos")]
const GENERIC: &str = "find-generic-password";
#[cfg(target_os = "macos")]
const INTERNET: &str = "find-internet-password";

/// Saved logins as (kind, name). Without `-g` or `-w`, `security` returns no
/// password and shows no prompt. Its output is thrown away in any case.
#[cfg(target_os = "macos")]
pub fn keychain() -> Result<Vec<(&'static str, &'static str)>, String> {
    use std::process::Stdio;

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

#[cfg(not(target_os = "macos"))]
pub fn keychain() -> Result<Vec<(&'static str, &'static str)>, String> {
    Ok(Vec::new())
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
}
