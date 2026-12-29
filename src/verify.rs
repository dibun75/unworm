//! Asks GitHub and npm whether the logins saved on this machine still work.
//!
//! Runs the providers' own commands, so this program never reads a token.
//! Their output is not passed on, apart from the few fields used here.

use std::io;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

use crate::audit::gh;

const NPM_REGISTRY: &str = "--registry=https://registry.npmjs.org/";

#[derive(Debug, PartialEq, Eq)]
pub enum State {
    Works(String),
    /// There is no login, or the provider refused it.
    Refused(String),
    Unknown(String),
}

fn run(command: &mut Command) -> Result<Output, State> {
    command.output().map_err(|e| {
        State::Unknown(match e.kind() {
            io::ErrorKind::NotFound => "its command is not installed".to_string(),
            _ => e.to_string(),
        })
    })
}

fn header<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    response
        .lines()
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

pub fn github() -> State {
    let mut command = gh();
    // These would hide the saved login.
    command.env_remove("GH_TOKEN").env_remove("GITHUB_TOKEN");
    let out = match run(command.args(["--include", "user"])) {
        Ok(out) => out,
        Err(state) => return state,
    };
    let errors = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return if errors.contains("HTTP 401") {
            State::Refused("GitHub no longer accepts it".to_string())
        } else if errors.contains("gh auth login") {
            State::Refused("gh is not signed in".to_string())
        } else {
            State::Unknown("the request to GitHub failed".to_string())
        };
    }
    let response = String::from_utf8_lossy(&out.stdout).replace('\r', "");
    let body = response.split_once("\n\n").map_or("", |(_, body)| body);
    let user: Value = serde_json::from_str(body).unwrap_or_default();
    let Some(login) = user["login"].as_str() else {
        return State::Unknown("unexpected answer from GitHub".to_string());
    };
    let scopes = match header(&response, "X-Oauth-Scopes") {
        Some("") => "no scopes".to_string(),
        Some(scopes) => format!("scopes: {scopes}"),
        // Fine-grained tokens have permissions that GitHub does not report.
        None => "GitHub does not report what it may do".to_string(),
    };
    let expiry = header(&response, "GitHub-Authentication-Token-Expiration")
        .map_or("no expiry date".to_string(), |day| format!("expires {day}"));
    State::Works(format!("signed in as {login}, {scopes}, {expiry}"))
}

/// `npm`, talking to npmjs.com only.
pub(crate) fn npm(home: &Path) -> Command {
    let mut command = Command::new(if cfg!(windows) { "npm.cmd" } else { "npm" });
    // Stops Windows from running a program called "node" from the home folder.
    command.env("NoDefaultCurrentDirectoryInExePath", "1");
    // Started in the home folder, so a project's .npmrc has no effect.
    command
        .current_dir(home)
        .args([NPM_REGISTRY, "--no-update-notifier", "--loglevel=error"]);
    command
}

pub fn npmjs(home: &Path) -> State {
    let out = match run(npm(home).arg("whoami")) {
        Ok(out) => out,
        Err(state) => return state,
    };
    if !out.status.success() {
        let errors = String::from_utf8_lossy(&out.stderr);
        return if errors.contains("ENEEDAUTH") {
            State::Refused("npm is not signed in to npmjs.com".to_string())
        } else if errors.contains("E401") {
            State::Refused("npm no longer accepts it".to_string())
        } else {
            State::Unknown("the request to npm failed".to_string())
        };
    }
    let user = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let profile: Option<Value> = run(npm(home).args(["profile", "get", "--json"]))
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| serde_json::from_slice(&out.stdout).ok());
    let second_factor = match profile.as_ref().map(|p| &p["tfa"]) {
        None => "two-factor setting could not be read",
        Some(tfa) => match tfa["mode"].as_str() {
            Some("auth-and-writes") => "two-factor is on for sign-in and publishing",
            Some("auth-only") => "two-factor is on for sign-in only, NOT for publishing",
            Some(_) => "two-factor is on",
            None => "two-factor is OFF",
        },
    };
    State::Works(format!("signed in as {user}, {second_factor}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_stop_at_the_body() {
        let response = "HTTP/2.0 200 OK\nX-Oauth-Scopes: repo, workflow\n\nx-other: body";
        assert_eq!(header(response, "x-oauth-scopes"), Some("repo, workflow"));
        assert_eq!(header(response, "x-other"), None);
    }
}
