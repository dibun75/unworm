//! Lists what was published in the user's name on npm since a given day.
//!
//! Uses only commands of `npm` that read, with its own login, so this program
//! never reads the token.

use std::path::Path;

use serde_json::Value;

use crate::audit::{text, Audit};
use crate::check::{known_install_script, Level};
use crate::verify::npm;

/// Error codes such as E404 are safe to show. Whole messages might not be.
fn error_code(errors: &str) -> String {
    errors
        .lines()
        .find_map(|line| line.strip_prefix("npm error code "))
        .map_or("npm failed".to_string(), |code| {
            let code: String = code
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            format!("npm failed with {code}")
        })
}

fn read(home: &Path, args: &[&str]) -> Result<Value, String> {
    let out = npm(home)
        .args(args)
        .args(["--json", "--prefer-online"])
        .output()
        .map_err(|e| format!("cannot run npm: {e}"))?;
    if !out.status.success() {
        return Err(error_code(&String::from_utf8_lossy(&out.stderr)));
    }
    serde_json::from_slice(&out.stdout).map_err(|_| "unexpected answer from npm".to_string())
}

impl Audit {
    pub fn npm(since: &str, home: &Path) -> Result<Audit, String> {
        let user = read(home, &["whoami"])?;
        let login = user.as_str().unwrap_or("").to_string();
        if login.is_empty() || login.starts_with('-') {
            return Err("npm did not say who is signed in".to_string());
        }
        let mut audit = Audit::default();
        match read(home, &["access", "list", "packages", &login]) {
            Ok(packages) => {
                for (name, access) in packages.as_object().into_iter().flatten() {
                    if access == "read-write" && !name.starts_with('-') {
                        audit.package(name, since, home);
                    }
                }
            }
            Err(e) => audit.errors.push(("your packages".to_string(), e)),
        }
        audit.tokens(since, home);
        audit.login = login;
        audit.sort();
        Ok(audit)
    }

    fn package(&mut self, name: &str, since: &str, home: &Path) {
        let info = match read(home, &["view", name, "name", "time", "versions"]) {
            Ok(info) => info,
            Err(e) => return self.errors.push((name.to_string(), e)),
        };
        let Some(times) = info["time"].as_object() else {
            let why = "npm did not list its versions".to_string();
            return self.errors.push((name.to_string(), why));
        };
        // A package with one version has a string here instead of a list.
        let available = |version: &str| match &info["versions"] {
            Value::Array(all) => all.iter().any(|v| v == version),
            one => one == version,
        };
        for (version, time) in times {
            let time = time.as_str().unwrap_or("");
            if matches!(version.as_str(), "created" | "modified") || time < since {
                continue;
            }
            if available(version) {
                self.version(name, version, time, home);
            } else {
                let line = format!("{name} {version} appeared, and is not available now");
                self.add(Level::Review, time, line);
            }
        }
    }

    fn version(&mut self, name: &str, version: &str, time: &str, home: &Path) {
        let spec = format!("{name}@{version}");
        // "version" is always present, which keeps the answer an object.
        let info = read(home, &["view", &spec, "version", "_npmUser", "scripts"]);
        let info = info.unwrap_or_else(|e| {
            self.errors.push((spec.clone(), e));
            Value::Null
        });
        // "name <email>" or an object, depending on the npm version.
        let user = &info["_npmUser"];
        let user = user.as_str().unwrap_or(text(user, "name"));
        let user = user.split(" <").next().unwrap_or("");
        let by = if user.is_empty() { "unknown" } else { user };

        let scripts: Vec<&str> = ["preinstall", "install", "postinstall"]
            .into_iter()
            .filter(|event| info["scripts"][event].is_string())
            .collect();
        let known = scripts
            .iter()
            .any(|event| known_install_script(text(&info["scripts"], event)));
        let (level, note) = if known {
            (Level::Known, ", with an install script used by a worm")
        } else if scripts.is_empty() && version == "0.0.0-stage" {
            (
                Level::Review,
                ", the version npm uses as a placeholder for new packages",
            )
        } else if scripts.is_empty() {
            (Level::Review, "")
        } else {
            (Level::Review, ", runs code when installed")
        };
        self.add(level, time, format!("{spec} published by {by}{note}"));
    }

    fn tokens(&mut self, since: &str, home: &Path) {
        match read(home, &["token", "list"]) {
            Ok(tokens) => {
                for token in tokens.as_array().into_iter().flatten() {
                    let time = text(token, "created");
                    if time >= since {
                        let line = format!("access token {:?} created", text(token, "name"));
                        self.add(Level::Review, time, line);
                    }
                }
            }
            Err(e) => self.errors.push(("access tokens".to_string(), e)),
        }
    }
}
