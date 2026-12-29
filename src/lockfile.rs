//! Reads (name, version) pairs out of npm, Yarn, pnpm and Bun lockfiles.

use serde_json::Value;

pub type Package = (String, String);

pub fn is_lockfile(name: &str) -> bool {
    matches!(
        name,
        "package-lock.json"
            | "npm-shrinkwrap.json"
            | ".package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "bun.lock"
            | "bun.lockb"
    )
}

pub fn parse(file_name: &str, text: &str) -> Result<Vec<Package>, &'static str> {
    let packages = match file_name {
        "yarn.lock" => yarn(text),
        "pnpm-lock.yaml" => pnpm(text),
        "bun.lock" => bun(text),
        "bun.lockb" => return Err("binary Bun lockfiles are not supported"),
        _ => return npm(text),
    };
    // A lockfile with content but no packages may be a format we don't know.
    let has_entries = match file_name {
        "yarn.lock" => text.contains("version"),
        "pnpm-lock.yaml" => text.contains("\npackages:"),
        _ => text.contains("\"packages\": {\n"),
    };
    if packages.is_empty() && has_entries {
        return Err("no packages recognised in this lockfile");
    }
    Ok(packages)
}

/// Split `name@version`, where the name may start with `@scope/`.
fn split_spec(spec: &str) -> Option<(&str, &str)> {
    let at = spec.get(1..)?.find('@')? + 1;
    Some((&spec[..at], &spec[at + 1..]))
}

fn npm(text: &str) -> Result<Vec<Package>, &'static str> {
    let root: Value = serde_json::from_str(text).map_err(|_| "not valid JSON")?;
    let mut out = Vec::new();
    if let Some(packages) = root["packages"].as_object() {
        for (key, entry) in packages {
            let Some((_, folder)) = key.rsplit_once("node_modules/") else {
                continue;
            };
            // "name" is present when the folder is an alias for another package.
            let name = entry["name"].as_str().unwrap_or(folder);
            if let Some(version) = entry["version"].as_str() {
                out.push((name.to_string(), version.to_string()));
            }
        }
    } else {
        npm_v1(&root["dependencies"], &mut out);
    }
    Ok(out)
}

fn npm_v1(dependencies: &Value, out: &mut Vec<Package>) {
    for (key, entry) in dependencies.as_object().into_iter().flatten() {
        if let Some(version) = entry["version"].as_str() {
            let (name, version) = version
                .strip_prefix("npm:")
                .and_then(split_spec)
                .unwrap_or((key, version));
            out.push((name.to_string(), version.to_string()));
        }
        npm_v1(&entry["dependencies"], out);
    }
}

/// Packages in one index file of npm's download cache. The last line about an
/// address counts, and one without `integrity` means it was removed.
pub fn npm_cache(text: &str) -> Vec<Package> {
    let mut entries: Vec<(Package, bool)> = Vec::new();
    for line in text.lines() {
        let Some((_, json)) = line.split_once('\t') else {
            continue;
        };
        let Ok(entry) = serde_json::from_str::<Value>(json) else {
            continue;
        };
        let Some(package) = entry["key"].as_str().and_then(tarball) else {
            continue;
        };
        entries.retain(|(known, _)| *known != package);
        entries.push((package, entry["integrity"].is_string()));
    }
    let present = entries.into_iter().filter(|(_, present)| *present);
    present.map(|(package, _)| package).collect()
}

/// `https://host/@scope/name/-/name-1.2.3.tgz`
fn tarball(address: &str) -> Option<Package> {
    let (before, file) = address.rsplit_once("/-/")?;
    let mut parts = before.rsplit('/');
    let last = parts.next()?.replace("%2f", "/").replace("%2F", "/");
    let scope = parts.next().filter(|part| part.starts_with('@'));
    let name = scope.map_or(last.clone(), |scope| format!("{scope}/{last}"));
    let base = name.rsplit('/').next()?;
    let version = file.strip_prefix(base)?.strip_prefix('-')?;
    let version = version.split(['?', '#']).next()?.strip_suffix(".tgz")?;
    Some((name.clone(), version.to_string()))
}

/// `sha512-…<tab>@scope/name@1.2.3`, a key in the database of pnpm 11.
pub fn pnpm_key(key: &str) -> Option<Package> {
    let (_, package) = key.split_once('\t')?;
    let at = package.get(1..)?.find('@')? + 1;
    Some((package[..at].to_string(), package[at + 1..].to_string()))
}

/// `@scope-name-npm-1.2.3-0123456789-abc.zip`. The file name cannot tell where
/// the scope ends, so the name comes from the paths listed in the archive.
pub fn yarn_archive(file: &str, bytes: &[u8]) -> Option<Package> {
    const START: &[u8] = b"node_modules/";
    let (_, rest) = file.rsplit_once("-npm-")?;
    let version = rest.rsplitn(3, '-').nth(2)?;
    let at = bytes.windows(START.len()).position(|part| part == START)? + START.len();
    let path = bytes[at..].split(|b| !b.is_ascii_graphic()).next()?;
    let mut parts = std::str::from_utf8(path).ok()?.split('/');
    let first = parts.next()?;
    let name = if first.starts_with('@') {
        format!("{first}/{}", parts.next()?)
    } else {
        first.to_string()
    };
    Some((name, version.to_string()))
}

fn yarn(text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            let first = line.trim_end_matches(':').split(',').next().unwrap_or("");
            name = split_spec(first.trim().trim_matches('"')).map(|(name, range)| {
                let alias = range.strip_prefix("npm:").and_then(split_spec);
                alias.map_or(name, |(real, _)| real).to_string()
            });
        } else if let Some(rest) = line.strip_prefix("  version") {
            let version = rest.trim_start_matches(':').trim().trim_matches('"');
            if let Some(name) = name.take() {
                out.push((name, version.to_string()));
            }
        }
    }
    out
}

fn pnpm(text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.trim().is_empty() {
            inside = line.trim_end() == "packages:";
            continue;
        }
        if !inside || !line.starts_with("  ") || line.starts_with("   ") {
            continue;
        }
        let Some(key) = line.trim().strip_suffix(':') else {
            continue;
        };
        let key = key.trim_matches('\'').trim_matches('"');
        let key = key.split('(').next().unwrap_or(key);
        let old = key.strip_prefix('/');
        let key = old.unwrap_or(key);
        // Lockfile v5 writes /name/1.2.3_peer, later versions name@1.2.3.
        let pair = split_spec(key).filter(|(name, _)| !(old.is_some() && name.contains('_')));
        let pair = match pair {
            Some(pair) if pair.0.matches('/').count() <= 1 => Some(pair),
            _ => key
                .rsplit_once('/')
                .map(|(name, version)| (name, version.split('_').next().unwrap_or(version))),
        };
        if let Some((name, version)) = pair {
            out.push((name.to_string(), version.to_string()));
        }
    }
    out
}

/// Entries look like `"key": ["name@version", ...]`, one per line.
fn bun(text: &str) -> Vec<Package> {
    text.lines()
        .filter_map(|line| line.split_once(": [\""))
        .filter_map(|(_, rest)| rest.split('"').next())
        .filter_map(split_spec)
        .map(|(name, version)| (name.to_string(), version.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(file: &str, text: &str, expected: &[(&str, &str)]) {
        let mut found = parse(file, text).unwrap();
        found.sort();
        let expected: Vec<Package> = expected
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        assert_eq!(found, expected);
    }

    #[test]
    fn npm_formats() {
        check(
            "package-lock.json",
            r#"{"packages":{"":{"version":"9.9.9"},
                "node_modules/a":{"version":"1.0.0"},
                "node_modules/a/node_modules/@s/b":{"version":"2.0.0"},
                "node_modules/alias":{"name":"real","version":"3.0.0"}}}"#,
            &[("@s/b", "2.0.0"), ("a", "1.0.0"), ("real", "3.0.0")],
        );
        check(
            "package-lock.json",
            r#"{"dependencies":{"a":{"version":"1.0.0","dependencies":
                {"@s/b":{"version":"2.0.0"}}},"x":{"version":"npm:real@3.0.0"}}}"#,
            &[("@s/b", "2.0.0"), ("a", "1.0.0"), ("real", "3.0.0")],
        );
        assert!(parse("package-lock.json", "{").is_err());
    }

    #[test]
    fn npm_cache_index() {
        let line = |path: &str, integrity: &str| {
            format!("hash\t{{\"key\":\"make-fetch-happen:request-cache:https://registry.npmjs.org/{path}\",\"integrity\":{integrity}}}\n")
        };
        let text = line("@s/b/-/b-2.0.0.tgz", "\"sha512-x\"")
            + &line("a", "\"sha512-x\"")
            + &line("a/-/a-1.0.0-beta.1.tgz", "\"sha512-x\"")
            + &line("gone/-/gone-1.0.0.tgz", "\"sha512-x\"")
            + &line("gone/-/gone-1.0.0.tgz", "null");
        let found = npm_cache(&text);
        let found: Vec<_> = found
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        assert_eq!(found, [("@s/b", "2.0.0"), ("a", "1.0.0-beta.1")]);
    }

    #[test]
    fn yarn_archives() {
        let found = yarn_archive(
            "@s-b-npm-2.0.0-rc.1-0123456789-10c0.zip",
            b"PK\x01\x02\x00node_modules/@s/b/package.jsonPK",
        );
        assert_eq!(found, Some(("@s/b".to_string(), "2.0.0-rc.1".to_string())));
        assert_eq!(yarn_archive("a-patch-0123456789-10c0.zip", b""), None);
    }

    #[test]
    fn yarn_formats() {
        check(
            "yarn.lock",
            "# yarn lockfile v1\n\n\"@s/b@^2.0.0\", \"@s/b@~2.0.0\":\n  version \"2.0.1\"\n\n\
             a@^1:\n  version \"1.0.0\"\n  dependencies:\n    version \"9\"\n",
            &[("@s/b", "2.0.1"), ("a", "1.0.0")],
        );
        check(
            "yarn.lock",
            "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n  version: 1.2.3\n\n\
             \"x@npm:real@^3.0.0\":\n  version: 3.0.0\n",
            &[("a", "1.2.3"), ("real", "3.0.0")],
        );
    }

    #[test]
    fn pnpm_formats() {
        check(
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\n\npackages:\n\n  '@s/b@2.0.0':\n    resolution: {}\n\n  \
             a@1.0.0:\n    resolution: {}\n\nsnapshots:\n\n  z@1.0.0: {}\n",
            &[("@s/b", "2.0.0"), ("a", "1.0.0")],
        );
        check(
            "pnpm-lock.yaml",
            "packages:\n\n  /@s/b@2.0.0(react@18.0.0):\n    x: 1\n\n  /a@1.0.0:\n    x: 1\n",
            &[("@s/b", "2.0.0"), ("a", "1.0.0")],
        );
        check(
            "pnpm-lock.yaml",
            "packages:\n\n  /@s/b/2.0.0_react@18.0.0:\n    x: 1\n\n  /a/1.0.0:\n    x: 1\n",
            &[("@s/b", "2.0.0"), ("a", "1.0.0")],
        );
    }

    #[test]
    fn bun_formats() {
        check(
            "bun.lock",
            "{\n  \"packages\": {\n    \"@s/b\": [\"@s/b@2.0.0\", \"\", {}, \"sha\"],\n    \
             \"a\": [\"a@1.0.0\", \"\", {}, \"sha\"],\n  }\n}\n",
            &[("@s/b", "2.0.0"), ("a", "1.0.0")],
        );
        assert!(parse("bun.lockb", "").is_err());
    }
}
