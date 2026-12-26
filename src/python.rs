//! Reads (name, version) pairs of Python packages: lockfiles, installed
//! packages and the wheels in pip's cache.

use serde_json::Value;

use crate::lockfile::Package;

pub fn is_lockfile(name: &str) -> bool {
    matches!(
        name,
        "poetry.lock" | "uv.lock" | "pdm.lock" | "Pipfile.lock" | "pylock.toml"
    ) || (name.starts_with("requirements") && name.ends_with(".txt"))
}

/// PyPI treats `Foo.Bar`, `foo_bar` and `foo-bar` as the same package.
pub fn normalise(name: &str) -> String {
    let parts = name.split(['-', '_', '.']).filter(|part| !part.is_empty());
    parts.collect::<Vec<_>>().join("-").to_lowercase()
}

pub fn parse(file_name: &str, text: &str) -> Result<Vec<Package>, &'static str> {
    if file_name == "Pipfile.lock" {
        return pipfile(text);
    }
    if file_name.ends_with(".txt") {
        return Ok(requirements(text));
    }
    let packages = toml(text);
    if packages.is_empty() && text.contains("version = ") && text.contains("[[package") {
        return Err("no packages recognised in this lockfile");
    }
    Ok(packages)
}

fn pipfile(text: &str) -> Result<Vec<Package>, &'static str> {
    let root: Value = serde_json::from_str(text).map_err(|_| "not valid JSON")?;
    let mut out = Vec::new();
    for group in ["default", "develop"] {
        for (name, entry) in root[group].as_object().into_iter().flatten() {
            if let Some(version) = entry["version"].as_str() {
                out.push((name.clone(), version.trim_start_matches('=').to_string()));
            }
        }
    }
    Ok(out)
}

/// Only exact pins (`name==1.2.3`) name a version. Other lines are ranges.
fn requirements(text: &str) -> Vec<Package> {
    text.lines()
        .filter_map(|line| line.split(['#', ';', '\\']).next())
        .filter(|line| !line.trim_start().starts_with('-'))
        .filter_map(|line| line.split_once("=="))
        .filter_map(|(name, version)| {
            let name = name.split('[').next()?.trim();
            let version = version.trim_start_matches('=').split([' ', ',']);
            let version = version.into_iter().find(|part| !part.is_empty())?;
            (!name.is_empty()).then(|| (name.to_string(), version.to_string()))
        })
        .collect()
}

/// `[[package]]` tables with a `name` and a `version` line.
fn toml(text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut inside = false;
    let mut name = None;
    for line in text.lines() {
        if line.starts_with('[') {
            inside = matches!(line.trim_end(), "[[package]]" | "[[packages]]");
            name = None;
        } else if inside {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim().trim_matches('"').to_string();
            match key.trim() {
                "name" => name = Some(value),
                "version" => out.extend(name.take().map(|name| (name, value))),
                _ => {}
            }
        }
    }
    out
}

/// `foo_bar-1.2.3.dist-info` or `foo_bar-1.2.3-py3.12.egg-info`.
pub fn installed(folder: &str) -> Option<Package> {
    let stem = folder
        .strip_suffix(".dist-info")
        .or_else(|| folder.strip_suffix(".egg-info"))?;
    let (name, rest) = stem.split_once('-')?;
    let version = rest.split("-py").next()?;
    let is_version = version.starts_with(|c: char| c.is_ascii_digit());
    (!name.is_empty() && is_version).then(|| (name.to_string(), version.to_string()))
}

/// The package in a wheel, read from the file names at the end of the archive.
pub fn wheel(bytes: &[u8]) -> Option<Package> {
    const END: &[u8] = b".dist-info/";
    let end = bytes.windows(END.len()).rposition(|part| part == END)?;
    let start = bytes[..end]
        .iter()
        .rposition(|b| !(b.is_ascii_alphanumeric() || b"._-+!".contains(b)))
        .map_or(0, |at| at + 1);
    let folder = std::str::from_utf8(&bytes[start..end]).ok()?;
    installed(&format!("{folder}.dist-info"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(name: &str, version: &str) -> Package {
        (name.to_string(), version.to_string())
    }

    #[test]
    fn lockfiles() {
        let toml = "version = 1\n\n[[package]]\nname = \"a\"\nversion = \"1.0\"\n\n\
                    [package.dependencies]\nversion = \"9\"\n\n[[package]]\nname = \"own\"\n\
                    source = { editable = \".\" }\n\n[[package]]\nname = \"b\"\nversion = \"2.0\"\n";
        assert_eq!(
            parse("uv.lock", toml).unwrap(),
            [pair("a", "1.0"), pair("b", "2.0")]
        );
        let pipfile =
            r#"{"default":{"a":{"version":"==1.0"}},"develop":{"b":{"version":"==2.0"}}}"#;
        assert_eq!(
            parse("Pipfile.lock", pipfile).unwrap(),
            [pair("a", "1.0"), pair("b", "2.0")]
        );
        assert!(parse("Pipfile.lock", "{").is_err());
        let text = "# a==9\n-r other.txt\na[x]==1.0 ; python_version > '3' # note\n\
                    b == 2.0 \\\n    --hash=sha256:00\nc>=3\n";
        assert_eq!(
            parse("requirements-dev.txt", text).unwrap(),
            [pair("a", "1.0"), pair("b", "2.0")]
        );
    }

    #[test]
    fn installed_packages() {
        assert_eq!(
            installed("Foo_Bar-1.2.dist-info"),
            Some(pair("Foo_Bar", "1.2"))
        );
        assert_eq!(installed("a-1.0-py3.12.egg-info"), Some(pair("a", "1.0")));
        assert_eq!(installed("a.dist-info"), None);
        assert_eq!(installed("my-app.egg-info"), None);
        assert_eq!(normalise("Foo.Bar__baz"), "foo-bar-baz");
    }

    #[test]
    fn wheel_names() {
        assert_eq!(
            wheel(b"PK\x01\x02\x00foo_bar-1.2.dist-info/RECORDPK\x05\x06"),
            Some(pair("foo_bar", "1.2"))
        );
        assert_eq!(wheel(b"no package here"), None);
    }
}
