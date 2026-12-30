//! Takes a worm's autostart entries out of Windows, and puts them back for undo.
//! Each script gets its data through environment variables, never as part of its
//! text, because a worm can choose the names. No PowerShell modules are used,
//! because a worm can put a fake one in the user's module folder.

use std::process::Stdio;

use serde_json::{json, Value};

use crate::system;

const ROOTS: &[&str] = &["HKEY_CURRENT_USER", "HKEY_LOCAL_MACHINE"];
/// The keys that `check` reads.
const KEYS: &[&str] = &[
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Command Processor",
];
/// An environment variable holds at most 32767 characters. Something larger
/// could not be put back, so it is not taken out either.
const MAX_DATA: usize = 30_000;

const START: &str = r"$ErrorActionPreference = 'Stop'
$name = $env:UNWORM_NAME; $data = [string]$env:UNWORM_DATA; $kind = $env:UNWORM_KIND
$utf8 = [Text.Encoding]::UTF8
try {
";
const END: &str = r"
} catch {
  $e = $_.Exception.GetBaseException()
  if ($e -is [UnauthorizedAccessException] -or $e -is [Security.SecurityException]) { exit 5 }
  if ($e -is [IO.FileNotFoundException] -or $e -is [IO.DirectoryNotFoundException]) { exit 3 }
  exit 1
}";

const REGISTRY: &str = r"
  $root, $path = $env:UNWORM_KEY -split '\\', 2
  $hive = [Microsoft.Win32.Registry]::CurrentUser
  if ($root -eq 'HKEY_LOCAL_MACHINE') { $hive = [Microsoft.Win32.Registry]::LocalMachine }
  $key = $hive.OpenSubKey($path, ($env:UNWORM_WRITE -eq '1'))
  if (-not $key) { exit 3 }
  $there = $key.GetValueNames() -contains $name
";
const REGISTRY_READ: &str = r"
  if (-not $there) { exit 3 }
  $type = [string]$key.GetValueKind($name)
  if ($type -ne 'String' -and $type -ne 'ExpandString') { exit 4 }
  $value = [string]$key.GetValue($name, '', 'DoNotExpandEnvironmentNames')
  [Console]::WriteLine($type + ' ' + [Convert]::ToBase64String($utf8.GetBytes($value)))
";
const REGISTRY_REMOVE: &str = r"
  $key.DeleteValue($name)
";
const REGISTRY_RESTORE: &str = r"
  if ($there) { exit 6 }
  $key.SetValue($name, $utf8.GetString([Convert]::FromBase64String($data)), $kind)
";

const TASK: &str = r"
  $at = $name.LastIndexOf('\')
  $path = '\'
  if ($at -gt 0) { $path = $name.Substring(0, $at) }
  $leaf = $name.Substring($at + 1)
  $service = [Activator]::CreateInstance([Type]::GetTypeFromProgID('Schedule.Service'))
  $service.Connect()
  $folder = $service.GetFolder($path)
";
const TASK_READ: &str = r"
  $task = $folder.GetTask($leaf)
  $logon = [int]$task.Definition.Principal.LogonType
  [Console]::WriteLine([string]$logon + ' ' + [Convert]::ToBase64String($utf8.GetBytes($task.Xml)))
";
const TASK_REMOVE: &str = r"
  $folder.GetTask($leaf).Stop(0)
  $folder.DeleteTask($leaf, 0)
";
/// 2 means create, which fails when a task with this name exists.
const TASK_RESTORE: &str = r"
  $xml = $utf8.GetString([Convert]::FromBase64String($data))
  $there = $true
  try { [void]$folder.GetTask($leaf) } catch { $there = $false }
  if ($there) { exit 6 }
  [void]$folder.RegisterTask($leaf, $xml, 2, $null, $null, [int]$kind)
";

/// Something that starts a program and is not a file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Entry<'a> {
    Registry { key: &'a str, name: &'a str },
    Task(&'a str),
}

impl<'a> Entry<'a> {
    /// From a place that `check` reports.
    pub fn parse(place: &'a str) -> Option<Self> {
        if let Some(task) = place.strip_prefix("scheduled task ") {
            return task.starts_with('\\').then_some(Entry::Task(task));
        }
        let place = place.strip_prefix("registry ")?;
        // A value name can hold a backslash, so the key is matched from the list.
        for root in ROOTS {
            for key in KEYS {
                let rest = place
                    .strip_prefix(root)
                    .and_then(|p| p.strip_prefix('\\'))
                    .and_then(|p| p.strip_prefix(key))
                    .and_then(|p| p.strip_prefix('\\'));
                if let Some(name) = rest {
                    let key = &place[..root.len() + 1 + key.len()];
                    return Some(Entry::Registry { key, name });
                }
            }
        }
        None
    }

    fn run(&self, action: &str, write: bool, kind: &str, data: &str) -> Result<String, String> {
        let (shared, key, name) = match self {
            Entry::Registry { key, name } => (REGISTRY, *key, *name),
            Entry::Task(name) => (TASK, "", *name),
        };
        let out = system("powershell.exe")
            .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"])
            .arg(format!("{START}{shared}{action}{END}"))
            .env("UNWORM_KEY", key)
            .env("UNWORM_NAME", name)
            .env("UNWORM_KIND", kind)
            .env("UNWORM_DATA", data)
            .env("UNWORM_WRITE", if write { "1" } else { "0" })
            .stdin(Stdio::null())
            .output()
            .map_err(|e| e.to_string())?;
        // PowerShell's own error text could quote a command line, so it is not shown.
        match out.status.code() {
            Some(0) => Ok(String::from_utf8_lossy(&out.stdout).trim().to_string()),
            Some(3) => Err("it was not found, look for it by hand".into()),
            Some(4) => Err("it is not text, so remove it by hand".into()),
            Some(5) => Err("this needs a terminal opened as administrator".into()),
            Some(6) => Err("one with this name already exists".into()),
            _ => Err("Windows refused it".into()),
        }
    }

    /// What `undo` needs to put it back.
    pub fn save(&self) -> Result<Value, String> {
        let action = match self {
            Entry::Registry { .. } => REGISTRY_READ,
            Entry::Task(_) => TASK_READ,
        };
        let text = self.run(action, false, "", "")?;
        let (kind, data) = text.split_once(' ').unwrap_or((&text, ""));
        if data.len() > MAX_DATA {
            return Err("it is too large to save, so remove it by hand".into());
        }
        let place = self.place();
        Ok(json!({ "entry": place, "kind": kind, "data": data }))
    }

    pub fn remove(&self) -> Result<(), String> {
        let action = match self {
            Entry::Registry { .. } => REGISTRY_REMOVE,
            Entry::Task(_) => TASK_REMOVE,
        };
        self.run(action, true, "", "").map(|_| ())
    }

    pub fn restore(&self, kind: &str, data: &str) -> Result<(), String> {
        let action = match self {
            Entry::Registry { .. } => REGISTRY_RESTORE,
            Entry::Task(_) => TASK_RESTORE,
        };
        self.run(action, true, kind, data).map(|_| ())
    }

    pub fn place(&self) -> String {
        match self {
            Entry::Registry { key, name } => format!("registry {key}\\{name}"),
            Entry::Task(name) => format!("scheduled task {name}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_places_that_check_reads_are_entries() {
        let run = r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run";
        let place = format!("registry {run}\\a\\b:3");
        let entry = Entry::parse(&place).unwrap();
        let name = r"a\b:3";
        assert_eq!(entry, Entry::Registry { key: run, name });
        assert_eq!(entry.place(), place);

        let once = format!("registry {run}Once\\x");
        assert!(matches!(
            Entry::parse(&once),
            Some(Entry::Registry { name: "x", .. })
        ));
        assert_eq!(
            Entry::parse(r"scheduled task \A\b"),
            Some(Entry::Task(r"\A\b"))
        );
        for other in [
            r"registry HKEY_CURRENT_USER\Software\Classes\x",
            "scheduled task",
            r"C:\Users\a\x",
        ] {
            assert_eq!(Entry::parse(other), None, "{other}");
        }
    }
}
