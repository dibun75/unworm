//! Carries out the removal steps of the response plan, asking before each one.
//! Files are moved aside, never deleted.

use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::check::{is_worm_process, Finding, Level};
use crate::respond::{file_of, last_part, steps, systemd_unit, unload_text};
use crate::windows::Entry;
use crate::{clean, shown, system};

const MANIFEST: &str = "manifest.json";

pub struct Session<R, W> {
    input: R,
    output: W,
    /// Steps that were agreed to but did not work.
    pub problems: usize,
}

/// A new folder that only this user can open.
pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

fn stamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A folder name that is not taken, also when run twice within a second.
fn unused(home: &Path, kind: &str, stamp: u64) -> PathBuf {
    let mut dir = home.join(format!("unworm-{kind}-{stamp}"));
    let mut number = 2;
    while fs::symlink_metadata(&dir).is_ok() {
        dir = home.join(format!("unworm-{kind}-{stamp}-{number}"));
        number += 1;
    }
    dir
}

/// Copy a file or folder without following links, noting a hash for each file.
fn copy(from: &Path, to: &Path, name: &str, sums: &mut String) -> io::Result<()> {
    let meta = fs::symlink_metadata(from)?;
    if meta.is_dir() {
        private_dir(to)?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            let child = entry.file_name();
            let child_name = format!("{name}/{}", child.to_string_lossy());
            copy(&entry.path(), &to.join(&child), &child_name, sums)?;
        }
    } else if meta.is_file() {
        let mut file = fs::File::open(from)?;
        // A worm that still runs could have put a link here since the check above.
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let opened = file.metadata()?;
            if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
                return Err(io::Error::other("a file changed while it was being copied"));
            }
        }
        #[cfg(not(unix))]
        if !fs::symlink_metadata(from)?.is_file() {
            return Err(io::Error::other("a file changed while it was being copied"));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        // Not executable, readable only by this user.
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(to)?.write_all(&bytes)?;
        sums.push_str(&format!("{:x}  {name}\n", Sha256::digest(&bytes)));
    } else {
        let target = fs::read_link(from).unwrap_or_default();
        sums.push_str(&format!("# not copied: {name:?}, link to {target:?}\n"));
    }
    Ok(())
}

fn file_name(path: &str) -> &str {
    last_part(path, cfg!(windows))
}

/// On Windows a double click runs a script, whatever its folder. A file with
/// this ending is not run.
fn harmless(name: String, path: &str, ending: &str) -> String {
    if cfg!(windows) && Path::new(path).is_file() {
        format!("{name}.{ending}")
    } else {
        name
    }
}

impl<R: BufRead, W: Write> Session<R, W> {
    pub fn new(input: R, output: W) -> Self {
        Session {
            input,
            output,
            problems: 0,
        }
    }

    /// Only "y" or "yes" is a yes. The end of the input is a no.
    fn ask(&mut self, question: &str) -> io::Result<bool> {
        write!(self.output, "{} [y/N] ", clean(question))?;
        self.output.flush()?;
        let mut answer = String::new();
        self.input.read_line(&mut answer)?;
        let yes = matches!(answer.trim().to_lowercase().as_str(), "y" | "yes");
        if !yes {
            writeln!(self.output, "  No.")?;
        }
        Ok(yes)
    }

    fn done(&mut self, result: Result<String, String>) -> io::Result<()> {
        match result {
            Ok(text) => writeln!(self.output, "  Done: {}", clean(&text)),
            Err(text) => {
                self.problems += 1;
                writeln!(self.output, "  FAILED: {}", clean(&text))
            }
        }
    }

    /// `live` is false for another home folder: the services and processes of
    /// this machine do not belong to it, so they are left alone.
    pub fn apply(&mut self, findings: &[Finding], home: &Path, live: bool) -> io::Result<()> {
        let steps = steps(findings, cfg!(windows));
        writeln!(
            self.output,
            "\nAPPLY\nAnswer y to do a step. Anything else skips it."
        )?;
        if live && !self.ask("Is this machine disconnected from the network?")? {
            writeln!(
                self.output,
                "Stopped. Disconnect it first, then run this again."
            )?;
            return Ok(());
        }

        let stamp = stamp();
        let mut evidence: Vec<&str> = Vec::new();
        for finding in findings.iter().filter(|f| f.level == Level::Known) {
            let file = file_of(&finding.place);
            if !evidence.contains(&file) && fs::symlink_metadata(file).is_ok() {
                evidence.push(file);
            }
        }
        if !evidence.is_empty() {
            let dir = unused(home, "evidence", stamp);
            for place in &evidence {
                writeln!(self.output, "  {}", shown(place))?;
            }
            if self.ask(&format!("Copy these to {}?", shown(&dir)))? {
                let result = save_evidence(&evidence, &dir);
                let failed = result.is_err();
                self.done(
                    result
                        .map(|()| {
                            format!(
                                "evidence saved in {}. It can contain live secrets: keep it \
                                 private, and delete it once you no longer need it",
                                shown(&dir)
                            )
                        })
                        .map_err(|e| format!("could not save all evidence: {e}")),
                )?;
                if failed {
                    writeln!(self.output, "Stopped, so that no evidence is lost.")?;
                    return Ok(());
                }
            }
        }

        if !steps.autostart.is_empty() {
            for item in &steps.autostart {
                writeln!(self.output, "  {item}")?;
            }
            if !self.ask("Do these by hand in another terminal. Are they done?")? {
                writeln!(
                    self.output,
                    "Stopped, because these can restart the worm. Run this again after."
                )?;
                return Ok(());
            }
        }
        let dir = unused(home, "quarantine", stamp);
        let mut moved: Vec<Value> = Vec::new();
        if live {
            for path in &steps.unload {
                if let Some(entry) = Entry::parse(path).filter(|_| cfg!(windows)) {
                    if self.ask(&format!("Keep a copy of this and remove it? {path}"))? {
                        let result = take_out(&entry, &dir, &mut moved);
                        self.done(result)?;
                    }
                    continue;
                }
                if self.ask(&format!("Run {}?", unload_text(path)))? {
                    let result = unload(path);
                    self.done(result)?;
                }
            }
            for pid in &steps.kill {
                if self.ask(&format!("Stop worm process {pid}?"))? {
                    let result = kill(pid);
                    self.done(result)?;
                }
            }
        }

        for path in &steps.quarantine {
            if self.ask(&format!("Move {} aside?", shown(path)))? {
                let result = quarantine(path, &dir, &mut moved);
                self.done(result.map_err(|e| format!("not moved: {e}")))?;
            }
        }
        if !moved.is_empty() {
            writeln!(self.output, "To undo this: unworm undo {}", shown(&dir))?;
        }
        for item in &steps.by_hand {
            writeln!(self.output, "Still to do by hand: {item}")?;
        }
        writeln!(
            self.output,
            "Next: step 4 of the plan. Restart, then run `unworm check` again."
        )
    }

    /// Put quarantined files back where they were. Never overwrites.
    pub fn undo(&mut self, dir: &Path) -> io::Result<()> {
        let text = fs::read_to_string(dir.join(MANIFEST))?;
        let manifest: Vec<Value> = serde_json::from_str(&text)?;
        for entry in &manifest {
            if let Some(place) = entry["entry"].as_str() {
                self.put_back(place, entry)?;
                continue;
            }
            let (Some(name), Some(original)) = (entry["name"].as_str(), entry["from"].as_str())
            else {
                return Err(io::Error::other("the manifest is damaged"));
            };
            // The name must stay inside the quarantine folder.
            let drive = cfg!(windows) && name.contains(':');
            if drive || name != file_name(name) || matches!(name, "" | "." | "..") {
                return Err(io::Error::other("the manifest is damaged"));
            }
            let stored = dir.join(name);
            if fs::symlink_metadata(&stored).is_err() {
                writeln!(
                    self.output,
                    "  Already gone from quarantine: {}",
                    shown(original)
                )?;
                continue;
            }
            if self.ask(&format!(
                "Put back {}? It is part of a worm.",
                shown(original)
            ))? {
                let result = if fs::symlink_metadata(original).is_ok() {
                    Err(format!("{} already exists", shown(original)))
                } else {
                    fs::rename(&stored, original)
                        .map(|()| format!("{} is back", shown(original)))
                        .map_err(|e| e.to_string())
                };
                self.done(result)?;
            }
        }
        Ok(())
    }

    /// Put a registry entry or scheduled task back.
    fn put_back(&mut self, place: &str, saved: &Value) -> io::Result<()> {
        // Only the kinds of entries that apply takes out are accepted.
        let (Some(entry), Some(kind), Some(data)) = (
            Entry::parse(place),
            saved["kind"].as_str(),
            saved["data"].as_str(),
        ) else {
            return Err(io::Error::other("the manifest is damaged"));
        };
        if !cfg!(windows) {
            return Err(io::Error::other("this quarantine folder is from Windows"));
        }
        if self.ask(&format!("Put back {place}? It is part of a worm."))? {
            let result = entry.restore(kind, data);
            self.done(result.map(|()| "it is back".to_string()))?;
        }
        Ok(())
    }
}

fn save_evidence(places: &[&str], dir: &Path) -> io::Result<()> {
    private_dir(dir)?;
    let mut sums = String::new();
    let mut sources = String::new();
    for (number, place) in places.iter().enumerate() {
        let name = format!("{}-{}", number + 1, file_name(place));
        let name = harmless(name, place, "evidence");
        sources.push_str(&format!("{name:?} from {place:?}\n"));
        copy(Path::new(place), &dir.join(&name), &name, &mut sums)?;
    }
    fs::write(dir.join("SOURCES"), sources)?;
    fs::write(dir.join("SHA256SUMS"), sums)
}

/// Note something in the manifest before it is touched, so that an interrupted
/// run can still be undone.
fn note(entry: Value, dir: &Path, moved: &mut Vec<Value>) -> io::Result<()> {
    if moved.is_empty() && !dir.exists() {
        private_dir(dir)?;
    }
    moved.push(entry);
    let text = serde_json::to_string_pretty(moved).map_err(io::Error::other)?;
    fs::write(dir.join(MANIFEST), text)
}

fn quarantine(path: &str, dir: &Path, moved: &mut Vec<Value>) -> io::Result<String> {
    // Check first, so that a vanished file leaves no entry behind.
    fs::symlink_metadata(path)?;
    let name = format!("{}-{}", moved.len() + 1, file_name(path));
    let name = harmless(name, path, "quarantined");
    let from: PathBuf = std::path::absolute(path)?;
    let entry = json!({ "name": name, "from": from.to_string_lossy() });
    note(entry, dir, moved)?;
    fs::rename(path, dir.join(&name))?;
    Ok(format!("moved to {}", shown(dir.join(&name))))
}

/// Remove a Windows registry entry or scheduled task, after saving it.
fn take_out(entry: &Entry, dir: &Path, moved: &mut Vec<Value>) -> Result<String, String> {
    let saved = entry.save()?;
    note(saved, dir, moved).map_err(|e| format!("no copy could be saved: {e}"))?;
    if let Err(reason) = entry.remove() {
        // It is still in place, so there is nothing to put back.
        moved.pop();
        let text = serde_json::to_string_pretty(moved).unwrap_or_default();
        let _ = fs::write(dir.join(MANIFEST), text);
        return Err(reason);
    }
    Ok("removed, and a copy is in the quarantine folder".to_string())
}

fn run(command: &mut Command) -> Result<String, String> {
    let out = command.output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn unload(path: &str) -> Result<String, String> {
    if let Some(unit) = systemd_unit(path) {
        run(system("systemctl").args(["--user", "disable", "--now", "--", unit]))?;
    } else {
        let user = run(system("id").arg("-u"))?;
        run(system("launchctl")
            .arg("bootout")
            .arg(format!("gui/{user}"))
            .arg(path))?;
    }
    Ok("service stopped".to_string())
}

fn kill(pid: &str) -> Result<String, String> {
    let running = || is_worm_process(pid).map_err(|e| e.to_string());
    if !running()? {
        return Ok("it had already stopped".to_string());
    }
    if cfg!(windows) {
        run(system("taskkill.exe").args(["/f", "/pid", pid]))?;
    } else {
        run(system("kill").arg(pid))?;
    }
    for _ in 0..20 {
        if !running()? {
            return Ok("process stopped".to_string());
        }
        sleep(Duration::from_millis(100));
    }
    Err(if cfg!(windows) {
        "it is still running, try again in a terminal opened as administrator".to_string()
    } else {
        format!("it is still running, try `kill -9 {pid}` in another terminal")
    })
}
