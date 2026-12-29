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
use crate::respond::{file_of, steps, systemd_unit, unload_text};
use crate::{clean, system};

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
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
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
        let steps = steps(findings);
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
                writeln!(self.output, "  {place:?}")?;
            }
            if self.ask(&format!("Copy these to {dir:?}?"))? {
                let result = save_evidence(&evidence, &dir);
                let failed = result.is_err();
                self.done(
                    result
                        .map(|()| {
                            format!(
                                "evidence saved in {dir:?}. It can contain live secrets: keep it \
                                 private, and delete it once you no longer need it"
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
        if live {
            for path in &steps.unload {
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

        let dir = unused(home, "quarantine", stamp);
        let mut moved: Vec<Value> = Vec::new();
        for path in &steps.quarantine {
            if self.ask(&format!("Move {path:?} aside?"))? {
                let result = quarantine(path, &dir, &mut moved);
                self.done(result.map_err(|e| format!("not moved: {e}")))?;
            }
        }
        if !moved.is_empty() {
            writeln!(self.output, "To put files back: unworm undo {dir:?}")?;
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
            let (Some(name), Some(original)) = (entry["name"].as_str(), entry["from"].as_str())
            else {
                return Err(io::Error::other("the manifest is damaged"));
            };
            // The name must stay inside the quarantine folder.
            if name != file_name(name) || matches!(name, "" | "." | "..") {
                return Err(io::Error::other("the manifest is damaged"));
            }
            let stored = dir.join(name);
            if fs::symlink_metadata(&stored).is_err() {
                writeln!(self.output, "  Already gone from quarantine: {original:?}")?;
                continue;
            }
            if self.ask(&format!("Put back {original:?}? It is part of a worm."))? {
                let result = if fs::symlink_metadata(original).is_ok() {
                    Err(format!("{original:?} already exists"))
                } else {
                    fs::rename(&stored, original)
                        .map(|()| format!("{original:?} is back"))
                        .map_err(|e| e.to_string())
                };
                self.done(result)?;
            }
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
        sources.push_str(&format!("{name:?} from {place:?}\n"));
        copy(Path::new(place), &dir.join(&name), &name, &mut sums)?;
    }
    fs::write(dir.join("SOURCES"), sources)?;
    fs::write(dir.join("SHA256SUMS"), sums)
}

fn quarantine(path: &str, dir: &Path, moved: &mut Vec<Value>) -> io::Result<String> {
    // Check first, so that a vanished file leaves no entry behind.
    fs::symlink_metadata(path)?;
    if moved.is_empty() && !dir.exists() {
        private_dir(dir)?;
    }
    let name = format!("{}-{}", moved.len() + 1, file_name(path));
    let from: PathBuf = std::path::absolute(path)?;
    moved.push(json!({ "name": name, "from": from.to_string_lossy() }));
    // Written before the move, so an interrupted run can still be undone.
    fs::write(
        dir.join(MANIFEST),
        serde_json::to_string_pretty(moved).map_err(io::Error::other)?,
    )?;
    fs::rename(path, dir.join(&name))?;
    Ok(format!("moved to {:?}", dir.join(&name)))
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
    run(system("kill").arg(pid))?;
    for _ in 0..20 {
        if !running()? {
            return Ok("process stopped".to_string());
        }
        sleep(Duration::from_millis(100));
    }
    Err(format!(
        "it is still running, try `kill -9 {pid}` in another terminal"
    ))
}
