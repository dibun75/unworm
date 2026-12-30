//! Builds the ordered response plan as text. Runs nothing and changes nothing.

use crate::check::{Finding, Level};
use crate::windows::Entry;
use crate::{clean, lockfile, python, shown};

/// Where to replace each kind of credential, most urgent first. npm comes first
/// because a stolen npm token lets the worm spread to other people.
const ROTATE: &[(&[&str], &str)] = &[
    (
        &["npm", "npm (project)", "Yarn"],
        "npm: https://www.npmjs.com/settings/~/tokens",
    ),
    (
        &["GitHub CLI", "Git"],
        "GitHub: https://github.com/settings/tokens and /settings/applications",
    ),
    (
        &["SSH private key"],
        "SSH: make new keys, then remove the old public keys from GitHub and servers",
    ),
    (
        &["AWS", "AWS SSO"],
        "AWS: replace access keys in IAM, and end active sessions",
    ),
    (&["PyPI"], "PyPI: https://pypi.org/manage/account/"),
    (
        &["crates.io"],
        "crates.io: https://crates.io/settings/tokens",
    ),
];

fn quote(text: &str) -> String {
    format!("'{}'", clean(text).replace('\'', "'\\''"))
}

/// The same for PowerShell, which also takes curly quotes as quotes.
fn quote_powershell(text: &str) -> String {
    let mut out = String::from("'");
    for c in clean(text).chars() {
        if matches!(c, '\'' | '\u{2018}'..='\u{201b}') {
            out.push(c);
        }
        out.push(c);
    }
    out + "'"
}

/// The last part of a path. Windows accepts both kinds of slashes.
pub(crate) fn last_part(path: &str, windows: bool) -> &str {
    let slash = |c: char| c == '/' || windows && c == '\\';
    path.trim_end_matches(slash)
        .rsplit(slash)
        .next()
        .unwrap_or_default()
}

/// The file of a place such as `/h/.zshrc:3`.
pub(crate) fn file_of(place: &str) -> &str {
    match place.rsplit_once(':') {
        Some((file, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => file,
        _ => place,
    }
}

enum Action {
    Kill(String),
    Unload(String),
    Quarantine(String),
    Edit(String),
    Package(String),
    PythonPackage(String),
}

fn action(finding: &Finding, windows: bool) -> Action {
    let place = finding.place.clone();
    if let Some(pid) = place.strip_prefix("process ") {
        return Action::Kill(pid.to_string());
    }
    if windows && Entry::parse(&place).is_some() {
        return Action::Unload(place);
    }
    let name = last_part(&place, windows).to_string();
    let has_line = place
        .rsplit_once(':')
        .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    let slashes = if windows {
        place.replace('\\', "/")
    } else {
        place.clone()
    };
    let service = slashes.contains("/LaunchAgents/") || slashes.contains("/systemd/user/");
    let startup = "/start menu/programs/startup/";
    if windows && slashes.to_lowercase().contains(startup) {
        // Windows starts whatever is in this folder, so the whole file is moved.
        Action::Quarantine(file_of(&place).to_string())
    } else if service && !windows {
        // A service that runs a worm is stopped and moved as a whole file.
        Action::Unload(file_of(&place).to_string())
    } else if python::is_lockfile(&name) || python::installed(&name).is_some() {
        Action::PythonPackage(place)
    } else if slashes.contains("/node_modules/")
        || lockfile::is_lockfile(&name)
        || name == "package.json"
    {
        Action::Package(place)
    } else if has_line || name.starts_with("settings.") || name == "tasks.json" {
        Action::Edit(place)
    } else {
        Action::Quarantine(place)
    }
}

/// What removing the worm takes, in the order it has to happen.
#[derive(Default)]
pub(crate) struct Steps {
    /// Entries to delete by hand, because the file also holds the user's own lines.
    pub autostart: Vec<String>,
    /// Service files to stop.
    pub unload: Vec<String>,
    pub kill: Vec<String>,
    pub quarantine: Vec<String>,
    pub by_hand: Vec<String>,
}

/// Only known worm signs lead to a step, never items to review.
pub(crate) fn steps(findings: &[Finding], windows: bool) -> Steps {
    let mut steps = Steps::default();
    for finding in findings.iter().filter(|f| f.level == Level::Known) {
        match action(finding, windows) {
            Action::Kill(pid) => steps.kill.push(pid),
            Action::Unload(path) if steps.unload.contains(&path) => {}
            Action::Unload(path) => {
                steps.unload.push(path.clone());
                // A Windows entry is not a file.
                if !windows {
                    steps.quarantine.push(path);
                }
            }
            Action::Quarantine(path) if steps.quarantine.contains(&path) => {}
            Action::Quarantine(path) => steps.quarantine.push(path),
            Action::Edit(place) => steps.autostart.push(match place.strip_prefix("crontab:") {
                Some(line) => format!("Run `crontab -e` and delete line {line}"),
                None => format!("Remove the entry in {}", shown(&place)),
            }),
            Action::Package(place) => {
                let item = format!(
                    "Remove the bad package, then delete node_modules: {}",
                    shown(&place)
                );
                if !steps.by_hand.contains(&item) {
                    steps.by_hand.push(item);
                }
            }
            Action::PythonPackage(place) => steps.by_hand.push(format!(
                "Remove the bad package, then rebuild the Python environment: {}",
                shown(&place)
            )),
        }
    }
    steps
}

/// The systemd unit name, or `None` for a macOS LaunchAgent.
pub(crate) fn systemd_unit(path: &str) -> Option<&str> {
    (!path.contains("/LaunchAgents/")).then(|| path.rsplit('/').next().unwrap_or_default())
}

pub(crate) fn unload_text(path: &str) -> String {
    match Entry::parse(path) {
        Some(Entry::Task(name)) => {
            return format!("schtasks /delete /tn {}", quote_powershell(name));
        }
        Some(Entry::Registry { key, name }) => {
            let (key, name) = (quote_powershell(key), quote_powershell(name));
            return format!("reg delete {key} /v {name}");
        }
        None => {}
    }
    match systemd_unit(path) {
        Some(unit) => format!("systemctl --user disable --now {}", quote(unit)),
        None => format!("launchctl bootout \"gui/$(id -u)\" {}", quote(path)),
    }
}

/// `credentials` are the kinds found by the inventory.
pub fn plan(findings: &[Finding], credentials: &[&str]) -> String {
    plan_for(findings, credentials, cfg!(windows))
}

fn plan_for(findings: &[Finding], credentials: &[&str], windows: bool) -> String {
    let known: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.level == Level::Known)
        .collect();
    let mut out = String::from("RESPONSE PLAN (dry run: nothing has been changed)\n\n");
    if known.is_empty() {
        out.push_str(
            "No known worm signs were found. That is not proof the machine is clean.\n\
             If you have another reason to suspect an infection, follow the order below.\n\n",
        );
    }
    out.push_str(
        "Follow the steps in order. Do NOT revoke or rotate anything before step 5: some\n\
         worms destroy files when a stolen token stops working.\n\n\
         1. ISOLATE\n   Turn Wi-Fi off and unplug any network cable. Leave the machine on.\n\n\
         2. SAVE EVIDENCE\n   Copy these to an external drive. Do not open or run them. They may contain\n   \
         secrets, so keep the copy private.\n",
    );
    let mut files: Vec<&str> = Vec::new();
    for finding in &known {
        let file = file_of(&finding.place);
        let entry = windows && Entry::parse(&finding.place).is_some();
        if !entry && !file.starts_with("process ") && !files.contains(&file) {
            files.push(file);
            out.push_str(&format!("   - {}\n", shown(file)));
        }
    }
    if files.is_empty() {
        out.push_str("   - nothing found to copy\n");
    }

    let Steps {
        autostart,
        unload,
        kill,
        quarantine,
        by_hand,
    } = steps(findings, windows);
    out.push_str(
        "\n3. REMOVE THE WORM\n   Turn off what starts it first, so that nothing restarts.\n",
    );
    for item in &autostart {
        out.push_str(&format!("   - {item}\n"));
    }
    if windows && !unload.is_empty() {
        out.push_str(
            "   These commands are for PowerShell and cannot be undone. `unworm respond --apply`\n   \
             keeps a copy of each entry first.\n",
        );
    }
    for path in &unload {
        out.push_str(&format!("     {}\n", unload_text(path)));
    }
    for pid in &kill {
        let command = if windows { "taskkill /f /pid" } else { "kill" };
        out.push_str(&format!("     {command} {pid}\n"));
    }
    if !quarantine.is_empty() {
        out.push_str("   Move files aside. Do not delete them.\n");
        out.push_str(if windows {
            "     mkdir ~\\unworm-quarantine\n"
        } else {
            "     mkdir -p ~/unworm-quarantine\n"
        });
        for (number, path) in quarantine.iter().enumerate() {
            let name = last_part(path, windows);
            if windows {
                // The added ending keeps a double click from running it.
                out.push_str(&format!(
                    "     Move-Item -LiteralPath {} (\"$HOME\\unworm-quarantine\\\" + {})\n",
                    quote_powershell(&path.replace('/', "\\")),
                    quote_powershell(&format!("{}-{name}.quarantined", number + 1)),
                ));
                continue;
            }
            let target = quote(&format!("{}-{name}", number + 1));
            out.push_str(&format!(
                "     mv {} ~/unworm-quarantine/{target}\n",
                quote(path)
            ));
        }
    }
    for item in by_hand {
        out.push_str(&format!("   - {item}\n"));
    }
    out.push_str(
        "   If a worm's code ran here, reinstalling the system is safer than cleaning it.\n   \
         Rebuild CI runners, never clean them.\n\n\
         4. CONFIRM\n   Restart, then run `unworm check` again. Reconnect only when it finds no\n   \
         known signs.\n\n\
         5. ROTATE, THEN REVOKE\n   Use a different, clean device. Create the new credential, switch to it, then\n   \
         revoke the old one. Kinds found on this machine:\n",
    );
    let mut covered: Vec<&str> = Vec::new();
    for (kinds, advice) in ROTATE {
        if kinds.iter().any(|kind| credentials.contains(kind)) {
            out.push_str(&format!("   - {advice}\n"));
            covered.extend(*kinds);
        }
    }
    let mut others: Vec<&str> = credentials
        .iter()
        .copied()
        .filter(|kind| !covered.contains(kind))
        .collect();
    others.sort_unstable();
    others.dedup();
    if !others.is_empty() {
        out.push_str(&format!("   - Also: {}\n", others.join(", ")));
    }
    if credentials.is_empty() {
        out.push_str("   - none found in the usual places\n");
    }
    out.push_str(
        "\n6. AUDIT\n   Look for actions you did not take: new repositories, workflows and keys at\n   \
         https://github.com/settings/security-log, package versions you did not publish,\n   \
         and unknown activity in your cloud accounts.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known(place: &str) -> Finding {
        Finding {
            level: Level::Known,
            place: place.to_string(),
            reason: String::new(),
        }
    }

    #[test]
    fn steps_and_commands_are_in_the_safe_order() {
        let findings = [
            known("process 42"),
            known("/h/Library/LaunchAgents/com.user.gh-token-monitor.plist"),
            known("/h/.config/it's/x"),
            known("/h/.zshrc:3"),
            known("crontab:2"),
            known("/c/app/package-lock.json"),
        ];
        let text = plan(&findings, &["AWS", "npm", "Vault"]);
        let order = [
            "1. ISOLATE",
            "2. SAVE EVIDENCE",
            "3. REMOVE",
            "delete line 2",
            "launchctl bootout",
            "kill 42",
            "mv '/h/Library",
            "4. CONFIRM",
            "5. ROTATE",
            "- npm:",
            "- AWS:",
            "Also: Vault",
            "6. AUDIT",
        ];
        let at: Vec<usize> = order.iter().map(|s| text.find(s).expect(s)).collect();
        assert!(at.windows(2).all(|w| w[0] < w[1]), "{text}");
        assert!(text.contains(r"mv '/h/.config/it'\''s/x'"), "{text}");
        assert!(!text.contains("mv '/h/.zshrc") && !text.contains("mv '/c/app"));
    }

    #[test]
    fn a_service_file_is_handled_once_as_a_whole() {
        let path = "/h/.config/systemd/user/other.service";
        let steps = steps(&[known(path), known(&format!("{path}:2"))], false);
        assert_eq!(steps.unload, [path]);
        assert_eq!(steps.quarantine, [path]);
        assert!(steps.autostart.is_empty());
    }

    #[test]
    fn a_windows_plan_uses_windows_commands() {
        let run = r"registry HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run";
        let startup = r"C:\Users\a\AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup";
        let findings = [
            known("process 42"),
            known(&format!("{run}\\miasma-monitor")),
            known("scheduled task \\x\u{2019}; calc; '"),
            known(r"C:\Users\a\.config/gh-token-monitor"),
            known(&format!(r"{startup}\go.cmd:1")),
            known(&format!(r"{startup}\go.cmd:4")),
            known(r"C:\code\app\node_modules\bad\setup_bun.js"),
            known(r"C:\Users\a\Documents\WindowsPowerShell\profile.ps1:3"),
        ];
        let text = plan_for(&findings, &[], true);
        for part in [
            r"Run' /v 'miasma-monitor'",
            // A name cannot end the quoted text and add a command.
            "schtasks /delete /tn '\\x\u{2019}\u{2019}; calc; '''",
            "taskkill /f /pid 42",
            r"-LiteralPath 'C:\Users\a\.config\gh-token-monitor' (",
            "'1-gh-token-monitor.quarantined'",
            "'2-go.cmd.quarantined'",
        ] {
            assert!(text.contains(part), "{part}\n{text}");
        }
        assert!(!text.contains("launchctl") && !text.contains("systemctl"));
        let steps = steps(&findings, true);
        assert_eq!(steps.quarantine.len(), 2);
        assert_eq!((steps.unload.len(), steps.by_hand.len()), (2, 1));
        assert_eq!(steps.autostart.len(), 1);
    }

    #[test]
    fn items_to_review_are_never_acted_on() {
        let mut finding = known("/h/.config/x");
        finding.level = Level::Review;
        let text = plan(&[finding], &[]);
        assert!(!text.contains("/h/.config/x") && text.contains("not proof"));
    }
}
