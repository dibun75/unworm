//! Builds the ordered response plan as text. Runs nothing and changes nothing.

use std::path::Path;

use crate::check::{Finding, Level};
use crate::{clean, lockfile, python};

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

fn action(finding: &Finding) -> Action {
    let place = finding.place.clone();
    if let Some(pid) = place.strip_prefix("process ") {
        return Action::Kill(pid.to_string());
    }
    let path = Path::new(&place);
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let has_line = place
        .rsplit_once(':')
        .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    let service = place.contains("/LaunchAgents/") || place.contains("/systemd/user/");
    if service {
        // A service that runs a worm is stopped and moved as a whole file.
        let file = match place.rsplit_once(':') {
            Some((file, _)) if has_line => file.to_string(),
            _ => place,
        };
        Action::Unload(file)
    } else if python::is_lockfile(&name) || python::installed(&name).is_some() {
        Action::PythonPackage(place)
    } else if place.contains("/node_modules/")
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
pub(crate) fn steps(findings: &[Finding]) -> Steps {
    let mut steps = Steps::default();
    for finding in findings.iter().filter(|f| f.level == Level::Known) {
        match action(finding) {
            Action::Kill(pid) => steps.kill.push(pid),
            Action::Unload(path) if steps.unload.contains(&path) => {}
            Action::Unload(path) => {
                steps.unload.push(path.clone());
                steps.quarantine.push(path);
            }
            Action::Quarantine(path) => steps.quarantine.push(path),
            Action::Edit(place) => steps.autostart.push(match place.strip_prefix("crontab:") {
                Some(line) => format!("Run `crontab -e` and delete line {line}"),
                None => format!("Remove the entry in {place:?}"),
            }),
            Action::Package(place) => {
                let item = format!("Remove the bad package, then delete node_modules: {place:?}");
                if !steps.by_hand.contains(&item) {
                    steps.by_hand.push(item);
                }
            }
            Action::PythonPackage(place) => steps.by_hand.push(format!(
                "Remove the bad package, then rebuild the Python environment: {place:?}"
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
    match systemd_unit(path) {
        Some(unit) => format!("systemctl --user disable --now {}", quote(unit)),
        None => format!("launchctl bootout \"gui/$(id -u)\" {}", quote(path)),
    }
}

/// `credentials` are the kinds found by the inventory.
pub fn plan(findings: &[Finding], credentials: &[&str]) -> String {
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
        if !file.starts_with("process ") && !files.contains(&file) {
            files.push(file);
            out.push_str(&format!("   - {file:?}\n"));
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
    } = steps(findings);
    out.push_str(
        "\n3. REMOVE THE WORM\n   Turn off what starts it first, so that nothing restarts.\n",
    );
    for item in &autostart {
        out.push_str(&format!("   - {item}\n"));
    }
    for path in &unload {
        out.push_str(&format!("     {}\n", unload_text(path)));
    }
    for pid in &kill {
        out.push_str(&format!("     kill {pid}\n"));
    }
    if !quarantine.is_empty() {
        out.push_str(
            "   Move files aside. Do not delete them.\n     mkdir -p ~/unworm-quarantine\n",
        );
        for (number, path) in quarantine.iter().enumerate() {
            let name = path.rsplit('/').next().unwrap_or_default();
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
        let steps = steps(&[known(path), known(&format!("{path}:2"))]);
        assert_eq!(steps.unload, [path]);
        assert_eq!(steps.quarantine, [path]);
        assert!(steps.autostart.is_empty());
    }

    #[test]
    fn items_to_review_are_never_acted_on() {
        let mut finding = known("/h/.config/x");
        finding.level = Level::Review;
        let text = plan(&[finding], &[]);
        assert!(!text.contains("/h/.config/x") && text.contains("not proof"));
    }
}
