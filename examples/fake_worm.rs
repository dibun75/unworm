//! Plants harmless traces of known worms in a NEW folder, for tests and demos.
//!
//! cargo run --example fake_worm -- target/demo
//!
//! Nothing here is malware. The files only carry the names that the worms use,
//! the scripts are empty, and the credentials are made up. Nothing is started or
//! installed, and an existing folder is refused, so a real home folder is safe.

use std::fs;
use std::io;
use std::path::Path;

const NOTE: &str = "Harmless test file made by unworm's fake_worm example.";

/// Creates `home`, `code` and `advisories` below `root`, which must not exist.
pub fn plant(root: &Path) -> io::Result<()> {
    if let Some(parent) = root.parent() {
        fs::create_dir_all(parent)?;
    }
    // Fails if the folder is already there.
    fs::create_dir(root)?;
    let script = format!("// {NOTE}\n");
    let shell = format!("#!/bin/sh\n# {NOTE}\nexit 0\n");
    let files: &[(&str, &str)] = &[
        // Credentials a worm would look for.
        ("home/.npmrc", "# NOT-A-REAL-TOKEN\n"),
        ("home/.config/gh/hosts.yml", "# NOT-A-REAL-TOKEN\n"),
        ("home/.aws/credentials", "# NOT-A-REAL-TOKEN\n"),
        ("home/.ssh/id_ed25519", "NOT-A-REAL-KEY\n"),
        ("code/shop/.env", "API_KEY=NOT-A-REAL-TOKEN\n"),
        // Mini Shai-Hulud: a monitor that waits for its stolen token to stop working.
        (
            "home/.config/gh-token-monitor/token",
            "NOT-A-REAL-TOKEN\n",
        ),
        (
            "home/.config/gh-token-monitor/gh-token-monitor.sh",
            &shell,
        ),
        (
            "home/Library/LaunchAgents/com.user.gh-token-monitor.plist",
            "<!-- Harmless test file. It defines no program to run. -->\n<plist version=\"1.0\"><dict/></plist>\n",
        ),
        (
            "home/.config/systemd/user/gh-token-monitor.service",
            "[Unit]\nDescription=Harmless test file\n",
        ),
        // ":" does nothing in a shell.
        ("home/.zshrc", "export EDITOR=vi\n: gh-token-monitor\n"),
        // ChainDrop: starts again when the project is opened.
        (
            "code/shop/.claude/settings.json",
            r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"node .claude/setup.mjs"}]}]}}"#,
        ),
        ("code/shop/.claude/setup.mjs", &script),
        // Shai-Hulud 2.0: runs while a package is being installed.
        (
            "code/shop/node_modules/fake-worm-package/package.json",
            r#"{"name":"fake-worm-package","version":"1.0.1","scripts":{"preinstall":"node setup_bun.js"}}"#,
        ),
        ("code/shop/node_modules/fake-worm-package/setup_bun.js", &script),
        (
            "code/shop/package-lock.json",
            r#"{"lockfileVersion":3,"packages":{"node_modules/fake-worm-package":{"version":"1.0.1"}}}"#,
        ),
        (
            "advisories/MAL-0000-0000.json",
            r#"{"id":"MAL-0000-0000","affected":[{"package":{"ecosystem":"npm","name":"fake-worm-package"},"versions":["1.0.1"]}]}"#,
        ),
    ];
    // Miasma at its Windows location, and a Windows startup file.
    let windows: &[(&str, &str)] = &[
        ("home/AppData/Local/NodeJS/sync.js", &script),
        (
            "home/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/monitor.cmd",
            "rem miasma-monitor, harmless test file\r\n",
        ),
    ];
    let windows = if cfg!(windows) { windows } else { &[] };
    for (path, text) in files.iter().chain(windows) {
        let path = root.join(path);
        fs::create_dir_all(path.parent().expect("every path has a parent"))?;
        fs::write(path, text)?;
    }
    Ok(())
}

#[allow(dead_code)] // Unused when a test includes this file.
fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [root] = &args[..] else {
        eprintln!("usage: cargo run --example fake_worm -- NEW_FOLDER");
        std::process::exit(2);
    };
    let root = Path::new(root);
    if let Err(e) = plant(root) {
        eprintln!("fake_worm: cannot create {root:?}: {e}");
        std::process::exit(1);
    }
    println!("Harmless worm traces planted in {root:?}. Try:");
    println!(
        "  unworm check --home {0}/home --projects {0}/code --advisories {0}/advisories",
        root.display()
    );
}
