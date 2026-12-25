use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
unworm: local-only incident kit for developer machines

Usage:
  unworm inventory [--home DIR] [--projects DIR]...

Lists where credentials are usually stored. Read-only, makes no network
calls, and never opens a credential file.

Options:
  --home DIR      Check this home folder instead of yours
  --projects DIR  Also look for .env and .npmrc files below DIR (repeatable)
  -h, --help      Show this help
  -V, --version   Show the version";

fn fail(message: &str) -> ExitCode {
    eprintln!("unworm: {message}\n\n{USAGE}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let command = args.next().map(|a| a.to_string_lossy().into_owned());
    match command.as_deref() {
        Some("inventory") => {}
        None | Some("-h" | "--help") => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Some("-V" | "--version") => {
            println!("unworm {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Some(other) => return fail(&format!("unknown command {other:?}")),
    }

    let mut home = env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|h| !h.is_empty())
        .map(PathBuf::from);
    let mut projects = Vec::new();
    while let Some(arg) = args.next() {
        let name = arg.to_string_lossy().into_owned();
        match name.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--home" | "--projects" => {
                let Some(dir) = args.next().map(PathBuf::from) else {
                    return fail(&format!("{name} needs a folder"));
                };
                if !dir.is_dir() {
                    return fail(&format!("not a folder: {}", dir.display()));
                }
                if name == "--home" {
                    home = Some(dir);
                } else {
                    projects.push(dir);
                }
            }
            _ => return fail(&format!("unknown option {name:?}")),
        }
    }
    let Some(home) = home else {
        return fail("cannot find your home folder, pass --home DIR");
    };

    let mut report = unworm::Report::default();
    unworm::scan_home(&home, &mut report);
    for dir in &projects {
        unworm::scan_projects(dir, &mut report);
    }

    for f in &report.findings {
        let note = if f.exposed {
            "  [other users may be able to read this]"
        } else {
            ""
        };
        // Debug formatting escapes control characters in file names.
        println!("{:<16} {:?}{note}", f.kind, f.path);
    }
    println!(
        "\n{} possible credential location(s). No file was opened.",
        report.findings.len()
    );
    for (path, kind) in &report.errors {
        eprintln!("could not check {path:?}: {kind}");
    }
    if report.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
