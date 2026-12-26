use std::env;
use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use unworm::apply;
use unworm::check::{self, Level};

const USAGE: &str = "\
unworm: local-only incident kit for developer machines

Usage:
  unworm inventory [--home DIR] [--projects DIR]...
  unworm check [--home DIR] [--projects DIR]... [--advisories DIR]
  unworm respond [--apply] [--home DIR] [--projects DIR]... [--advisories DIR]
  unworm undo QUARANTINE_DIR

inventory  Lists where credentials are usually stored. Never opens those files.
check      Looks for signs of known credential-stealing worms. Shows file paths
           and reasons, never file contents.
respond    Runs the check, then prints a step-by-step plan in a safe order.
           With --apply it also does the evidence, stop and move-aside steps,
           asking before each one.
undo       Puts back the files that respond --apply moved aside.

Only respond --apply and undo change anything. No command makes network calls.

Options:
  --home DIR        Check this home folder instead of yours
  --projects DIR    Also check projects below DIR (repeatable)
  --apply           respond: carry out steps, asking before each one
  --advisories DIR  Folder of OSV malicious-package files (MAL-*.json)
  -h, --help        Show this help
  -V, --version     Show the version

Exit codes: 0 finished, 1 something could not be checked, 2 wrong usage,
3 found something";

fn fail(message: &str) -> ExitCode {
    eprintln!("unworm: {message}\n\n{USAGE}");
    ExitCode::from(2)
}

struct Options {
    home: PathBuf,
    /// The home folder is this user's own, so live system state applies to it.
    own_home: bool,
    projects: Vec<PathBuf>,
    advisories: Option<PathBuf>,
    apply: bool,
}

fn parse(mut args: impl Iterator<Item = OsString>, command: &str) -> Result<Options, String> {
    let mut home = env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|h| !h.is_empty())
        .map(PathBuf::from);
    let mut own_home = true;
    let mut projects = Vec::new();
    let mut advisories = None;
    let mut apply = false;
    while let Some(arg) = args.next() {
        let name = arg.to_string_lossy().into_owned();
        if name == "--apply" && command == "respond" {
            apply = true;
            continue;
        }
        let known = matches!(name.as_str(), "--home" | "--projects")
            || (command != "inventory" && name == "--advisories");
        if !known {
            return Err(format!("unknown option {name:?}"));
        }
        let dir = args
            .next()
            .map(PathBuf::from)
            .ok_or_else(|| format!("{name} needs a folder"))?;
        if !dir.is_dir() {
            return Err(format!("not a folder: {dir:?}"));
        }
        match name.as_str() {
            "--home" => {
                home = Some(dir);
                own_home = false;
            }
            "--projects" => projects.push(dir),
            _ => advisories = Some(dir),
        }
    }
    Ok(Options {
        home: home.ok_or("cannot find your home folder, pass --home DIR")?,
        own_home,
        projects,
        advisories,
        apply,
    })
}

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let command = args.first().map(|a| a.to_string_lossy().into_owned());
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let run: fn(&Options) -> ExitCode = match command.as_deref() {
        Some("inventory") => inventory,
        Some("check") => run_check,
        Some("respond") => run_respond,
        Some("undo") if args.len() == 2 => return undo(PathBuf::from(&args[1])),
        Some("undo") => return fail("undo needs one quarantine folder"),
        Some("-V" | "--version") => {
            println!("unworm {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        other => return fail(&format!("unknown command {:?}", other.unwrap_or(""))),
    };
    let name = command.unwrap_or_default();
    match parse(args.into_iter().skip(1), &name) {
        Ok(options) => run(&options),
        Err(message) => fail(&message),
    }
}

fn inventory(options: &Options) -> ExitCode {
    let mut report = unworm::Report::default();
    unworm::scan_home(&options.home, &mut report);
    for dir in &options.projects {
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

fn scan(options: &Options) -> check::Report {
    let mut report = check::Report::default();
    if let Some(dir) = &options.advisories {
        report.load_advisories(dir);
    }
    report.scan_home(&options.home);
    if options.own_home {
        report.scan_system();
    }
    for dir in &options.projects {
        report.scan_projects(dir);
    }
    report
}

fn undo(dir: PathBuf) -> ExitCode {
    let mut session = apply::Session::new(io::stdin().lock(), io::stdout());
    let result = session.undo(&dir);
    finish(result, session.problems)
}

fn finish(result: io::Result<()>, problems: usize) -> ExitCode {
    if let Err(e) = result {
        eprintln!("unworm: stopped: {e}");
        return ExitCode::FAILURE;
    }
    if problems > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run_respond(options: &Options) -> ExitCode {
    let report = scan(options);
    let mut inventory = unworm::Report::default();
    unworm::scan_home(&options.home, &mut inventory);
    for dir in &options.projects {
        unworm::scan_projects(dir, &mut inventory);
    }
    let kinds: Vec<&str> = inventory.findings.iter().map(|f| f.kind).collect();
    print!("{}", unworm::respond::plan(&report.findings, &kinds));
    for (place, why) in &report.errors {
        eprintln!("could not check {place:?}: {why}");
    }
    for (path, kind) in &inventory.errors {
        eprintln!("could not check {path:?}: {kind}");
    }
    let infected = report.findings.iter().any(|f| f.level == Level::Known);
    if options.apply && infected {
        let mut session = apply::Session::new(io::stdin().lock(), io::stdout());
        let result = session.apply(&report.findings, &options.home, options.own_home);
        return finish(result, session.problems);
    }
    if infected {
        ExitCode::from(3)
    } else if !report.errors.is_empty() || !inventory.errors.is_empty() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run_check(options: &Options) -> ExitCode {
    let report = scan(options);

    // Debug formatting escapes control characters in names.
    for f in &report.findings {
        let label = match f.level {
            Level::Known => "KNOWN SIGN",
            Level::Review => "REVIEW",
        };
        println!("{label:<11} {:?}\n            {}", f.place, f.reason);
    }
    let known = report
        .findings
        .iter()
        .filter(|f| f.level == Level::Known)
        .count();
    println!(
        "\n{known} known worm sign(s), {} item(s) to review.",
        report.findings.len() - known
    );
    if known > 0 {
        println!(
            "Do NOT revoke or rotate tokens yet: some of these worms destroy files when a\n\
             token stops working. Disconnect this machine from the network first."
        );
    } else {
        println!("This is not proof that the machine is clean.");
    }
    if options.projects.is_empty() {
        println!("Not checked: projects. Add --projects DIR.");
    }
    if options.advisories.is_none() {
        println!(
            "Not checked: packages against malicious-package advisories ({} package(s) seen).\n\
             Add --advisories DIR.",
            report.packages_seen
        );
    } else {
        println!(
            "Compared {} package(s) with {} malicious npm advisory record(s).",
            report.packages_seen,
            report.advisory_count()
        );
    }
    for (place, why) in &report.errors {
        eprintln!("could not check {place:?}: {why}");
    }
    if !report.findings.is_empty() {
        ExitCode::from(3)
    } else if !report.errors.is_empty() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
