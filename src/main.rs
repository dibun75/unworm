use std::env;
use std::ffi::OsString;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;

use unworm::ambient;
use unworm::apply;
use unworm::audit::{self, Audit};
use unworm::baseline::{self, Baseline, Changes};
use unworm::check::{self, Ecosystem, Level};
use unworm::decoy::Decoys;
use unworm::verify::{self, State};
use unworm::{clean, shown};

const USAGE: &str = "\
unworm: local-only incident kit for developer machines

Usage:
  unworm inventory [--verify] [--home DIR] [--projects DIR]...
  unworm check [--home DIR] [--projects DIR]... [--advisories DIR]
  unworm baseline [--replace] [--home DIR] [--projects DIR]...
  unworm decoy [--apply | --remove] [--home DIR]
  unworm respond [--apply] [--home DIR] [--projects DIR]... [--advisories DIR]
  unworm undo QUARANTINE_DIR
  unworm audit [--github] [--npm] --since YYYY-MM-DD

inventory  Lists where credentials are usually stored. Never opens those files.
           Also names logins in the system keychain and environment variables that
           look like credentials, never their values.
           With --verify it asks GitHub and npm, through their own commands (gh
           and npm), if your saved logins still work.
check      Looks for signs of known credential-stealing worms. Shows file paths
           and reasons, never file contents.
baseline   Saves a list of what starts by itself, while your machine is healthy.
           After that, check also shows what is new or changed. The list has
           paths and hashes, never file contents.
decoy      Shows where fake keys would fit. With --apply it places them, and check
           then tells you if something read one. --remove deletes them again.
respond    Runs the check, then prints a step-by-step plan in a safe order.
           With --apply it also does the evidence, stop and move-aside steps,
           asking before each one.
undo       Puts back the files that respond --apply moved aside.
audit      Lists what was done in your name on GitHub or npm since that day.
           Sends read-only requests through your own gh and npm logins.

baseline only writes its own list, in ~/.unworm. Only decoy --apply or --remove,
respond --apply and undo change anything else. Only audit and
inventory --verify use the network. Do not run those two on a machine that may be
infected: a worm could have replaced gh or npm. Use a clean device.

Options:
  --home DIR        Check this home folder instead of yours
  --projects DIR    Also check projects below DIR (repeatable)
  --apply           respond: carry out steps, asking before each one
  --advisories DIR  Folder of OSV malicious-package files (MAL-*.json)
                    for npm, PyPI or both
  -h, --help        Show this help
  -V, --version     Show the version

On Windows, decoy, respond and undo are not supported yet.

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
    verify: bool,
    replace: bool,
    remove: bool,
}

fn home_folder() -> Option<PathBuf> {
    env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

fn parse(mut args: impl Iterator<Item = OsString>, command: &str) -> Result<Options, String> {
    let mut home = home_folder();
    let mut own_home = true;
    let mut projects = Vec::new();
    let mut advisories = None;
    let mut apply = false;
    let mut verify = false;
    let mut replace = false;
    let mut remove = false;
    while let Some(arg) = args.next() {
        let name = arg.to_string_lossy().into_owned();
        if name == "--apply" && matches!(command, "respond" | "decoy") {
            apply = true;
            continue;
        }
        if name == "--verify" && command == "inventory" {
            verify = true;
            continue;
        }
        if name == "--remove" && command == "decoy" {
            remove = true;
            continue;
        }
        if name == "--replace" && command == "baseline" {
            replace = true;
            continue;
        }
        let known = name == "--home"
            || (command != "decoy" && name == "--projects")
            || (matches!(command, "check" | "respond") && name == "--advisories");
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
    if apply && remove {
        return Err("use --apply or --remove, not both".into());
    }
    if verify && !own_home {
        return Err("--verify checks your own logins, so it does not go with --home".into());
    }
    Ok(Options {
        home: home.ok_or("cannot find your home folder, pass --home DIR")?,
        own_home,
        projects,
        advisories,
        apply,
        verify,
        replace,
        remove,
    })
}

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let command = args.first().map(|a| a.to_string_lossy().into_owned());
    if cfg!(windows) && args.is_empty() && io::stdin().is_terminal() {
        return start_menu();
    }
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if cfg!(windows) && matches!(command.as_deref(), Some("decoy" | "respond" | "undo")) {
        // Windows may stop recording when files are read, so a decoy that looks
        // untouched would prove nothing.
        eprintln!(
            "unworm: decoy, respond and undo are not supported on Windows yet. Nothing was changed.\n\
             Use `unworm check` to look for worm signs."
        );
        return ExitCode::from(2);
    }
    let run: fn(&Options) -> ExitCode = match command.as_deref() {
        Some("inventory") => inventory,
        Some("check") => run_check,
        Some("baseline") => run_baseline,
        Some("decoy") => run_decoy,
        Some("respond") => run_respond,
        Some("audit") => return run_audit(&args[1..]),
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

/// Without a command, unworm was probably opened from the Start menu. That
/// window closes when the program ends, so it waits before and after.
fn start_menu() -> ExitCode {
    println!(
        "Unworm looks for signs of worms that steal developer credentials.\n\
         It is a command-line tool: open Terminal and run unworm --help for everything\n\
         it can do.\n\n\
         Press Enter to check this PC now. That changes nothing and uses no network.\n\
         To stop, close this window."
    );
    let mut line = String::new();
    // Nothing is read when the input was closed instead.
    if !matches!(io::stdin().read_line(&mut line), Ok(1..)) {
        return ExitCode::SUCCESS;
    }
    let code = match parse(std::iter::empty(), "check") {
        Ok(options) => run_check(&options),
        Err(message) => fail(&message),
    };
    println!("\nPress Enter to close this window.");
    let _ = io::stdin().read_line(&mut line);
    code
}

fn inventory(options: &Options) -> ExitCode {
    let mut report = unworm::Report::default();
    unworm::scan_home(&options.home, &mut report);
    for dir in &options.projects {
        unworm::scan_projects(dir, &mut report);
    }

    // A damaged list is reported by check.
    let decoys = Decoys::load(&options.home).unwrap_or_default();
    for f in &report.findings {
        let note = if decoys.contains(&options.home, &f.path) {
            "  [decoy, not a real key]"
        } else if f.exposed {
            "  [other users may be able to read this]"
        } else {
            ""
        };
        println!("{:<16} {}{note}", f.kind, shown(&f.path));
    }
    println!(
        "\n{} possible credential location(s). No file was opened.",
        report.findings.len()
    );
    let ambient = Ambient::of(options);
    ambient.print();
    if cfg!(windows) {
        println!("Not checked: who else can read these files.");
    }
    for (path, kind) in &report.errors {
        eprintln!("could not check {}: {kind}", shown(path));
    }
    let mut unknown = false;
    if options.verify {
        println!("\nAsked the providers:");
        for (name, state) in [
            ("GitHub CLI", verify::github()),
            ("npm", verify::npmjs(&options.home)),
        ] {
            let (label, text) = match state {
                State::Works(text) => ("WORKS", text),
                State::Refused(text) => ("no login", text),
                State::Unknown(text) => {
                    unknown = true;
                    ("unknown", text)
                }
            };
            let text = clean(&text);
            println!("{name:<16} {label:<9} {text}");
        }
        println!("Not asked: every other login in the list.");
    }
    if report.errors.is_empty() && !unknown {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Credentials of this user that are not files.
#[derive(Default)]
struct Ambient {
    logins: Vec<(&'static str, &'static str)>,
    variables: Vec<String>,
    /// Why the system keychain or keyring could not be checked.
    not_checked: Option<String>,
}

impl Ambient {
    fn of(options: &Options) -> Self {
        // Another home folder has nothing to do with this user's session.
        if !options.own_home {
            return Self::default();
        }
        let (logins, not_checked) = match ambient::saved_logins() {
            Ok(found) => (found, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        Ambient {
            logins,
            variables: ambient::variables(env::vars_os().map(|(name, _)| name)),
            not_checked,
        }
    }

    fn print(&self) {
        if !self.logins.is_empty() {
            println!("\nSaved in the system keychain (names only, no password was read):");
            for (kind, name) in &self.logins {
                println!("{kind:<16} {name}");
            }
        }
        if !self.variables.is_empty() {
            println!("\nEnvironment variables that look like credentials (names only):");
            for name in &self.variables {
                println!("  {}", clean(name));
            }
        }
        if let Some(why) = &self.not_checked {
            println!("\nNot checked: the system keychain or keyring ({why}).");
        }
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

/// Add what changed since the saved list to the report. The text says how the
/// comparison went.
fn compare(options: &Options, report: &mut check::Report) -> String {
    let mut text = compare_baseline(options, report);
    match Decoys::load(&options.home) {
        Ok(decoys) if decoys.count() > 0 => {
            let (findings, errors) = decoys.check(&options.home);
            text.push_str(&format!(
                "\nLooked at {} decoy key(s): {} touched.",
                decoys.count(),
                findings.len()
            ));
            report.findings.extend(findings);
            for (path, e) in errors {
                report
                    .errors
                    .push((path.display().to_string(), e.to_string()));
            }
        }
        Ok(_) => {}
        Err(e) => report.errors.push(("decoy keys".into(), e.to_string())),
    }
    text
}

fn run_decoy(options: &Options) -> ExitCode {
    let home = &options.home;
    let mut decoys = match Decoys::load(home) {
        Ok(decoys) => decoys,
        Err(e) => {
            eprintln!("unworm: {e}");
            return ExitCode::FAILURE;
        }
    };
    if !options.apply && !options.remove {
        for path in Decoys::free(home) {
            println!("a decoy fits here: {path:?}");
        }
        println!(
            "\n{} decoy(s) in place. Nothing was changed.\n\
             --apply puts a fake key in each place above, --remove deletes the decoys.",
            decoys.count()
        );
        return ExitCode::SUCCESS;
    }
    let (done, results) = if options.apply {
        ("watching", decoys.place(home))
    } else {
        ("removed", decoys.remove(home))
    };
    let results = match results {
        Ok(results) => results,
        Err(e) => {
            eprintln!("unworm: stopped: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut failed = false;
    for (path, result) in results {
        match result {
            Ok(()) => println!("{done:<9} {path:?}"),
            Err(e) => {
                failed = true;
                eprintln!("skipped   {path:?}: {e}");
            }
        }
    }
    println!("{} decoy(s) in place.", decoys.count());
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Windows starts the full path of a project folder with extra characters.
fn shown_area(name: &str) -> String {
    shown(name.trim_start_matches(r"\\?\"))
}

fn compare_baseline(options: &Options, report: &mut check::Report) -> String {
    match Baseline::load(&options.home) {
        Ok(Some(saved)) => {
            let Changes {
                findings,
                not_compared,
            } = saved.compare(&report.areas);
            let mut text = format!(
                "Compared what starts by itself with the list you saved {}: {} new or changed.",
                saved.age(),
                findings.len()
            );
            for area in not_compared {
                let area = shown_area(&area);
                text.push_str(&format!("\nNot compared, not in that list: {area}."));
            }
            report.findings.extend(findings);
            text
        }
        Ok(None) => "Not checked: what is new on this machine. While it is healthy, run\n\
                     unworm baseline to save a list to compare with."
            .to_string(),
        Err(e) => {
            let place = baseline::file(&options.home).display().to_string();
            report.errors.push((place, e.to_string()));
            "Not checked: what is new on this machine.".to_string()
        }
    }
}

fn run_baseline(options: &Options) -> ExitCode {
    let mut report = scan(options);
    if report.findings.iter().any(|f| f.level == Level::Known) {
        eprintln!(
            "unworm: not saved, because this machine has signs of a known worm.\n\
             Run unworm check to see them."
        );
        return ExitCode::from(3);
    }
    let review = report.findings.len();
    let old = match Baseline::load(&options.home) {
        Ok(old) => old,
        // A damaged list can only be replaced, when asked.
        Err(e) if options.replace => {
            eprintln!("unworm: replacing the old list: {e}");
            None
        }
        Err(e) => {
            eprintln!("unworm: {e}. Use --replace to save a new one.");
            return ExitCode::FAILURE;
        }
    };
    if let Some(old) = &old {
        let Changes {
            findings: changes,
            not_compared,
        } = old.compare(&report.areas);
        for f in &changes {
            println!("{}\n            {}", shown(&f.place), f.reason);
        }
        println!("{} new or changed since your saved list.", changes.len());
        for area in &not_compared {
            println!("Not in your saved list yet: {}.", shown_area(area));
        }
        if !options.replace {
            println!(
                "Nothing was saved. If you recognise all of it, run this again with --replace."
            );
            let same = changes.is_empty() && not_compared.is_empty();
            return ExitCode::from(if same { 0 } else { 3 });
        }
    }
    match baseline::save(&options.home, &report.areas, old) {
        Ok(count) => println!(
            "Saved a list of {count} thing(s) that start by themselves or can make others start:\n\
             {}\n\
             From now on, unworm check shows what is new or changed.",
            shown(baseline::file(&options.home))
        ),
        Err(e) => {
            let place = baseline::file(&options.home).display().to_string();
            report.errors.push((place, format!("not saved: {e}")));
        }
    }
    if review > 0 {
        println!(
            "unworm check has {review} item(s) to review. Look at them now: if a worm is\n\
             already here, it is in the list too."
        );
    }
    for (place, why) in &report.errors {
        eprintln!("could not check {}: {why}", shown(place));
    }
    if report.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_audit(args: &[OsString]) -> ExitCode {
    let (mut github, mut npm, mut since) = (false, false, None);
    let mut args = args.iter().map(|a| a.to_string_lossy());
    while let Some(arg) = args.next() {
        match arg.as_ref() {
            "--github" => github = true,
            "--npm" => npm = true,
            "--since" => since = args.next().filter(|day| audit::is_date(day)),
            _ => return fail(&format!("unknown option {arg:?}")),
        }
    }
    let Some(since) = since.filter(|_| github || npm) else {
        return fail("audit needs --github or --npm, and --since YYYY-MM-DD");
    };
    let (mut known, mut incomplete) = (false, false);
    let mut show = |provider: &str, result: Result<Audit, String>, pages: &[&str]| {
        match result {
            Ok(audit) => {
                known |= audit.entries.iter().any(|e| e.level == Level::Known);
                incomplete |= !audit.errors.is_empty();
                print_audit(provider, &since, &audit);
            }
            Err(e) => {
                incomplete = true;
                eprintln!("unworm: cannot ask {provider}: {}", clean(&e));
            }
        }
        println!("Also check these pages yourself:");
        for page in pages {
            println!("  {page}");
        }
    };
    if github {
        let pages = [
            "https://github.com/settings/security-log",
            "https://github.com/settings/applications",
            "https://github.com/settings/keys",
            "https://github.com/settings/tokens",
        ];
        show("GitHub", Audit::github(&since), &pages);
    }
    if npm {
        let result = match home_folder() {
            Some(home) => Audit::npm(&since, &home),
            None => Err("cannot find your home folder".to_string()),
        };
        show("npm", result, &["https://www.npmjs.com/settings/~/tokens"]);
    }
    if known {
        ExitCode::from(3)
    } else if incomplete {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn print_audit(provider: &str, since: &str, audit: &Audit) {
    println!(
        "{provider} activity of {} since {since}, times in UTC\n",
        audit.login
    );
    for entry in &audit.entries {
        let label = match entry.level {
            Level::Known => "KNOWN SIGN",
            Level::Review => "",
        };
        // Names come from the provider, so control characters are removed.
        let text = clean(&entry.text);
        println!("{:<24} {label:<10} {text}", entry.time);
    }
    println!(
        "\n{} item(s). Look for anything you did not do yourself.",
        audit.entries.len()
    );
    for (what, why) in &audit.errors {
        eprintln!("not fully checked: {}: {}", clean(what), clean(why));
    }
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
    let mut report = scan(options);
    let compared = compare(options, &mut report);
    let mut inventory = unworm::Report::default();
    unworm::scan_home(&options.home, &mut inventory);
    for dir in &options.projects {
        unworm::scan_projects(dir, &mut inventory);
    }
    let ambient = Ambient::of(options);
    let decoys = Decoys::load(&options.home).unwrap_or_default();
    let real = inventory.findings.iter();
    let real = real.filter(|f| !decoys.contains(&options.home, &f.path));
    let mut kinds: Vec<&str> = real.map(|f| f.kind).collect();
    kinds.extend(ambient.logins.iter().map(|(kind, _)| *kind));
    if !ambient.variables.is_empty() {
        kinds.push("environment variables (names: unworm inventory)");
    }
    print!("{}", unworm::respond::plan(&report.findings, &kinds));
    println!("\n{compared}");
    if report.findings.iter().any(|f| f.level == Level::Review) {
        println!("This plan leaves out items to review. Run unworm check to see them.");
    }
    for (place, why) in &report.errors {
        eprintln!("could not check {place:?}: {why}");
    }
    for (path, kind) in &inventory.errors {
        eprintln!("could not check {path:?}: {kind}");
    }
    if let Some(why) = &ambient.not_checked {
        println!("\nNot checked: the system keychain or keyring ({why}).");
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
    let mut report = scan(options);
    let compared = compare(options, &mut report);

    for f in &report.findings {
        let label = match f.level {
            Level::Known => "KNOWN SIGN",
            Level::Review => "REVIEW",
        };
        println!("{label:<11} {}\n            {}", shown(&f.place), f.reason);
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
    println!("{compared}");
    if !report.windows_seen.is_empty() {
        let seen = report.windows_seen.iter();
        let seen: Vec<String> = seen.map(|(what, n)| format!("{n} {what}")).collect();
        println!("Looked at {}.", seen.join(", "));
    }
    if options.projects.is_empty() {
        println!("Not checked: projects. Add --projects DIR.");
    }
    for ecosystem in [Ecosystem::Npm, Ecosystem::PyPI] {
        let name = ecosystem.name();
        let seen = report.packages_seen.get(&ecosystem).unwrap_or(&0);
        match report.advisory_count(ecosystem) {
            0 => println!(
                "Not checked: {seen} {name} package(s) against malicious-package records.\n\
                 Add --advisories DIR with {name} records."
            ),
            records => {
                println!(
                    "Compared {seen} {name} package(s) with {records} malicious {name} record(s)."
                )
            }
        }
    }
    for (place, why) in &report.errors {
        eprintln!("could not check {}: {why}", shown(place));
    }
    if !report.findings.is_empty() {
        ExitCode::from(3)
    } else if !report.errors.is_empty() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
