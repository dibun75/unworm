# unworm

A local-only incident kit for developer machines hit by credential-stealing
supply-chain worms. It lists the credentials a worm could have taken, looks for
traces of known worms, and guides you through a response in a safe order.

Website: [unworm.dev](https://unworm.dev)

**Do not revoke your tokens first.** Some of these worms destroy files when a
stolen token stops working. Disconnect the machine, then run `unworm respond`.

![Demo of unworm inventory, check and respond on harmless fake worm files](https://raw.githubusercontent.com/dibun75/unworm/main/docs/demo.gif)

## Install

```
cargo install unworm             # with Rust
npm install -g @dibun/unworm     # with Node.js
pipx install unworm              # with Python
```

With Homebrew:

```
brew tap dibun75/unworm https://github.com/dibun75/unworm
brew install dibun75/unworm/unworm
```

Or download the program for macOS, Linux or Windows, with checksums, from the
[latest release](https://github.com/dibun75/unworm/releases/latest).

Install it before you need it. If you think a machine is infected, keep it
disconnected and copy the `unworm` program over from a clean one.

## What has been tested

| System | State |
|---|---|
| macOS on Apple silicon | Tested, except stopping a real LaunchAgent |
| macOS on Intel | Only started, under Rosetta |
| Linux on ARM (Alpine, Debian 13) and Intel (Debian 13) | Tested in virtual machines, including stopping systemd services |
| Windows 11 on Intel or AMD | Everything except `decoy`, see [Windows](#windows). Tested on one real PC |

The automated tests for 0.4.0 passed on macOS on Apple silicon, on Ubuntu 24.04 and
Alpine on Intel, and on Ubuntu 24.04 on an emulated ARM processor. They have not been
run on Windows, where the commands were tried by hand. The Linux tests in the table
were done with earlier versions, on Intel in an emulated machine. Desktop keyrings
were tested on Debian 13 on ARM and Ubuntu 24.04 on Intel. For 0.4.1, which adds the signs
of AI Hulud, the tests were run on Linux on Intel only. For 0.5.0, which brings `respond
--apply` and `undo` to Windows, they passed on macOS on Apple silicon and Ubuntu 24.04 on
Intel, and the two commands were tried on a Windows 11 PC with harmless leftovers.

This is an early version, tested only against harmless imitations of the worms.
Read the plan that `unworm respond` prints before you use `--apply`.

## Windows

Everything except `decoy` works on Windows 10 (version 2004) and later. `decoy` says
so and changes nothing.

- `inventory` also names developer logins in Windows Credential Manager. It does not
  check which files other users can read.
- `check` and `baseline` look at startup folders, registry Run entries, scheduled
  tasks and PowerShell profiles.
- `respond --apply` also takes a worm's registry entries and scheduled tasks out. It
  saves a copy of each one first, and `undo` puts them back. Entries for all users
  need a terminal opened as administrator.
- Files that it moves aside get the ending `.quarantined`, so that a double click
  does not run them.

## `unworm inventory`

Lists the places on this machine where developer credentials are usually
stored, so you know what a worm could have taken.

```
unworm inventory                       # known locations in your home folder
unworm inventory --projects ~/code     # also look for .env and .npmrc files in projects
unworm inventory --verify              # also ask GitHub and npm if your logins still work
```

It is read-only and, without `--verify`, makes no network calls. It checks file names and
permissions only: it never opens a credential file, so it cannot show a
secret. A listed file may turn out to hold no credential.

Files that other users on the machine can read are flagged on macOS and Linux.

It also names:

- Developer logins in the macOS keychain or a Linux desktop keyring: GitHub CLI,
  Git (GitHub, GitLab, Bitbucket), PyPI, crates.io, Docker and Codex, and on
  macOS also Claude Code. It asks if each one exists and never asks for the
  password. On Linux this needs the `gdbus` command. Without it, Unworm says that
  the keyring was not checked.
- Environment variables that look like credentials, such as `NPM_TOKEN`, in the
  terminal where you run it. Values are never shown.

`--projects` goes 8 folders deep, does not follow symbolic links, and skips
`.git`, `node_modules`, `target`, `.venv` and `venv`.

`--verify` runs your own `gh` and `npm` commands to ask github.com and npmjs.com
whether the logins they have saved still work, and what GitHub allows. Unworm
never reads the tokens. If you think a machine is infected, do not use
`--verify` on it: keep it disconnected.

## `unworm check`

Looks for published signs of Shai-Hulud, Mini Shai-Hulud, Miasma, ChainDrop,
DirtyBlanket and AI Hulud, and for things that run automatically: shell files, LaunchAgents, systemd user
units, crontab, git hooks, and Claude Code, Gemini CLI, Cursor and VS Code
project settings.

```
unworm check --projects ~/code
unworm check --projects ~/code --advisories ~/osv
```

It is read-only and makes no network calls. It has to read these files, but it
only shows paths, line numbers and reasons, never their contents.

`--advisories` compares packages with [OSV](https://osv.dev) malicious-package
records that you have downloaded and unpacked
([npm](https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip),
[PyPI](https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip)). Without
it, packages are not compared with any list. It covers:

- npm: installed packages, and npm, Yarn, pnpm and Bun lockfiles.
- Python: installed packages, including virtual environments, and Poetry, uv,
  PDM and Pipenv lockfiles, `pylock.toml`, and exact versions in
  `requirements*.txt`.
- The npm, npx, Yarn, pnpm, Bun, pip and uv download caches in their usual
  places. A bad package that is only in a cache is listed for review, because it
  was downloaded but may never have been installed. For pnpm 11 this needs the
  `sqlite3` command, which macOS has. Without it, Unworm says that the cache was
  not checked.

After `unworm baseline`, it also shows what is new or changed since then.

Worms change their file names. Finding nothing is not proof that a machine is
clean. Source archives in the pip cache and binary `bun.lockb` files are not
checked.

## `unworm baseline`

A new worm has names that nobody knows yet, but it usually makes itself start
again. Run this while your machine is healthy:

```
unworm baseline --projects ~/code      # save the list
unworm check --projects ~/code         # later: also shows what is new or changed
unworm baseline --projects ~/code --replace   # accept the changes
```

It saves a list of what starts by itself: shell files, LaunchAgents and
LaunchDaemons, systemd units, your crontab, git hooks, and commands in Claude Code,
Gemini CLI and VS Code settings. It also covers your Git settings and SSH
`authorized_keys`. The list is `~/.unworm/baseline.json`. It has paths and SHA-256
hashes, never file contents, and only you can open it.

Something new is not always bad: installing an app can add a LaunchAgent. `respond`
never acts on these items. It cannot notice:

- a worm that was already there when you saved the list
- a worm that steals and leaves, without making itself start again
- a program that was swapped while the file that starts it stayed the same
- a worm that also changes your saved list, so keep a copy somewhere else

## `unworm decoy`

Some worms read your keys and leave nothing behind. Decoys are fake keys in places
that worms search. Nothing should read them, so `unworm check` tells you if
something did, and when.

```
unworm decoy             # show where fake keys would fit, change nothing
unworm decoy --apply     # place them, and watch the ones that were read again
unworm decoy --remove    # delete them
```

It never replaces a file, and only uses places where a fake key does not get in
the way of real tools: `.aws/credentials`, `.env`, `.git-credentials`, `.pypirc`
and `.ssh/id_rsa_old` in your home folder. Nothing runs in the background, so you
only hear about a read when you run `unworm check`.

This is new and lightly tested. Backups, antivirus and searches through your home
folder read files too, so a read is not proof of a worm. How often backups cause a
false alarm has not been measured. Unworm cannot tell which program it was. It does not notice
a copy made with `cp -c` on macOS.

## `unworm respond`

Runs the check and prints a plan in a safe order: isolate, save evidence,
remove, confirm, rotate, audit. By itself it changes nothing.
The order matters because some worms destroy files when a stolen token is
revoked.

`unworm respond --apply` also carries out part of the plan, asking before each
step:

1. Copies the worm's files to `~/unworm-evidence-…`, with SHA-256 hashes.
2. Stops its services and processes.
3. Moves its files to `~/unworm-quarantine-…`. Nothing is deleted.

You disconnect the network, edit shared files such as `.zshrc` and rotate
credentials yourself. `unworm undo FOLDER` puts quarantined files back. It does
not restart services or processes.

## `unworm audit`

```
unworm audit --github --since 2026-12-01
unworm audit --npm --since 2026-12-01
```

Lists what was done in your name on GitHub since that day: new repositories,
keys, collaborators, releases, webhooks and runners, pushes, and changes to
workflows. You decide what you recognise. It also searches your commits, of any
date, for the marker that AI Hulud puts in front of a stolen token. GitHub only
searches default branches.

`--npm` lists versions published of every package you can publish, whether they
run code when installed, and new access tokens. It runs your own `npm` command.

It sends read-only requests to
github.com through the [GitHub CLI](https://cli.github.com), using the login you
already have there. Unworm never reads the token. GitHub keeps only recent
activity, and the command says so when the list may be incomplete.

During an incident, run it from a clean device.

## Planned

Network isolation, `--verify` for more providers, and `audit` for AWS.

## Privacy

Unworm has no telemetry, accounts or server. Nothing it finds is sent to its
authors or anyone else.

- `inventory`, `check`, `baseline`, `decoy`, `respond` and `undo` make no network calls.
- `inventory --verify` and `audit` run your own `gh` and `npm` commands, which
  contact github.com and npmjs.com with the logins you already have.
- `respond --apply` saves copies of the worm's files, and of files it changed, in
  `~/unworm-evidence-…`. Only you can open that folder, but the copies can
  contain live secrets. Delete it, and `~/unworm-quarantine-…`, once you no
  longer need them.

## Trying it safely

From a source checkout, this plants harmless worm traces in a new folder and
refuses to touch an existing one:

```
cargo run --example fake_worm -- target/demo
```

`examples/demo.sh` runs a short demo on them.

## Licence

Apache-2.0
