# unworm

A local-only incident kit for developer machines hit by credential-stealing
supply-chain worms. Early development. Version 0.0.1 has only `inventory`;
`check` and `respond` are in the source but not released.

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
Credentials kept elsewhere, such as in the system keychain or in environment
variables, are not detected.

`--projects` goes 8 folders deep, does not follow symbolic links, and skips
`.git`, `node_modules`, `target`, `.venv` and `venv`.

`--verify` runs your own `gh` and `npm` commands to ask github.com and npmjs.com
whether the logins they have saved still work, and what GitHub allows. Unworm
never reads the tokens. If you think a machine is infected, do not use
`--verify` on it: keep it disconnected.

## `unworm check`

Looks for published signs of Shai-Hulud, Mini Shai-Hulud and ChainDrop, and for
things that run automatically: shell files, LaunchAgents, systemd user units,
crontab, git hooks, and Claude Code and VS Code project settings.

```
unworm check --projects ~/code
unworm check --projects ~/code --advisories ~/osv-npm
```

It is read-only and makes no network calls. It has to read these files, but it
only shows paths, line numbers and reasons, never their contents.

`--advisories` compares lockfiles (npm, Yarn, pnpm, Bun) and installed npm
packages with [OSV](https://osv.dev) malicious-package records that you have
downloaded. Without it, packages are not compared with any list.

Worms change their file names. Finding nothing is not proof that a machine is
clean. Package manager caches, PyPI packages and binary `bun.lockb` files are
not checked.

## `unworm respond`

Runs the check and prints a plan in a safe order: isolate, save evidence,
remove, confirm, rotate, audit. By itself it changes nothing. The order matters because some worms destroy files when a stolen token is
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
workflows. You decide what you recognise.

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

- `inventory`, `check`, `respond` and `undo` make no network calls.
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
