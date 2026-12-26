# Privacy and security review, 26 December 2026

Covers the source at commit 22f46a0 and the published 0.0.1 packages. This is an
engineering review, not legal advice.

**Status, 26 December 2026:** the owner approved all seven proposed changes and they
were made the same day. The items under "For the owner only" are still open. The
AWS audit and automatic network isolation are left out of v0.1. The text below
describes the state before the changes.

## Summary

- Unworm collects nothing. It has no server, telemetry or accounts, and the
  author receives no data from users.
- A pattern search found no secrets in the git history, and none of the 21
  dependencies has a known vulnerability in OSV.
- One problem to fix before release: names taken from scanned files can send
  control codes to the terminal (S1). An infected project could use this to hide
  or fake parts of the output.
- Before the repository is public: the commits carry this Mac's user and computer
  name, and there is no SECURITY.md.

## Data inventory

| Data | Where it goes | Needed? | Recommendation |
|---|---|---|---|
| Credential file names and permissions (`inventory`) | Screen | Yes | Keep. Files are never opened |
| Shell files, services, crontab, hooks, lockfiles (`check`) | Read in memory. Screen shows path, line number and reason | Yes | Keep |
| Process command lines (`check`) | Read in memory. Screen shows only the process id and the worm's name | Yes | Keep |
| Evidence copies (`respond --apply`) | `~/unworm-evidence-*`, private folder. Can contain live secrets, kept until the user deletes it | Yes | Keep, add a reminder to delete (P1) |
| Quarantined files | `~/unworm-quarantine-*`, private folder | Yes | Same as above |
| Login name, token permissions, 2FA setting (`--verify`) | Screen. Requests go to github.com and npmjs.com through `gh` and `npm` | Yes, opt-in | Keep. Tokens are never read |
| Repository, key and token names, activity (`audit`) | Screen. Same route | Yes, opt-in | Keep |

## Security findings

| No. | Severity | Where | Issue | Proposed fix | Effort |
|---|---|---|---|---|---|
| S1 | Medium | `src/main.rs` (`run_check`), `src/respond.rs` (`quote`), `src/apply.rs` (`ask`) | Package versions, and paths inside printed commands, are shown without removing control codes. Confirmed with a test project | Escape them everywhere, add a test | Small |
| S2 | Medium | `src/check.rs` (`ps`, `crontab`), `src/apply.rs` (`kill`, `launchctl`, `systemctl`, `id`) | System commands are found through PATH. A worm that changes PATH could supply a fake one that hides it | Use the fixed system locations | Small |
| S3 | Low | `src/verify.rs`, `src/audit.rs` | `gh` and `npm` also come from PATH, and cannot have a fixed location | Keep the README advice not to use these on an infected machine, and add it to `--help` | Small |
| S4 | Low | `src/apply.rs` (`copy`) | A file could be swapped for a link between being checked and being copied, by a worm that is still running | Refuse links when opening | Small |

Checked, with no problem found: evidence folders are private to the user, `undo`
never overwrites and rejects damaged manifests, a process id is checked again
before the process is stopped, provider requests are read-only, and provider error
text from npm is not shown.

## Repository and packages

| No. | Issue | Proposed fix |
|---|---|---|
| R1 | All commits carry the Mac's user and computer name instead of a chosen name and email | Set a GitHub no-reply address and rewrite the local commits. Safe while nothing has been pushed. The commit id recorded in the crates.io 0.0.1 package would then match nothing, which is harmless |
| R2 | `CLAUDE.md` is committed and names another project of the owner | Remove that name, or keep the file out of the public repository. It has to go from the history too |
| R3 | `HANDOVER.md` holds private plans and is not ignored, so it could be committed by accident | Add it to `.git/info/exclude` |
| R4 | No SECURITY.md, which the project rules require | Add one that points to GitHub private vulnerability reporting, so no email address is needed |

A search of the crates.io package found no personal data, and PyPI lists no author
or email. npm shows the email address of the npm account publicly on the package.

## Legal pages

Unworm sends nothing to the author, so a full privacy policy is probably not
needed. A short privacy section in the README is enough to say what is read, what
`--verify` and `audit` send and to whom, and that saved evidence can contain
secrets (P2). The Apache-2.0 licence already disclaims warranty and limits
liability as far as the law allows. A lawyer should confirm this if the project
becomes commercial.

## For the owner only

- Decide whether the email address on the npm account may stay public. It can be
  changed in the npm account settings.
- Turn on private vulnerability reporting when the repository becomes public.

## Proposed changes, to approve one by one

1. S1: remove control codes from all output.
2. S2: use fixed locations for system commands.
3. S3 and S4: help text, and refusing links when copying evidence.
4. P1 and P2: a reminder to delete evidence, and a privacy section in the README.
5. R1: a no-reply commit address, and a rewrite of the local history.
6. R2: take the other project's name out of `CLAUDE.md` and its history.
7. R3 and R4: exclude `HANDOVER.md`, add SECURITY.md.
