# CLAUDE.md for Unworm
## Cost rules
- Use Opus 5.6 (claude-opus-5-6) for this project. Conserve tokens.
- Read only the files a task needs. Tail/grep logs. Short replies. No subagents or deep research unless I ask.
## Git rules
- For now: commit locally only, NEVER push to GitHub until I say so. Once I allow pushing: push straight
  to main after local checks pass (cargo fmt, clippy -D warnings, cargo test). No branches or PRs unless I ask.
- No GitHub Actions while the repo is private (costs money). Run checks locally.
## Safety rules (this tool handles people's credentials)
- Never print, log, store or upload a secret value. Show paths, types, scopes only
  (e.g. "GitHub token in ~/.config/gh/hosts.yml, scopes repo,workflow").
- No telemetry, no network calls except the provider APIs a command clearly needs, and only after the user opts in.
- Read-only and dry-run by default. Every destructive step (kill, quarantine, network isolate, rotate, revoke)
  needs an explicit confirm and is reversible where possible (quarantine = move, never delete).
- Never test with live malware. Use a fake-worm fixture generator that plants harmless IOCs and persistence,
  inside a throwaway VM (Tart/UTM on the Mac, or a separate Linux VM). Never on my real home dir, never on a production server.
- Run the privacy-data-minimisation-review skill before going public.
## Licence
- Apache-2.0. SECURITY.md with a private reporting address. Signed releases (later).
