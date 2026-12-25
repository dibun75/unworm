# unworm

A local-only incident kit for developer machines hit by credential-stealing
supply-chain worms. Early development: version 0.0.1 has one command.

## `unworm inventory`

Lists the places on this machine where developer credentials are usually
stored, so you know what a worm could have taken.

```
unworm inventory                       # known locations in your home folder
unworm inventory --projects ~/code     # also look for .env and .npmrc files in projects
```

It is read-only and makes no network calls. It checks file names and
permissions only: it never opens a credential file, so it cannot show a
secret. A listed file may turn out to hold no credential.

Files that other users on the machine can read are flagged on macOS and Linux.
Credentials kept elsewhere, such as in the system keychain or in environment
variables, are not detected.

`--projects` goes 8 folders deep, does not follow symbolic links, and skips
`.git`, `node_modules`, `target`, `.venv` and `venv`.

## Planned

`check` (offline infection scan), `respond` (guided containment and rotation in
a safe order) and `audit`. None of these exist yet.

## Licence

Apache-2.0
