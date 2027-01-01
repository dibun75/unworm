# Microsoft Store listing

## Short description

Find out what a supply-chain worm could have taken from your PC, and look for its traces. Free, open source and local.

## Description

Some npm and Python packages carry worms that steal developer keys and spread in your name. Unworm is a free, open-source command-line tool that shows which credentials on your PC were within reach and looks for traces of known worms.

WHAT IT DOES
• unworm inventory lists the places where developer credentials are usually kept: npm, GitHub CLI, AWS, SSH keys, .env files, Windows Credential Manager and more. It never opens a credential file.
• unworm check looks for published signs of Shai-Hulud, Mini Shai-Hulud, Miasma, ChainDrop, DirtyBlanket and AI Hulud. It also looks at what starts by itself: startup folders, registry Run entries, scheduled tasks, PowerShell profiles, git hooks, and project settings for Claude Code, Gemini CLI, Cursor and VS Code.
• unworm baseline saves a list of what starts by itself while your PC is healthy. Later checks show what is new or changed.
• unworm audit lists what was done in your name on GitHub and npm since a date you choose, so you can spot changes you don't recognise. It uses the gh and npm commands you are already signed in to.
• unworm respond prints a step-by-step plan in a safe order. With --apply it helps you remove what it found: it asks before each step, saves copies first, and moves files aside instead of deleting them. unworm undo puts them back.

PRIVATE BY DESIGN
• No account, no tracking, no ads.
• inventory, check and baseline work offline. Only audit and inventory --verify go online, to GitHub and npm.
• It shows names, places and reasons, never the secrets themselves.
• It changes nothing unless you ask it to with respond --apply or undo. baseline saves one small list of its own.

HOW TO USE IT
Open Terminal and type: unworm --help
You can also open Unworm from the Start menu to check this PC.

GOOD TO KNOW
• Finding nothing is not proof that a PC is clean. Worms change their names. Unworm is not an antivirus and does not replace one.
• The decoy command works on macOS and Linux only for now.
• If you think your PC is infected, disconnect it from the network first, and don't revoke your tokens yet. Some of these worms destroy files when a stolen token stops working.

Source code and full guide: https://unworm.dev

## Product features

- Lists where developer credentials are kept, without opening the files
- Looks for published signs of six worm families
- Checks startup folders, registry Run entries and scheduled tasks
- Helps you remove a known worm step by step, and can undo it
- Shows what is new since a list you saved while the PC was healthy
- Lists recent changes in your GitHub and npm accounts
- No account, no tracking, open source

## Search terms

supply chain, npm, malware check, credentials, developer security, command line, Shai-Hulud
