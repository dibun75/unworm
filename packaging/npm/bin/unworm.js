#!/usr/bin/env node
"use strict";
// Runs the bundled binary for this platform. No install scripts, no downloads.
const { spawnSync } = require("node:child_process");
const path = require("node:path");

const windows = process.platform === "win32";
// Windows on ARM runs the Intel program.
const bin = windows
  ? path.join(__dirname, "win32-x64", "unworm.exe")
  : path.join(__dirname, `${process.platform}-${process.arch}`, "unworm");
const result = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
if (result.error) {
  console.error(`unworm: cannot run ${bin}: ${result.error.message}`);
  process.exit(1);
}
process.exit(result.status ?? 1);
