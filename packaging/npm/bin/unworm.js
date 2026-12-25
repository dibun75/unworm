#!/usr/bin/env node
"use strict";
// Runs the bundled binary for this platform. No install scripts, no downloads.
const { spawnSync } = require("node:child_process");
const path = require("node:path");

const bin = path.join(__dirname, `${process.platform}-${process.arch}`, "unworm");
const result = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
if (result.error) {
  console.error(`unworm: cannot run ${bin}: ${result.error.message}`);
  process.exit(1);
}
process.exit(result.status ?? 1);
