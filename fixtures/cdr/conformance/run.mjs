#!/usr/bin/env node
// CDR v1 conformance runner. Checks any verifier's command line against
// manifest.json: the exit code must match for every case.
//
//   node run.mjs --cmd "cdr-verify {record} --keys {keys} {dir} {strict} --offline"
//   node run.mjs --cmd "python -m certifieddata_verify.cdr {record} --keys {keys} {dir} {strict}"
//   node run.mjs -- "/path with spaces/verifier" {record} --keys {keys} {dir} {strict}
//
// --cmd is split on spaces; after a bare -- every argument is one word, so
// paths with spaces work.
//
// Placeholders, each its own word in --cmd:
//   {record}  path to the record or Croissant file
//   {keys}    path to the keys file the verifier should trust
//   {dir}     "--dir <folder>", or "--record-only" when the case has no folder
//   {strict}  "--strict" when the case asks for it, otherwise nothing
// --dir-flag / --record-only-flag / --strict-flag change those spellings.
// No shell is used and nothing touches the network.

import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const all = process.argv.slice(2);
const dd = all.indexOf("--");
const args = dd >= 0 ? all.slice(0, dd) : all;
const tail = dd >= 0 ? all.slice(dd + 1) : null;
const opt = (name, dflt) => { const i = args.indexOf(name); return i >= 0 && args[i + 1] !== undefined ? args[i + 1] : dflt; };
const cmd = opt("--cmd");
if (!cmd && !(tail && tail.length)) {
  process.stderr.write('usage: node run.mjs [--only id,id] [--json] --cmd "<verifier> {record} --keys {keys} {dir} {strict}"\n   or: node run.mjs [--only id,id] [--json] -- <verifier> {record} --keys {keys} {dir} {strict}\n');
  process.exit(64);
}
const dirFlag = opt("--dir-flag", "--dir");
const recordOnlyFlag = opt("--record-only-flag", "--record-only");
const strictFlag = opt("--strict-flag", "--strict");
const only = opt("--only") ? new Set(opt("--only").split(",")) : null;
const asJson = args.includes("--json");

const manifest = JSON.parse(readFileSync(join(here, "manifest.json"), "utf8"));
const words = tail && tail.length ? tail : cmd.trim().split(/\s+/);
const results = [];
for (const c of manifest.cases) {
  if (only && !only.has(c.id)) continue;
  const argv = words.flatMap((w) => {
    if (w === "{record}") return [join(here, c.record)];
    if (w === "{keys}") return [join(here, c.keys)];
    if (w === "{dir}") return c.dir ? [dirFlag, join(here, c.dir)] : recordOnlyFlag ? [recordOnlyFlag] : [];
    if (w === "{strict}") return c.strict ? [strictFlag] : [];
    return [w];
  });
  const r = spawnSync(argv[0], argv.slice(1), { encoding: "utf8", env: { ...process.env, NO_COLOR: "1" } });
  const got = r.status;
  const pass = got === c.expect.exit_code;
  results.push({ id: c.id, expect: c.expect, exit_code: got, pass, ...(pass ? {} : { stdout: r.stdout, stderr: r.stderr || (r.error && r.error.message) }) });
}
const failed = results.filter((r) => !r.pass);
if (asJson) process.stdout.write(JSON.stringify({ passed: results.length - failed.length, failed: failed.length, results }, null, 2) + "\n");
else {
  for (const r of results) process.stdout.write((r.pass ? "pass  " : "FAIL  ") + r.id.padEnd(32) + " expected " + r.expect.verdict + " (exit " + r.expect.exit_code + "), got exit " + r.exit_code + "\n");
  process.stdout.write("\n" + (results.length - failed.length) + "/" + results.length + " cases pass\n");
}
process.exit(failed.length ? 1 : 0);
