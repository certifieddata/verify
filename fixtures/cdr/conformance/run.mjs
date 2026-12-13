#!/usr/bin/env node
// CDR v1 conformance runner. Checks any verifier's command line against
// manifest.json: for every case the verifier must exit with the expected code
// AND say the expected verdict. A verifier that crashes, cannot be started, or
// prints nothing recognisable never counts as a rejection.
//
//   node run.mjs --cmd "cdr-verify {record} --keys {keys} {dir} {strict} --offline"
//   node run.mjs -- /path/to/your-verifier {record} --keys {keys} {dir} {strict}
//   node run.mjs -- "/path with spaces/verifier" {record} --keys {keys} {dir} {strict}
//
// For the Python twin (pip install certifieddata-verify) the command is the
// installed console script, also called cdr-verify. There is no python -m form.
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
//
// Contract for a verifier under test (see README.md in this folder):
//   exit 0 VALID, 1 INVALID or DATASET_MISMATCH, 2 UNKNOWN_KEY, 3 MALFORMED, and
//   the verdict word (VALID, INVALID, DATASET_MISMATCH, UNKNOWN_KEY, MALFORMED)
//   printed on stdout or stderr, as a plain line or in --json output.
// A case passes only when both match. Runtime failures are reported apart from
// verification failures and are never a pass:
//   a command that cannot be started (ENOENT, EACCES), a timeout, a signal,
//   exit 126 or 127, and an uncaught exception or stack trace on stderr
//   (Python "Traceback", Node "Cannot find module" or "at file:line:col",
//   "No module named", ...).
//
// Options:
//   --json              machine-readable report
//   --only id,id        run a few cases
//   --timeout <ms>      per-case limit, default 60000
//   --exit-code-only    skip the verdict-word check (crash detection stays on)
//
// Exit status of this runner: 0 every case passes, 1 some cases failed, 2 the
// verifier crashed or could not run on at least one case, 64 usage error.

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
  process.stderr.write('usage: node run.mjs [--only id,id] [--json] [--timeout ms] [--exit-code-only] --cmd "<verifier> {record} --keys {keys} {dir} {strict}"\n   or: node run.mjs [--only id,id] [--json] -- <verifier> {record} --keys {keys} {dir} {strict}\n');
  process.exit(64);
}
const dirFlag = opt("--dir-flag", "--dir");
const recordOnlyFlag = opt("--record-only-flag", "--record-only");
const strictFlag = opt("--strict-flag", "--strict");
const only = opt("--only") ? new Set(opt("--only").split(",")) : null;
const asJson = args.includes("--json");
const exitCodeOnly = args.includes("--exit-code-only");
const timeout = Number(opt("--timeout", "60000"));
if (!Number.isFinite(timeout) || timeout <= 0) { process.stderr.write("--timeout needs a number of milliseconds\n"); process.exit(64); }

const VERDICTS = ["VALID", "INVALID", "DATASET_MISMATCH", "UNKNOWN_KEY", "MALFORMED"];
// Whole words only: VALID must not match inside INVALID, and "_" counts as a word character.
const verdictsIn = (text) => VERDICTS.filter((v) => new RegExp("(^|[^A-Za-z0-9_])" + v + "($|[^A-Za-z0-9_])").test(text));

// Signs on stderr that the verifier died instead of reaching a verdict.
const CRASH_PATTERNS = [
  [/Traceback \(most recent call last\)/, "Python traceback"],
  [/\b(ModuleNotFoundError|ImportError)\b|No module named/, "Python import error"],
  [/Cannot find (module|package) |ERR_MODULE_NOT_FOUND|ERR_REQUIRE_ESM/, "Node could not load the program"],
  [/^\s+at .*(:\d+:\d+\)?|\(node:internal[^)]*\))\s*$/m, "Node stack trace"],
  [/UnhandledPromiseRejection|Uncaught (Exception|Error)|node:internal\//, "Node unhandled exception"],
  [/command not found|not recognized as an internal or external command|No such file or directory: '/, "command not found"],
  [/\bpanic: |goroutine \d+ \[|Segmentation fault|core dumped|Exception in thread "|Unhandled exception\./, "runtime panic or unhandled exception"],
];

// Returns a short reason when the run is a crash or could not start, otherwise null.
function crashReason(r) {
  if (r.error) return r.error.code === "ETIMEDOUT" ? "timed out after " + timeout + " ms" : "could not run the command: " + (r.error.code || r.error.message);
  if (r.signal) return "killed by signal " + r.signal;
  if (r.status === 126 || r.status === 127) return "exit " + r.status + " (command not found or not executable)";
  if (r.status === null) return "no exit status";
  for (const [re, why] of CRASH_PATTERNS) if (re.test(r.stderr || "")) return why + " on stderr";
  return null;
}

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
  const r = spawnSync(argv[0], argv.slice(1), { encoding: "utf8", timeout, env: { ...process.env, NO_COLOR: "1" } });
  const got = r.status;
  const crash = crashReason(r);
  const said = verdictsIn((r.stdout || "") + "\n" + (r.stderr || ""));
  const exitOk = got === c.expect.exit_code;
  const verdictOk = exitCodeOnly || (said.includes(c.expect.verdict) && said.length === 1);
  let status = "pass", why;
  if (crash) { status = "crash"; why = crash; }
  else if (!exitOk) { status = "fail"; why = "exit " + got + ", expected " + c.expect.exit_code; }
  else if (!verdictOk) {
    status = "fail";
    why = said.length ? "printed " + said.join(" and ") + ", expected " + c.expect.verdict : "exit code matched but no verdict word (" + VERDICTS.join(", ") + ") on stdout or stderr";
  }
  results.push({ id: c.id, expect: c.expect, exit_code: got, verdict_seen: said, status, pass: status === "pass", ...(why ? { why } : {}), ...(status === "pass" ? {} : { stdout: r.stdout, stderr: r.stderr || (r.error && r.error.message) }) });
}
const passed = results.filter((r) => r.pass).length;
const crashed = results.filter((r) => r.status === "crash");
const failed = results.filter((r) => r.status === "fail");
const code = crashed.length ? 2 : failed.length ? 1 : 0;
if (asJson) process.stdout.write(JSON.stringify({ passed, failed: failed.length, crashed: crashed.length, total: results.length, results }, null, 2) + "\n");
else {
  for (const r of results) {
    const tag = r.status === "pass" ? "pass  " : r.status === "crash" ? "CRASH " : "FAIL  ";
    process.stdout.write(tag + r.id.padEnd(32) + " expected " + r.expect.verdict + " (exit " + r.expect.exit_code + "), got exit " + r.exit_code + (r.why ? " - " + r.why : "") + "\n");
  }
  process.stdout.write("\n" + passed + "/" + results.length + " cases pass\n");
  if (crashed.length) {
    const first = crashed[0];
    process.stderr.write("\nRUNTIME FAILURE, not a verification result: the verifier crashed or could not run on " + crashed.length + " of " + results.length + " cases (first: " + first.id + ", " + first.why + ").\n" +
      "A crash is never counted as a rejection. Run the command by hand on one case and fix it first.\n" +
      (first.stderr ? "stderr of the first crash:\n" + String(first.stderr).trim().split("\n").slice(-6).map((l) => "  " + l).join("\n") + "\n" : ""));
  }
}
// Not process.exit(): on a pipe it can cut off a long --json report before it is flushed.
process.exitCode = code;
