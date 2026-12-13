// The conformance runner must tell a verifier that rejects a record from one
// that crashed. A crash is never a pass, whatever exit code it leaves behind.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync, writeFileSync, mkdtempSync, rmSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const suite = join(root, "fixtures", "cdr", "conformance");
const runner = join(suite, "run.mjs");
const cdrVerify = join(here, "cdr-verify.js");
const PLACEHOLDERS = ["{record}", "--keys", "{keys}", "{dir}", "{strict}"];
const TOTAL = (JSON.parse(readFileSync(join(suite, "manifest.json"), "utf8")) as { cases: unknown[] }).cases.length;

type Report = { passed: number; failed: number; crashed: number; total: number; results: { id: string; status: string; why?: string }[] };
function run(verifier: string[], extra: string[] = []) {
  const r = spawnSync(process.execPath, [runner, "--json", ...extra, "--", ...verifier, ...PLACEHOLDERS], { encoding: "utf8" });
  return { status: r.status, report: JSON.parse(r.stdout) as Report, stderr: r.stderr };
}
function runText(verifier: string[]) {
  return spawnSync(process.execPath, [runner, "--", ...verifier, ...PLACEHOLDERS], { encoding: "utf8" });
}

test("runner: the real npm verifier scores every case", () => {
  const r = spawnSync(process.execPath, [runner, "--json", "--", process.execPath, cdrVerify, ...PLACEHOLDERS, "--offline"], { encoding: "utf8" });
  const report = JSON.parse(r.stdout) as Report;
  assert.equal(report.passed, TOTAL, JSON.stringify(report.results.filter((x) => x.status !== "pass"), null, 2));
  assert.equal(report.failed + report.crashed, 0);
  assert.equal(r.status, 0);
});

test("runner: a command that does not exist scores 0 and exits 2 with a crash diagnostic", () => {
  const { status, report } = run(["definitely-not-a-real-binary-cdr"]);
  assert.equal(report.passed, 0);
  assert.equal(report.crashed, TOTAL);
  assert.ok(report.results.every((x) => x.status === "crash" && /ENOENT/.test(x.why ?? "")));
  assert.equal(status, 2);
  const text = runText(["definitely-not-a-real-binary-cdr"]);
  assert.match(text.stdout, new RegExp("0/" + TOTAL + " cases pass"));
  assert.match(text.stderr, /RUNTIME FAILURE, not a verification result/);
  assert.equal(text.status, 2);
});

test("runner: a Node script that throws exits 1 like INVALID, and still scores 0", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdr-crash-"));
  try {
    const script = join(dir, "crash.mjs");
    writeFileSync(script, 'import "./does-not-exist.mjs";\n');
    const { status, report } = run([process.execPath, script]);
    assert.equal(report.passed, 0);
    assert.equal(report.crashed, TOTAL);
    assert.equal(status, 2);

    const thrower = join(dir, "throw.mjs");
    writeFileSync(thrower, 'function f() { throw new Error("boom"); }\nf();\n');
    const t = run([process.execPath, thrower]);
    assert.equal(t.report.passed, 0);
    assert.equal(t.report.crashed, TOTAL);
    assert.match(t.report.results[0].why ?? "", /Node/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("runner: a verifier that prints a verdict and then dies with a traceback is a crash", () => {
  const dir = mkdtempSync(join(tmpdir(), "cdr-crash-"));
  try {
    const script = join(dir, "late-crash.mjs");
    writeFileSync(script, 'console.log("INVALID record");\nprocess.stderr.write("Traceback (most recent call last):\\n  File x\\nValueError: nope\\n");\nprocess.exit(1);\n');
    const { status, report } = run([process.execPath, script]);
    assert.equal(report.passed, 0);
    assert.equal(report.crashed, TOTAL);
    assert.equal(status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("runner: exit codes alone are not enough; exit 0 or exit 1 with no verdict scores 0", () => {
  for (const code of ["0", "1", "2", "3"]) {
    const { status, report } = run([process.execPath, "-e", "process.exit(" + code + ")"]);
    assert.equal(report.passed, 0, "exit " + code);
    assert.equal(report.crashed, 0, "exit " + code);
    assert.equal(status, 1, "exit " + code);
  }
});

test("runner: exit 127 and a signal kill are crashes", () => {
  const a = run([process.execPath, "-e", "process.exit(127)"]);
  assert.equal(a.report.passed, 0);
  assert.equal(a.report.crashed, TOTAL);
  const b = run([process.execPath, "-e", "process.kill(process.pid, 'SIGKILL')"]);
  if (process.platform !== "win32") {
    assert.equal(b.report.passed, 0);
    assert.equal(b.report.crashed, TOTAL);
  }
});

test("runner: a hung verifier times out and is a crash", () => {
  const { status, report } = run([process.execPath, "-e", "setTimeout(() => {}, 60000)"], ["--only", "valid", "--timeout", "300"]);
  assert.equal(report.crashed, 1);
  assert.match(report.results[0].why ?? "", /timed out/);
  assert.equal(status, 2);
});

test("runner: the right exit code with the wrong verdict word fails", () => {
  // Says INVALID for everything. Exit codes for INVALID cases match, the rest must not.
  const script = 'const v=process.argv; console.log("INVALID"); process.exit(1)';
  const { status, report } = run([process.execPath, "-e", script]);
  assert.equal(report.crashed, 0);
  assert.equal(status, 1);
  const invalid = report.results.filter((x) => x.id === "tampered-record" || x.id === "revoked-key");
  assert.ok(invalid.every((x) => x.status === "pass"));
  const dataset = report.results.find((x) => x.id === "tampered-data");
  assert.equal(dataset?.status, "fail");
  assert.match(dataset?.why ?? "", /expected DATASET_MISMATCH/);
});

test("runner: --exit-code-only still treats a crash as a crash", () => {
  const { status, report } = run(["definitely-not-a-real-binary-cdr"], ["--exit-code-only"]);
  assert.equal(report.passed, 0);
  assert.equal(report.crashed, TOTAL);
  assert.equal(status, 2);
  const py = run([process.execPath, "-e", 'process.stderr.write("Traceback (most recent call last):\\n"); process.exit(1)'], ["--exit-code-only"]);
  assert.equal(py.report.passed, 0);
  assert.equal(py.status, 2);
});

// Python: needs a python3 on PATH, so it skips quietly where there is none.
const py = spawnSync("python3", ["--version"], { encoding: "utf8" });
test("runner: python3 -m with a module that is not installed scores 0/" + TOTAL, { skip: py.status !== 0 }, () => {
  const { status, report } = run(["python3", "-m", "certifieddata_verify.cdr"]);
  assert.equal(report.passed, 0);
  assert.equal(report.crashed, TOTAL);
  assert.equal(status, 2);
});

// The Python twin: set CDR_PY_VERIFIER to its installed cdr-verify (pip install certifieddata-verify).
// CI does this in the python-twin job.
const pyVerifier = process.env.CDR_PY_VERIFIER;
test("runner: the real Python cdr-verify scores every case", { skip: !pyVerifier && "set CDR_PY_VERIFIER to run" }, () => {
  const r = spawnSync(process.execPath, [runner, "--json", "--", pyVerifier as string, ...PLACEHOLDERS, "--offline"], { encoding: "utf8" });
  const report = JSON.parse(r.stdout) as Report;
  assert.equal(report.passed, TOTAL, JSON.stringify(report.results.filter((x) => x.status !== "pass"), null, 2));
  assert.equal(r.status, 0);
});

test("package: the conformance suite and the cdr-conformance command ship in the tarball", () => {
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { bin: Record<string, string>; version: string };
  assert.equal(pkg.bin["cdr-conformance"], "fixtures/cdr/conformance/run.mjs");
  const out = execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: root, encoding: "utf8", shell: process.platform === "win32" });
  const files = (JSON.parse(out) as { files: { path: string }[] }[])[0].files.map((f) => f.path);
  for (const f of ["fixtures/cdr/conformance/run.mjs", "fixtures/cdr/conformance/manifest.json", "fixtures/cdr/conformance/README.md", "fixtures/cdr/valid.cdr.json", "fixtures/cdr/keys.json", "fixtures/cdr/data/transactions.csv"]) {
    assert.ok(files.includes(f), f + " is in the package");
  }
  assert.ok(!files.some((f) => /generate\.mjs$/.test(f)), "generators stay out of the package");
  // Every file the manifest points at is in the package.
  const manifest = JSON.parse(readFileSync(join(suite, "manifest.json"), "utf8")) as { cases: { record: string; keys: string; dir: string | null }[] };
  const inPkg = (p: string) => { const n = posix.normalize("fixtures/cdr/conformance/" + p); return files.includes(n) || files.some((f) => f.startsWith(n + "/")); };
  for (const c of manifest.cases) for (const p of [c.record, c.keys, c.dir]) if (p) assert.ok(inPkg(p), p);
});

test("package: run.mjs is executable so the cdr-conformance bin works", { skip: process.platform === "win32" }, () => {
  chmodSync(runner, 0o755);
  const r = spawnSync(runner, ["--json", "--only", "valid", "--", process.execPath, cdrVerify, ...PLACEHOLDERS, "--offline"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
});
