// CDR v1 conformance suite (fixtures/cdr/conformance). Checks this package
// against every case in manifest.json, through the library and the CLI, and
// walks the independent-issuer quickstart end to end with the network off.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync, appendFileSync, mkdirSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { readLocalRecord, runRecord } from "./record-cli.js";

const here = dirname(fileURLToPath(import.meta.url));
const suite = join(here, "..", "fixtures", "cdr", "conformance");
const manifest = JSON.parse(readFileSync(join(suite, "manifest.json"), "utf8")) as {
  exit_codes: Record<string, number>;
  cases: { id: string; record: string; keys: string; dir: string | null; strict: boolean; expect: { verdict: string; exit_code: number } }[];
};
const cdrVerify = join(here, "cdr-verify.js");
const issueCli = join(here, "cdr-issue-cli.js");
// Any fetch in a child process throws, so a passing run proves no server was asked.
const NO_NETWORK = "data:text/javascript,globalThis.fetch=async()=>{throw%20new%20Error('network%20disabled%20in%20this%20test')}";

test("conformance manifest covers every verdict, positive and negative", () => {
  const verdicts = new Set(manifest.cases.map((c) => c.expect.verdict));
  for (const v of ["VALID", "INVALID", "DATASET_MISMATCH", "UNKNOWN_KEY", "MALFORMED"]) assert.ok(verdicts.has(v), v);
  assert.equal(new Set(manifest.cases.map((c) => c.id)).size, manifest.cases.length, "case ids are unique");
  for (const c of manifest.cases) assert.equal(c.expect.exit_code, manifest.exit_codes[c.expect.verdict], c.id);
});

for (const c of manifest.cases) {
  test("conformance (library): " + c.id + " is " + c.expect.verdict, async () => {
    const rec = await readLocalRecord(join(suite, c.record));
    if (!rec) { assert.equal(c.expect.verdict, "MALFORMED"); return; }
    const r = await runRecord(rec, { keys: join(suite, c.keys), dir: c.dir ? join(suite, c.dir) : undefined, strict: c.strict, offline: true });
    assert.equal(r.verdict, c.expect.verdict, r.reason);
  });
}

test("conformance (CLI): run.mjs passes every case against cdr-verify", () => {
  const r = spawnSync(process.execPath, [join(suite, "run.mjs"), "--json", "--", process.execPath, "--import", NO_NETWORK, cdrVerify, "{record}", "--keys", "{keys}", "{dir}", "{strict}", "--offline"], { encoding: "utf8" });
  const out = JSON.parse(r.stdout) as { passed: number; failed: number; results: { id: string; pass: boolean }[] };
  assert.equal(out.failed, 0, JSON.stringify(out.results.filter((x) => !x.pass), null, 2));
  assert.equal(out.passed, manifest.cases.length);
  assert.equal(r.status, 0);
});

test("conformance runner catches a verifier that says VALID to everything", () => {
  const r = spawnSync(process.execPath, [join(suite, "run.mjs"), "--json", "--", process.execPath, "-e", "process.exit(0)", "{record}"], { encoding: "utf8" });
  const out = JSON.parse(r.stdout) as { failed: number };
  assert.ok(out.failed > 0);
  assert.equal(r.status, 1);
});

test("independent issuer quickstart: own key, sign, verify offline, catch a one-byte change", () => {
  const work = mkdtempSync(join(tmpdir(), "cdr-independent-"));
  try {
    const node = (script: string, args: string[]) =>
      spawnSync(process.execPath, ["--import", NO_NETWORK, script, ...args], { cwd: work, encoding: "utf8", env: { ...process.env, NO_COLOR: "1" } });
    mkdirSync(join(work, "my-dataset"));
    writeFileSync(join(work, "my-dataset", "prices.csv"), "sku,price\na1,4.99\nb2,12.00\n");
    writeFileSync(join(work, "my-dataset", "README.txt"), "Made-up prices for a quickstart.\n");

    let r = node(issueCli, ["keygen", "acme-2026", "--issuer", "Acme Data Lab"]);
    assert.equal(r.status, 0, r.stderr);
    r = node(issueCli, ["sign", "my-dataset", "--key", "acme-2026.key.pem", "--name", "acme-prices", "--keys-url", "https://acme.example/cdr/keys.json"]);
    assert.equal(r.status, 0, r.stderr);

    // The buyer has only the folder, the record and the issuer's public keys file.
    r = node(cdrVerify, ["my-dataset/acme-prices.cdr.json", "--keys", "acme-2026.keys.json", "--offline", "--json"]);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const ok = JSON.parse(r.stdout.trim()) as { verdict: string; issuer: string; valid_signers: string[] };
    assert.equal(ok.verdict, "VALID");
    assert.equal(ok.issuer, "Acme Data Lab");
    assert.deepEqual(ok.valid_signers, ["acme-2026"]);

    // Someone else's key file does not vouch for Acme's record.
    r = node(cdrVerify, ["my-dataset/acme-prices.cdr.json", "--keys", join(suite, "..", "keys.json"), "--offline"]);
    assert.equal(r.status, 2);

    // One changed byte in the data is caught.
    appendFileSync(join(work, "my-dataset", "prices.csv"), "c3,1.00\n");
    r = node(cdrVerify, ["my-dataset/acme-prices.cdr.json", "--keys", "acme-2026.keys.json", "--offline", "--json"]);
    assert.equal(r.status, 1);
    assert.equal((JSON.parse(r.stdout.trim()) as { verdict: string }).verdict, "DATASET_MISMATCH");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
