import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadKeys } from "./keys.js";
import { verifyCdr, computeManifestSha256, validateCdrPayload } from "./cdr.js";
import { verifyCroissant, extractCdrFromCroissant } from "./croissant.js";
import { canonicalize } from "./canonicalize.js";
const here = dirname(fileURLToPath(import.meta.url));
const v = join(here, "..", "fixtures", "cdr");
const read = (p) => JSON.parse(readFileSync(join(v, p), "utf8"));
const keys = () => loadKeys({ keysFile: join(v, "keys.json") });
test("valid record + matching files is VALID", async () => {
    const r = await verifyCdr(read("valid.cdr.json"), await keys(), { dir: join(v, "data") });
    assert.equal(r.verdict, "VALID", r.reason);
    assert.equal(r.assurance_level, "generated");
    assert.deepEqual(r.valid_signers, ["cdr-test-vector-2026-12"]);
});
test("record-only check is VALID and says files were skipped", async () => {
    const r = await verifyCdr(read("valid.cdr.json"), await keys());
    assert.equal(r.verdict, "VALID");
    assert.ok(r.checks.some((c) => c.name === "files" && c.result === "skipped"));
});
test("canonical payload vector matches RFC 8785 output", () => {
    const env = read("valid.cdr.json");
    assert.equal(canonicalize(env.payload), readFileSync(join(v, "canonical-payload.txt"), "utf8"));
    assert.equal(computeManifestSha256(env.payload.files), env.payload.manifest_sha256);
});
test("editing the record after signing is INVALID", async () => {
    const r = await verifyCdr(read("tampered-record.cdr.json"), await keys(), { dir: join(v, "data") });
    assert.equal(r.verdict, "INVALID");
});
test("changing a data file is DATASET_MISMATCH", async () => {
    const r = await verifyCdr(read("valid.cdr.json"), await keys(), { dir: join(v, "tampered-data") });
    assert.equal(r.verdict, "DATASET_MISMATCH");
});
test("unsorted files list is MALFORMED", async () => {
    const r = await verifyCdr(read("unsorted-files.cdr.json"), await keys());
    assert.equal(r.verdict, "MALFORMED");
});
test("a key we do not hold is UNKNOWN_KEY, never VALID", async () => {
    const env = read("valid.cdr.json");
    env.signatures[0].key_id = "someone-else";
    const r = await verifyCdr(env, await keys());
    assert.equal(r.verdict, "UNKNOWN_KEY");
});
test("a revoked key is INVALID", async () => {
    const k = await keys();
    k.keys[0].revoked_at = "2026-12-01T00:00:00Z";
    const r = await verifyCdr(read("valid.cdr.json"), k);
    assert.equal(r.verdict, "INVALID");
});
test("reviewed level needs two valid signatures", async () => {
    const env = read("valid.cdr.json");
    env.payload.assurance_level = "reviewed";
    const r = await verifyCdr(env, await keys());
    assert.notEqual(r.verdict, "VALID");
});
test("validator rejects email addresses and missing does_not_attest", () => {
    const p = read("valid.cdr.json").payload;
    p.dataset.description = "write to someone" + "@" + "example.org";
    p.does_not_attest = [];
    const errs = validateCdrPayload(p);
    assert.ok(errs.some((e) => e.includes("email")));
    assert.ok(errs.some((e) => e.includes("does_not_attest")));
});
test("Croissant file carrying the record is VALID and binds both files", async () => {
    const r = await verifyCroissant(read("data/croissant.json"), await keys(), { dir: join(v, "data") });
    assert.equal(r.verdict, "VALID", r.reason);
    assert.deepEqual(r.croissant.bound_files.sort(), ["datasheet.txt", "transactions.csv"]);
});
test("Croissant FileObject hash that disagrees with the record is INVALID", async () => {
    const r = await verifyCroissant(read("croissant-hash-mismatch.json"), await keys());
    assert.equal(r.verdict, "INVALID");
});
test("extractCdrFromCroissant accepts the expanded @value form", () => {
    const doc = read("data/croissant.json");
    const env = doc["cdr:record"]["cdr:envelope"];
    doc["cdr:record"]["cdr:envelope"] = { "@type": "@json", "@value": env };
    assert.deepEqual(extractCdrFromCroissant(doc), env);
});
function cli(bin, args) {
    return spawnSync(process.execPath, [join(here, bin), ...args], { env: { ...process.env, NO_COLOR: "1" }, encoding: "utf8" });
}
test("cd-verify reads a CDR file and a Croissant file", () => {
    const a = cli("cli.js", [join(v, "valid.cdr.json"), "--keys", join(v, "keys.json"), "--offline", "--dir", join(v, "data")]);
    assert.equal(a.status, 0, a.stderr + a.stdout);
    assert.match(a.stdout, /VALID/);
    const b = cli("cli.js", [join(v, "data", "croissant.json"), "--keys", join(v, "keys.json"), "--offline", "--dir", join(v, "data")]);
    assert.equal(b.status, 0, b.stderr + b.stdout);
});
test("cdr-verify returns the worst exit code across files", () => {
    const ok = cli("cdr-verify.js", [join(v, "data", "croissant.json"), "--keys", join(v, "keys.json"), "--offline"]);
    assert.equal(ok.status, 0, ok.stderr + ok.stdout);
    const bad = cli("cdr-verify.js", [join(v, "data", "croissant.json"), join(v, "tampered-record.cdr.json"), "--keys", join(v, "keys.json"), "--offline", "--record-only"]);
    assert.equal(bad.status, 1, bad.stderr + bad.stdout);
});
//# sourceMappingURL=cdr.test.js.map