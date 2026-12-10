// 0.3.1: what people hit on a first run of the three-command path.
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { verifyCdr } from "./cdr.js";
import { loadKeys } from "./keys.js";
const here = dirname(fileURLToPath(import.meta.url));
const vec = join(here, "..", "fixtures", "cdr");
const verify = join(here, "cli.js");
const issue = join(here, "cdr-issue-cli.js");
const node = (script, args, cwd, env) => spawnSync(process.execPath, [script, ...args], { cwd, encoding: "utf8", env: { ...process.env, NO_COLOR: "1", ...env } });
function copyVectors() {
    const d = mkdtempSync(join(tmpdir(), "cdr-ux-"));
    cpSync(join(vec, "data"), join(d, "data"), { recursive: true });
    cpSync(join(vec, "valid.cdr.json"), join(d, "valid.cdr.json"));
    cpSync(join(vec, "keys.json"), join(d, "keys.json"));
    rmSync(join(d, "data", "croissant.json"));
    return d;
}
test("1: an unlisted file is named, the summary says 'every listed file', and --strict fails", async () => {
    const d = copyVectors();
    writeFileSync(join(d, "data", "extra.csv"), "a\n");
    const r = await verifyCdr(JSON.parse(readFileSync(join(d, "valid.cdr.json"), "utf8")), await loadKeys({ keysFile: join(d, "keys.json") }), { dir: join(d, "data") });
    assert.equal(r.verdict, "VALID");
    assert.deepEqual(r.unlisted_files, ["extra.csv"]);
    assert.equal(r.reason, "signature, manifest and every listed file match");
    const cli = node(verify, [join(d, "valid.cdr.json"), "--dir", join(d, "data"), "--keys", join(d, "keys.json"), "--offline"]);
    assert.equal(cli.status, 0);
    assert.match(cli.stdout, /1 file in the folder is not in the record and was not checked: extra\.csv/);
    const strict = node(verify, [join(d, "valid.cdr.json"), "--dir", join(d, "data"), "--keys", join(d, "keys.json"), "--offline", "--strict"]);
    assert.equal(strict.status, 1);
    assert.match(strict.stdout, /DATASET_MISMATCH/);
    assert.match(strict.stdout, /does not list/);
});
test("1: a Croissant file in the data folder is not reported as unlisted", async () => {
    const r = node(verify, [join(vec, "data", "croissant.json"), "--dir", join(vec, "data"), "--keys", join(vec, "keys.json"), "--offline"]);
    assert.equal(r.status, 0, r.stdout);
    assert.doesNotMatch(r.stdout, /not in the record and/);
});
test("2: a pass names the keys file and key id it trusted, and says where trust comes from", () => {
    const d = copyVectors();
    const r = node(verify, [join(d, "valid.cdr.json"), "--dir", join(d, "data"), "--keys", join(d, "keys.json"), "--offline"]);
    assert.equal(r.status, 0);
    assert.match(r.stdout, /signed by\s+cdr-test-vector-2026-12/);
    assert.ok(r.stdout.includes(`keys from   ${join(d, "keys.json")}`), r.stdout);
    assert.match(r.stdout, /Trust comes from where you got that keys file/);
});
test("3 and 8: keygen --issuer, then sign needs only --key and --name", () => {
    const d = mkdtempSync(join(tmpdir(), "cdr-ux-"));
    mkdirSync(join(d, "data"));
    writeFileSync(join(d, "data", "t.csv"), "x\n1\n");
    assert.equal(node(issue, ["keygen", "mykey", "--issuer", "My Lab"], d).status, 0);
    const s = node(issue, ["sign", "./data", "--key", "mykey.key.pem", "--name", "my-data"], d);
    assert.equal(s.status, 0, s.stderr);
    assert.match(s.stdout, /as My Lab \(key mykey\)/);
    assert.match(s.stdout, /no --keys-url/);
    const rec = JSON.parse(readFileSync(join(d, "data", "my-data.cdr.json"), "utf8"));
    assert.equal(rec.payload.issuer.name, "My Lab");
    assert.equal(rec.payload.issuer.keys_url, "urn:cdr:unpublished-keys:mykey");
    assert.equal(rec.signatures[0].key_id, "mykey");
    const v = node(verify, ["./data/my-data.cdr.json", "--dir", "./data", "--keys", "mykey.keys.json"], d);
    assert.equal(v.status, 0, v.stdout);
    assert.match(v.stdout, /issuer\s+My Lab/);
    const other = node(issue, ["sign", "./data", "--key", "mykey.key.pem", "--name", "my-data", "--issuer", "Someone Else"], d);
    assert.match(other.stderr, /differs from "My Lab"/);
    const url = node(issue, ["sign", "./data", "--key", "mykey.key.pem", "--name", "my-data", "--keys-url", "https://example.org/keys.json"], d);
    assert.equal(url.status, 0);
    assert.equal(JSON.parse(readFileSync(join(d, "data", "my-data.cdr.json"), "utf8")).payload.issuer.keys_url, "https://example.org/keys.json");
});
test("4, 5 and 7: help leads with the dataset verifier, lists every exit code and assurance level", () => {
    const h = node(verify, ["--help"]).stdout;
    assert.match(h, /^cd-verify <record\.cdr\.json/);
    assert.ok(h.indexOf("Hosted CertifiedData certificates") > h.indexOf("Exit codes"));
    for (const v of ["VALID", "INVALID", "DATASET_MISMATCH", "UNKNOWN_KEY", "MALFORMED", "NETWORK", "USAGE"])
        assert.match(h, new RegExp(`\\b${v}\\b`));
    for (const a of ["fingerprinted", "attested", "generated", "reviewed"])
        assert.match(h, new RegExp(`^  ${a}\\s`, "m"));
    assert.match(h, /--keys <path>\s+the issuer's public keys file/);
    assert.match(node(join(here, "cdr-verify.js"), ["--help"]).stdout, /DATASET_MISMATCH/);
});
test("6: no keys file gives a hint to pass --keys, not a raw ENOENT", () => {
    const d = copyVectors();
    const home = mkdtempSync(join(tmpdir(), "cdr-home-"));
    const r = node(verify, [join(d, "valid.cdr.json"), "--dir", join(d, "data"), "--offline"], undefined, { HOME: home, USERPROFILE: home });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /Pass --keys <keys\.json>/);
    assert.doesNotMatch(r.stderr, /ENOENT/);
    const m = node(verify, [join(d, "valid.cdr.json"), "--dir", join(d, "data"), "--keys", join(d, "nope.json")]);
    assert.match(m.stderr, /keys file not found/);
    assert.doesNotMatch(m.stderr, /ENOENT/);
});
// 0.3.2
function keysWith(d, field) {
    const k = JSON.parse(readFileSync(join(d, "keys.json"), "utf8"));
    k[field] = [k.keys[0].key_id];
    const p = join(d, `keys-${field}.json`);
    writeFileSync(p, JSON.stringify(k));
    return p;
}
test("c: a retired key says retired, not revoked, and fails", async () => {
    const d = copyVectors();
    const p = keysWith(d, "retired");
    const r = await verifyCdr(JSON.parse(readFileSync(join(d, "valid.cdr.json"), "utf8")), await loadKeys({ keysFile: p }), { dir: join(d, "data") });
    assert.equal(r.verdict, "INVALID");
    const detail = r.checks.map((c) => c.detail ?? "").join("\n");
    assert.match(detail, /key retired \(listed in retired\[\]\); this verifier fails records signed by retired keys, like revoked ones/);
    assert.doesNotMatch(detail, /key revoked/);
});
test("d: a revoked or retired key exits 1 (INVALID), and the help says so", () => {
    const d = copyVectors();
    for (const f of ["revoked", "retired"]) {
        const cli = node(verify, [join(d, "valid.cdr.json"), "--dir", join(d, "data"), "--keys", keysWith(d, f), "--offline"]);
        assert.equal(cli.status, 1, f);
        assert.match(cli.stdout, /INVALID/);
    }
    assert.match(node(verify, ["--help"]).stdout, /revoked or retired is INVALID \(1\)/);
    assert.match(readFileSync(join(here, "..", "README.md"), "utf8"), /also a signature from a key listed under `revoked` or `retired`/);
});
test("e: SECURITY.md ships in the package and points to the test vectors", () => {
    const pkg = JSON.parse(readFileSync(join(here, "..", "package.json"), "utf8"));
    assert.ok(pkg.files.includes("SECURITY.md"));
    assert.match(readFileSync(join(here, "..", "SECURITY.md"), "utf8"), /spec\/cdr\/v1\/vectors\/README\.txt/);
});
//# sourceMappingURL=ux.test.js.map