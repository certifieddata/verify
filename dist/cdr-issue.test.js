import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname } from "node:path";
import { issueCdr, newKeyPair } from "./cdr-issue.js";
import { verifyCdr } from "./cdr.js";
import { loadKeys } from "./keys.js";
const here = dirname(fileURLToPath(import.meta.url));
const cli = join(here, "cdr-issue-cli.js");
const verifyCli = join(here, "cli.js");
function setup() {
    const dir = mkdtempSync(join(tmpdir(), "cdr-issue-"));
    mkdirSync(join(dir, "data", "sub"), { recursive: true });
    writeFileSync(join(dir, "data", "a.csv"), "x,y\n1,2\n");
    writeFileSync(join(dir, "data", "sub", "b.txt"), "hello\n");
    return dir;
}
const run = (args, cwd) => spawnSync(process.execPath, [cli, ...args], { cwd, encoding: "utf8" });
test("a record we issue verifies, and one changed byte in a file does not", async () => {
    const k = newKeyPair("test-key", "Test Lab");
    const rec = issueCdr({
        files: [{ path: "b.txt", bytes: Buffer.from("two") }, { path: "a.txt", bytes: Buffer.from("one") }],
        privateKeyPem: k.privateKeyPem, keyId: "test-key",
        issuer: { name: "Test Lab", keys_url: "https://example.org/keys.json" }, dataset: { name: "d", version: "1" },
    });
    assert.deepEqual(rec.payload.files.map((f) => f.path), ["a.txt", "b.txt"]);
    const dir = mkdtempSync(join(tmpdir(), "cdr-keys-"));
    writeFileSync(join(dir, "keys.json"), JSON.stringify(k.keysDoc));
    const keys = await loadKeys({ keysFile: join(dir, "keys.json") });
    assert.equal((await verifyCdr(rec, keys)).verdict, "VALID");
    const edited = structuredClone(rec);
    edited.payload.dataset.name = "other";
    assert.equal((await verifyCdr(edited, keys)).verdict, "INVALID");
});
test("refuses a non-Ed25519 key", () => {
    assert.throws(() => issueCdr({
        files: [{ path: "a", bytes: Buffer.from("x") }], keyId: "k", issuer: { name: "n", keys_url: "https://e.org/k" }, dataset: { name: "d", version: "1" },
        privateKeyPem: "-----BEGIN PRIVATE KEY-----\nnot a key\n-----END PRIVATE KEY-----\n",
    }));
});
test("CLI: keygen, sign a folder, verify with the CLI, then tamper one byte", () => {
    const dir = setup();
    assert.equal(run(["keygen", "mykey", "--issuer", "My Lab"], dir).status, 0);
    const s = run(["sign", "data", "--key", "mykey.key.pem", "--key-id", "mykey", "--issuer", "My Lab", "--keys-url", "https://example.org/keys.json", "--name", "my-data"], dir);
    assert.equal(s.status, 0, s.stderr);
    const rec = JSON.parse(readFileSync(join(dir, "data", "my-data.cdr.json"), "utf8"));
    assert.deepEqual(rec.payload.files.map((f) => f.path), ["a.csv", "sub/b.txt"]);
    const check = () => spawnSync(process.execPath, [verifyCli, join(dir, "data", "my-data.cdr.json"), "--dir", join(dir, "data"), "--keys", join(dir, "mykey.keys.json"), "--offline"], { encoding: "utf8" });
    assert.equal(check().status, 0, check().stdout);
    writeFileSync(join(dir, "data", "a.csv"), "x,y\n1,3\n");
    assert.equal(check().status, 1);
    // signing again does not hash the old record into the new one
    writeFileSync(join(dir, "data", "a.csv"), "x,y\n1,2\n");
    assert.equal(run(["sign", "data", "--key", "mykey.key.pem", "--key-id", "mykey", "--issuer", "My Lab", "--keys-url", "https://example.org/keys.json", "--name", "my-data"], dir).status, 0);
    assert.equal(check().status, 0);
});
test("CLI: keygen will not overwrite an existing key; reviewed needs two signers", () => {
    const dir = setup();
    assert.equal(run(["keygen", "k"], dir).status, 0);
    assert.notEqual(run(["keygen", "k"], dir).status, 0);
    const r = run(["sign", "data", "--key", "k.key.pem", "--key-id", "k", "--issuer", "x", "--keys-url", "https://e.org/k", "--name", "n", "--assurance", "reviewed"], dir);
    assert.equal(r.status, 64);
});
//# sourceMappingURL=cdr-issue.test.js.map