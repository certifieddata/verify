import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verifyManifest } from "./manifest.js";
const here = dirname(fileURLToPath(import.meta.url));
const fx = join(here, "..", "fixtures");
const keys = JSON.parse(readFileSync(join(fx, "prod-keys.json"), "utf8"));
const pem = (keys.keys.find((k) => k.key_id === "ed25519-prod-2025-02") ?? keys.keys[0]).public_key_pem ?? keys.keys[0].public_key;
test("live production manifest envelope verifies with RFC 8785 bytes", async () => {
    const env = JSON.parse(readFileSync(join(fx, "valid-manifest-v1.json"), "utf8"));
    const r = await verifyManifest(env, pem, "ed25519-prod-2025-02");
    assert.equal(r.verified, true, JSON.stringify(r));
});
test("edited manifest payload fails", async () => {
    const env = JSON.parse(readFileSync(join(fx, "valid-manifest-v1.json"), "utf8"));
    env.payload.subject.dataset_name = "something-else.json";
    const r = await verifyManifest(env, pem);
    assert.equal(r.verified, false);
});
test("wrong expected key id is refused", async () => {
    const env = JSON.parse(readFileSync(join(fx, "valid-manifest-v1.json"), "utf8"));
    const r = await verifyManifest(env, pem, "not-this-one");
    assert.equal(r.verified, false);
});
//# sourceMappingURL=manifest.test.js.map