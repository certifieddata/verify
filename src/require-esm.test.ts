/**
 * CommonJS callers can load the package with require() on Node versions that
 * support require(esm) (20.19+, 22.12+). That needs a "default" condition in
 * "exports"; an "import"-only map makes require() throw ERR_PACKAGE_PATH_NOT_EXPORTED.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const supported = Boolean((process as unknown as { features?: { require_module?: boolean } }).features?.require_module);

test('package.json "exports" has a default condition for require()', () => {
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  assert.equal(pkg.exports["."].default, "./dist/index.js");
  assert.equal(pkg.exports["."].import, "./dist/index.js");
});

test("require('@certifieddata/verify') loads the same API as import", { skip: !supported && "this Node has no require(esm)" }, () => {
  const r = spawnSync(
    process.execPath,
    ["-e", "const m = require('@certifieddata/verify'); for (const k of ['verifyCdr','verifyCroissant','verifyManifest','issueCdr']) if (typeof m[k] !== 'function') { console.error('missing ' + k); process.exit(1); } console.log('ok')"],
    { cwd: root, encoding: "utf8" },
  );
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /ok/);
});
