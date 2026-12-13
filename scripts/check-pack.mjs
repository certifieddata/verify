// Checks what npm would publish: the conformance suite and its cdr-conformance command are in the
// tarball, every file the manifest points at is there, and the generators are not.
// Run by CI after the tests: npm run check:pack
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: root, encoding: "utf8", shell: process.platform === "win32" });
const files = JSON.parse(out)[0].files.map((f) => f.path);
const problems = [];
const need = (f) => { if (!files.includes(f)) problems.push("missing from the package: " + f); };

for (const f of ["fixtures/cdr/conformance/run.mjs", "fixtures/cdr/conformance/manifest.json", "fixtures/cdr/conformance/README.md", "fixtures/cdr/valid.cdr.json", "fixtures/cdr/keys.json", "fixtures/cdr/data/transactions.csv", "INDEPENDENT-ISSUER.md", "dist/cdr-verify.js"]) need(f);
for (const f of files) if (/generate\.mjs$/.test(f)) problems.push("generator should not ship: " + f);

const manifest = JSON.parse(readFileSync(join(root, "fixtures/cdr/conformance/manifest.json"), "utf8"));
const inPkg = (p) => { const n = posix.normalize("fixtures/cdr/conformance/" + p); return files.includes(n) || files.some((f) => f.startsWith(n + "/")); };
for (const c of manifest.cases) for (const p of [c.record, c.keys, c.dir]) if (p && !inPkg(p)) problems.push(c.id + ": " + p + " is not in the package");

if (problems.length) { console.error(problems.join("\n")); process.exit(1); }
console.log("package contents ok (" + files.length + " files, " + manifest.cases.length + " conformance cases)");
