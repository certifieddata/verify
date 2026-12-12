// Generates the CDR v1 conformance suite in this folder.
//
//   npm run vectors        (runs ../generate.mjs first, then this file)
//
// Every case is listed in manifest.json with the verdict and exit code a
// conforming verifier must give. run.mjs checks any verifier command line
// against it, so the same suite works for the npm package, the Python twin
// or an implementation you wrote yourself.
//
// TEST KEYS ONLY. All three private keys are derived from published seeds
// below so anyone can reproduce these files byte for byte. None of them is in
// a production keys document, and "Example Independent Lab" is made up.

import { createPrivateKey, createPublicKey, sign } from "node:crypto";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalize } from "../../../dist/canonicalize.js";
import { computeManifestSha256 } from "../../../dist/cdr.js";
import { issueCdr } from "../../../dist/cdr-issue.js";

const here = dirname(fileURLToPath(import.meta.url));
const vectors = join(here, "..");
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

function keyFromSeed(seed) {
  const s = Buffer.from(seed, "utf8");
  if (s.length !== 32) throw new Error("seed must be 32 bytes: " + seed);
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, s]), format: "der", type: "pkcs8" });
  return {
    privateKey,
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: createPublicKey(privateKey).export({ type: "spki", format: "pem" }).toString(),
  };
}

const CD_TEST = { ...keyFromSeed("certifieddata-cdr-v1-test-vector"), keyId: "cdr-test-vector-2026-12" };
const ROTATED = { ...keyFromSeed("certifieddata-cdr-v1-rotated-key"), keyId: "cdr-test-vector-2027-01" };
const INDEPENDENT = { ...keyFromSeed("independent-issuer-test-vector!!"), keyId: "example-lab-2026" };

// Start clean so a removed case cannot linger.
for (const d of ["extra-file-data", "missing-file-data"]) rmSync(join(here, d), { recursive: true, force: true });

const out = (p, data) => { mkdirSync(dirname(join(here, p)), { recursive: true }); writeFileSync(join(here, p), data); };
const json = (v) => JSON.stringify(v, null, 2) + "\n";
const sig = (key, bytes) => sign(null, Buffer.from(bytes, "utf8"), key.privateKey).toString("base64url");
const envelope = (payload, key = CD_TEST) => ({
  schema_version: "certifieddata.cdr.envelope.v1",
  payload,
  signatures: [{ alg: "Ed25519", key_id: key.keyId, value: sig(key, canonicalize(payload)) }],
});
const keysDoc = (issuer, keys, extra = {}) => ({
  schema: "signing-keys.v1",
  issuer,
  note: "TEST KEY ONLY. Derived from a published seed in conformance/generate.mjs.",
  keys: keys.map((k) => ({ key_id: k.keyId, algorithm: "Ed25519", public_key_pem: k.publicKeyPem })),
  retired: [],
  revoked: [],
  ...extra,
});

const valid = JSON.parse(readFileSync(join(vectors, "valid.cdr.json"), "utf8"));
const base = valid.payload;
const resign = (edit, key = CD_TEST) => {
  const p = structuredClone(base);
  edit(p);
  return envelope(p, key);
};
const datasheet = readFileSync(join(vectors, "data", "datasheet.txt"));
const csv = readFileSync(join(vectors, "data", "transactions.csv"));

// --- keys documents ---------------------------------------------------------
const cdIssuer = "CDR test vectors (not a real issuer)";
out("keys-revoked.json", json(keysDoc(cdIssuer, [CD_TEST], { revoked: [CD_TEST.keyId] })));
out("keys-retired.json", json(keysDoc(cdIssuer, [CD_TEST], { retired: [CD_TEST.keyId] })));
out("keys-rotated.json", json(keysDoc(cdIssuer, [CD_TEST, ROTATED])));
out("independent-issuer.keys.json", json(keysDoc("Example Independent Lab (test vectors, made up)", [INDEPENDENT])));

// --- an independent issuer: its own key, the same files, no CertifiedData key involved
const independent = issueCdr({
  files: [
    { path: "datasheet.txt", bytes: datasheet, media_type: "text/plain" },
    { path: "transactions.csv", bytes: csv, media_type: "text/csv" },
  ],
  privateKeyPem: INDEPENDENT.privateKeyPem,
  keyId: INDEPENDENT.keyId,
  issuer: { name: "Example Independent Lab (test vectors, made up)", keys_url: "https://example.org/cdr/keys.json" },
  dataset: { name: "tiny-card-transactions", version: "1.0.0", description: "The same 20-row test table, fingerprinted by a second, unrelated issuer." },
  assurance_level: "fingerprinted",
  issued_at: "2026-12-12T09:00:00Z",
  record_id: "0b7e3f52-9c1d-4e8a-b6f4-3a2d1c0e9f87",
});
out("independent-issuer.cdr.json", json(independent));

// --- negative records -------------------------------------------------------
// Signed by the independent key while claiming the test issuer's key id.
const substituted = structuredClone(valid);
substituted.signatures[0].value = sig(INDEPENDENT, canonicalize(base));
out("substituted-signer.cdr.json", json(substituted));

out("manifest-mismatch.cdr.json", json(resign((p) => { p.manifest_sha256 = "0".repeat(64); })));

// Signed over JSON.stringify output instead of RFC 8785 canonical bytes.
const nonCanonical = structuredClone(valid);
const plain = JSON.stringify(base);
if (plain === canonicalize(base)) throw new Error("expected key order to differ from RFC 8785");
nonCanonical.signatures[0].value = sig(CD_TEST, plain);
out("non-canonical-signature.cdr.json", json(nonCanonical));

const wrongAlg = structuredClone(valid);
wrongAlg.signatures[0].alg = "RS256";
out("wrong-algorithm.cdr.json", json(wrongAlg));

const noSigs = structuredClone(valid);
noSigs.signatures = [];
out("no-signatures.cdr.json", json(noSigs));

out("wrong-schema-version.cdr.json", json(resign((p) => { p.schema_version = "certifieddata.cdr.v2"; })));
out("missing-does-not-attest.cdr.json", json(resign((p) => { delete p.does_not_attest; })));
out("unsafe-path.cdr.json", json(resign((p) => {
  p.files = [{ path: "../outside.csv", sha256: p.files[1].sha256, size_bytes: p.files[1].size_bytes }, ...p.files];
  p.manifest_sha256 = computeManifestSha256(p.files);
})));
out("reviewed-one-signature.cdr.json", json(resign((p) => { p.assurance_level = "reviewed"; })));
out("rotated-key.cdr.json", json(resign(() => {}, ROTATED)));

// --- folders ----------------------------------------------------------------
out("extra-file-data/datasheet.txt", datasheet);
out("extra-file-data/transactions.csv", csv);
out("extra-file-data/notes.txt", "A file the record does not list.\n");
out("missing-file-data/datasheet.txt", datasheet);

// --- manifest ---------------------------------------------------------------
const C = (id, record, keys, dir, expect, description, extra = {}) => ({ id, description, record, keys, dir, strict: false, ...extra, expect: { verdict: expect, exit_code: { VALID: 0, INVALID: 1, DATASET_MISMATCH: 1, UNKNOWN_KEY: 2, MALFORMED: 3 }[expect] } });
const cases = [
  C("valid", "../valid.cdr.json", "../keys.json", "../data", "VALID", "Signature, manifest and every listed file match."),
  C("valid-record-only", "../valid.cdr.json", "../keys.json", null, "VALID", "Record checked without the files: signature and manifest only."),
  C("valid-unlisted-file", "../valid.cdr.json", "../keys.json", "extra-file-data", "VALID", "An extra file in the folder is reported but does not fail a normal check."),
  C("croissant", "../data/croissant.json", "../keys.json", "../data", "VALID", "A Croissant 1.1 file carrying the record in cdr:record."),
  C("independent-issuer", "independent-issuer.cdr.json", "independent-issuer.keys.json", "../data", "VALID", "A second, unrelated issuer signs the same files with its own key; the buyer trusts that issuer's keys file. No CertifiedData key or server is involved."),
  C("key-rotation", "rotated-key.cdr.json", "keys-rotated.json", "../data", "VALID", "Signed by a newer key; the keys file lists both the old and the new key."),
  C("independent-issuer-not-trusted", "independent-issuer.cdr.json", "../keys.json", "../data", "UNKNOWN_KEY", "A good signature from a key the verifier was not told to trust is never VALID."),
  C("rotated-key-not-published", "rotated-key.cdr.json", "../keys.json", "../data", "UNKNOWN_KEY", "Signed by a key the trusted keys file does not list yet."),
  C("reviewed-one-signature", "reviewed-one-signature.cdr.json", "../keys.json", null, "UNKNOWN_KEY", "A reviewed record needs a second, reviewer signature."),
  C("tampered-record", "../tampered-record.cdr.json", "../keys.json", "../data", "INVALID", "One claim edited after signing."),
  C("substituted-signer", "substituted-signer.cdr.json", "../keys.json", null, "INVALID", "Signed by a different key while claiming the trusted key id."),
  C("non-canonical-signature", "non-canonical-signature.cdr.json", "../keys.json", null, "INVALID", "Signature made over JSON.stringify bytes instead of RFC 8785 canonical JSON."),
  C("wrong-algorithm", "wrong-algorithm.cdr.json", "../keys.json", null, "INVALID", "Signature labelled with an algorithm other than Ed25519."),
  C("manifest-mismatch", "manifest-mismatch.cdr.json", "../keys.json", null, "INVALID", "Correctly signed, but manifest_sha256 does not match the files list."),
  C("revoked-key", "../valid.cdr.json", "keys-revoked.json", null, "INVALID", "The signing key is listed under revoked[]."),
  C("retired-key", "../valid.cdr.json", "keys-retired.json", null, "INVALID", "The signing key is listed under retired[] (this suite treats retired like revoked)."),
  C("croissant-hash-mismatch", "../croissant-hash-mismatch.json", "../keys.json", "../data", "INVALID", "A Croissant FileObject sha256 disagrees with the signed record."),
  C("tampered-data", "../valid.cdr.json", "../keys.json", "../tampered-data", "DATASET_MISMATCH", "One data file changed by one row."),
  C("missing-file", "../valid.cdr.json", "../keys.json", "missing-file-data", "DATASET_MISMATCH", "A listed file is not in the folder."),
  C("unlisted-file-strict", "../valid.cdr.json", "../keys.json", "extra-file-data", "DATASET_MISMATCH", "With --strict, a file the record does not list fails the check.", { strict: true }),
  C("unsorted-files", "../unsorted-files.cdr.json", "../keys.json", null, "MALFORMED", "files not sorted by path."),
  C("no-signatures", "no-signatures.cdr.json", "../keys.json", null, "MALFORMED", "An envelope with an empty signatures list."),
  C("wrong-schema-version", "wrong-schema-version.cdr.json", "../keys.json", null, "MALFORMED", "schema_version is not certifieddata.cdr.v1."),
  C("missing-does-not-attest", "missing-does-not-attest.cdr.json", "../keys.json", null, "MALFORMED", "The required does_not_attest list is missing."),
  C("unsafe-path", "unsafe-path.cdr.json", "../keys.json", null, "MALFORMED", "A file path that climbs out of the dataset folder."),
];
out("manifest.json", json({
  schema: "certifieddata.cdr.conformance.v1",
  spec: "https://certifieddata.io/spec/cdr/v1",
  note: "Paths are relative to this file. Every key here is a test key from a published seed. Run: node run.mjs --cmd \"<your verifier> {record} --keys {keys} {dir} {strict}\"",
  exit_codes: { VALID: 0, INVALID: 1, DATASET_MISMATCH: 1, UNKNOWN_KEY: 2, MALFORMED: 3 },
  cases,
}));
console.log("wrote", cases.length, "CDR v1 conformance cases");
