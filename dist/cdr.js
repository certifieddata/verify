// Certified Dataset Record (CDR) v1 verification.
//
// Spec: https://certifieddata.io/spec/cdr/v1
//
// A CDR is a signed statement that a set of files had specific bytes at a
// specific time, plus a short account of where they came from. Verifying one
// needs only the record, a keys document and (optionally) the files. Nothing
// here reads a server's opinion of its own signature.
import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { isAbsolute, join, normalize, sep } from "node:path";
import { canonicalizeToBytes } from "./canonicalize.js";
import { verifyEd25519 } from "./manifest.js";
import { keyMaySign } from "./keys.js";
export const CDR_PAYLOAD_VERSION = "certifieddata.cdr.v1";
export const CDR_ENVELOPE_VERSION = "certifieddata.cdr.envelope.v1";
export const ASSURANCE_LEVELS = ["fingerprinted", "attested", "generated", "reviewed"];
const HEX64 = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
export function sha256HexBytes(bytes) {
    return createHash("sha256").update(bytes).digest("hex");
}
/** SHA-256 of the RFC 8785 canonical bytes of the files array: the dataset version's identity. */
export function computeManifestSha256(files) {
    return sha256HexBytes(canonicalizeToBytes(files));
}
/** True for a CDR envelope, or a bare CDR payload. */
export function isCdr(doc) {
    if (!doc || typeof doc !== "object")
        return false;
    const d = doc;
    if (d.schema_version === CDR_ENVELOPE_VERSION)
        return true;
    const p = d.payload;
    return !!p && typeof p === "object" && p.schema_version === CDR_PAYLOAD_VERSION;
}
/** Accepts `signatures: [...]` or a single `signature: {...}` (the existing manifest envelope shape). */
export function toCdrEnvelope(doc) {
    const d = doc;
    let sigs = d.signatures;
    if (!Array.isArray(sigs) && d.signature && typeof d.signature === "object")
        sigs = [d.signature];
    return {
        schema_version: CDR_ENVELOPE_VERSION,
        payload: d.payload,
        signatures: (Array.isArray(sigs) ? sigs : []),
    };
}
function isStr(v) {
    return typeof v === "string" && v.length > 0;
}
function walkStrings(v, out = []) {
    if (typeof v === "string")
        out.push(v);
    else if (Array.isArray(v))
        v.forEach((x) => walkStrings(x, out));
    else if (v && typeof v === "object")
        Object.values(v).forEach((x) => walkStrings(x, out));
    return out;
}
/**
 * Structural checks from the spec (sections 3, 4, 10, 11). Returns a list of
 * problems; empty means the payload is well formed. Kept dependency-free on
 * purpose: the JSON Schema at /spec/cdr/v1/schema.json says the same thing.
 */
export function validateCdrPayload(p) {
    const errs = [];
    if (!p || typeof p !== "object")
        return ["payload is not an object"];
    const x = p;
    if (x.schema_version !== CDR_PAYLOAD_VERSION)
        errs.push(`schema_version must be ${CDR_PAYLOAD_VERSION}`);
    if (!isStr(x.record_id) || !UUID.test(x.record_id))
        errs.push("record_id must be a lowercase UUID");
    if (!isStr(x.issued_at) || Number.isNaN(Date.parse(x.issued_at)))
        errs.push("issued_at must be an ISO 8601 date-time");
    const iss = x.issuer;
    if (!iss || !isStr(iss.name) || !isStr(iss.keys_url))
        errs.push("issuer.name and issuer.keys_url are required");
    if (!ASSURANCE_LEVELS.includes(x.assurance_level))
        errs.push(`assurance_level must be one of ${ASSURANCE_LEVELS.join(", ")}`);
    const ds = x.dataset;
    if (!ds || !isStr(ds.name) || !isStr(ds.version))
        errs.push("dataset.name and dataset.version are required");
    if (!Array.isArray(x.files) || x.files.length === 0) {
        errs.push("files must be a non-empty array");
    }
    else {
        let prev = null;
        for (const f of x.files) {
            const path = f?.path;
            if (!isStr(path)) {
                errs.push("every file needs a path");
                continue;
            }
            if (path.startsWith("/") || path.includes("\\") || path.split("/").includes(".."))
                errs.push(`unsafe path: ${path}`);
            if (!isStr(f.sha256) || !HEX64.test(f.sha256))
                errs.push(`${path}: sha256 must be 64 lowercase hex characters`);
            if (typeof f.size_bytes !== "number" || !Number.isInteger(f.size_bytes) || f.size_bytes < 0)
                errs.push(`${path}: size_bytes must be a non-negative integer`);
            if (prev !== null && !(prev < path))
                errs.push(`files must be sorted by path with no duplicates (${prev} then ${path})`);
            prev = path;
        }
    }
    if (!isStr(x.manifest_sha256) || !HEX64.test(x.manifest_sha256))
        errs.push("manifest_sha256 must be 64 lowercase hex characters");
    for (const k of ["attests", "does_not_attest"]) {
        const v = x[k];
        if (!Array.isArray(v) || v.length === 0 || !v.every(isStr))
            errs.push(`${k} must be a non-empty list of sentences`);
    }
    const priv = x.privacy;
    const dp = priv?.differential_privacy;
    if (dp) {
        if (typeof dp.implemented !== "boolean")
            errs.push("privacy.differential_privacy.implemented is required");
        if (!["none", "pending", "completed"].includes(String(dp.external_review)))
            errs.push("privacy.differential_privacy.external_review must be none, pending or completed");
    }
    if (walkStrings(p).some((s) => EMAIL.test(s)))
        errs.push("payload must not contain email addresses");
    return errs;
}
function blank(reason, verdict = "MALFORMED") {
    return { verdict, record_id: null, assurance_level: null, issuer: null, issued_at: null, dataset: null, manifest_sha256: null, valid_signers: [], checks: [], reason };
}
/** Every regular file under dir, as "/"-separated relative paths. Dotfiles and folders are skipped. */
async function listFolder(dir, rel = "") {
    const out = [];
    let entries;
    try {
        entries = await readdir(join(dir, rel), { withFileTypes: true });
    }
    catch {
        return out;
    }
    for (const e of entries) {
        if (e.name.startsWith("."))
            continue;
        const r = rel ? `${rel}/${e.name}` : e.name;
        if (e.isDirectory())
            out.push(...(await listFolder(dir, r)));
        else if (e.isFile())
            out.push(r);
    }
    return out.sort();
}
/**
 * Verify a CDR envelope. Steps follow spec section 8:
 * schema, file rules, manifest hash, signatures, file hashes.
 */
export async function verifyCdr(doc, keys, opts = {}) {
    if (!isCdr(doc))
        return blank("not a Certified Dataset Record");
    const env = toCdrEnvelope(doc);
    const p = env.payload;
    const out = {
        verdict: "VALID",
        record_id: p?.record_id ?? null,
        assurance_level: p?.assurance_level ?? null,
        issuer: p?.issuer?.name ?? null,
        issued_at: p?.issued_at ?? null,
        dataset: p?.dataset ? `${p.dataset.name}@${p.dataset.version}` : null,
        manifest_sha256: p?.manifest_sha256 ?? null,
        valid_signers: [],
        checks: [],
        reason: "",
    };
    const problems = validateCdrPayload(p);
    out.checks.push({ name: "schema", result: problems.length ? "fail" : "pass", detail: problems.join("; ") || undefined });
    if (problems.length)
        return { ...out, verdict: "MALFORMED", reason: problems[0] };
    const computed = computeManifestSha256(p.files);
    const manifestOk = computed === p.manifest_sha256;
    out.checks.push({ name: "manifest_sha256", result: manifestOk ? "pass" : "fail", detail: manifestOk ? undefined : `computed ${computed}` });
    // Signatures. A signature that fails under a key we hold is INVALID, full stop.
    // A signature from a key we don't hold is reported, not trusted.
    if (env.signatures.length === 0)
        return { ...out, verdict: "MALFORMED", reason: "no signatures" };
    const bytes = canonicalizeToBytes(p);
    const allKeys = [keys, ...(opts.extraKeys ?? [])].flatMap((d) => d.keys);
    let bad = false;
    let unknown = 0;
    for (const s of env.signatures) {
        const name = `signature ${s?.key_id ?? "(no key_id)"}`;
        if (!s || s.alg !== "Ed25519" || !isStr(s.value) || !isStr(s.key_id)) {
            out.checks.push({ name, result: "fail", detail: "only Ed25519 signatures with key_id and value are accepted" });
            bad = true;
            continue;
        }
        const key = allKeys.find((k) => k.key_id === s.key_id);
        if (!key) {
            out.checks.push({ name, result: "skipped", detail: "key not in any keys document supplied" });
            unknown++;
            continue;
        }
        if (key.revoked_at) {
            out.checks.push({ name, result: "fail", detail: revokedDetail(key) });
            bad = true;
            continue;
        }
        if (key.algorithm && key.algorithm !== "ed25519") {
            out.checks.push({ name, result: "fail", detail: `key algorithm ${key.algorithm}` });
            bad = true;
            continue;
        }
        if (!keyMaySign(key, "datasets") && !keyMaySign(key, "cdm_dataset_records")) {
            out.checks.push({ name, result: "fail", detail: `key ${s.key_id} is not scoped for dataset records` });
            bad = true;
            continue;
        }
        let ok = false;
        try {
            ok = verifyEd25519(bytes, s.value, key.public_key);
        }
        catch (e) {
            out.checks.push({ name, result: "fail", detail: e.message });
            bad = true;
            continue;
        }
        out.checks.push({ name, result: ok ? "pass" : "fail" });
        if (ok)
            out.valid_signers.push(s.key_id);
        else
            bad = true;
    }
    // Files.
    let mismatch = false;
    if (opts.dir) {
        for (const f of p.files) {
            const full = normalize(join(opts.dir, ...f.path.split("/")));
            if (isAbsolute(f.path) || !full.startsWith(normalize(opts.dir + sep))) {
                out.checks.push({ name: `file ${f.path}`, result: "fail", detail: "path escapes the folder" });
                mismatch = true;
                continue;
            }
            let buf;
            try {
                buf = await readFile(full);
            }
            catch {
                out.checks.push({ name: `file ${f.path}`, result: "fail", detail: "missing" });
                mismatch = true;
                continue;
            }
            const h = sha256HexBytes(buf);
            const ok = h === f.sha256 && buf.length === f.size_bytes;
            out.checks.push({ name: `file ${f.path}`, result: ok ? "pass" : "fail", detail: ok ? undefined : `sha256 ${h}, ${buf.length} bytes` });
            if (!ok)
                mismatch = true;
        }
        const listed = new Set(p.files.map((f) => f.path));
        const ignore = new Set((opts.ignore ?? []).map((x) => normalize(x)));
        out.unlisted_files = (await listFolder(opts.dir)).filter((r) => !listed.has(r) && !r.endsWith(".cdr.json") && !ignore.has(normalize(join(opts.dir, ...r.split("/")))));
        if (out.unlisted_files.length && opts.strict) {
            out.checks.push({ name: "unlisted files", result: "fail", detail: `not in the record: ${out.unlisted_files.join(", ")}` });
            mismatch = true;
        }
    }
    else {
        out.checks.push({ name: "files", result: "skipped", detail: "no folder given; only the record was checked" });
    }
    if (bad || !manifestOk)
        return { ...out, verdict: "INVALID", reason: !manifestOk ? "manifest_sha256 does not match the file list" : "a signature did not verify" };
    if (out.valid_signers.length === 0)
        return { ...out, verdict: "UNKNOWN_KEY", reason: unknown ? "no signature from a known key" : "no valid signature" };
    if (p.assurance_level === "reviewed" && out.valid_signers.length < 2) {
        return { ...out, verdict: "UNKNOWN_KEY", reason: "a reviewed record needs a second, reviewer signature from a key you supplied" };
    }
    if (mismatch) {
        const onlyExtra = out.checks.every((c) => c.result !== "fail" || c.name === "unlisted files");
        return { ...out, verdict: "DATASET_MISMATCH", reason: onlyExtra ? "the folder has files the record does not list (--strict)" : "one or more files do not match the record" };
    }
    return { ...out, verdict: "VALID", reason: opts.dir ? "signature, manifest and every listed file match" : "signature and manifest match (files not checked)" };
}
/** Wording for a key that is no longer trusted. Retired keys fail like revoked ones in this verifier. */
export function revokedDetail(key) {
    if (key.revoked_via === "retired") {
        const when = key.revoked_at && !/^listed in/.test(key.revoked_at) ? `, ${key.revoked_at}` : "";
        return `key retired (listed in retired[]${when}); this verifier fails records signed by retired keys, like revoked ones`;
    }
    return `key revoked (${key.revoked_at})`;
}
//# sourceMappingURL=cdr.js.map