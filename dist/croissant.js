// Croissant (MLCommons) files that carry a Certified Dataset Record.
//
// Vocabulary: https://certifieddata.io/ns/cdr  (prefix "cdr")
//
//   dataset level   cdr:record  -> { @type cdr:CertifiedDatasetRecord,
//                                    cdr:recordId, cdr:assuranceLevel,
//                                    cdr:issuerName, cdr:keysUrl,
//                                    cdr:manifestSha256, cdr:verifyUrl,
//                                    cdr:envelope (the signed CDR, @json) }
//   FileObject      cdr:recordPath -> the path of this file in the record
//
// Only the embedded envelope is signed. The rest of the Croissant file is
// ordinary metadata, so every Croissant value we report is checked against
// the signed record rather than trusted on its own.
import { verifyCdr, isCdr } from "./cdr.js";
export const CDR_NS = "https://certifieddata.io/ns/cdr#";
function prop(obj, local) {
    if (!obj)
        return undefined;
    return obj[`cdr:${local}`] ?? obj[`${CDR_NS}${local}`];
}
/** True when the document looks like Croissant JSON-LD carrying a cdr:record. */
export function isCroissantWithCdr(doc) {
    if (!doc || typeof doc !== "object")
        return false;
    const d = doc;
    return "@context" in d && !!prop(d, "record");
}
/** Pull the signed envelope out of a Croissant file. Throws when it is missing. */
export function extractCdrFromCroissant(doc) {
    const d = doc;
    const rec = prop(d, "record");
    let env = prop(rec, "envelope");
    // JSON-LD processors may wrap @json literals as {"@value": ..., "@type": "@json"}.
    if (env && typeof env === "object" && "@value" in env)
        env = env["@value"];
    if (typeof env === "string")
        env = JSON.parse(env);
    if (!isCdr(env))
        throw new Error("cdr:record has no signed cdr:envelope");
    return env;
}
/**
 * Verify a Croissant file that carries a CDR. Runs the full CDR check on the
 * embedded envelope, then makes sure the Croissant metadata agrees with it:
 * each FileObject with cdr:recordPath must have the same sha256 (and, if
 * given, the same byte size) as the signed record, and the summary fields on
 * cdr:record must match the payload.
 */
export async function verifyCroissant(doc, keys, opts = {}) {
    let env;
    try {
        env = extractCdrFromCroissant(doc);
    }
    catch (e) {
        return {
            verdict: "MALFORMED", record_id: null, assurance_level: null, issuer: null, issued_at: null, dataset: null,
            manifest_sha256: null, valid_signers: [], checks: [], reason: e.message,
            croissant: { bound_files: [], unbound_files: [] },
        };
    }
    const base = await verifyCdr(env, keys, opts);
    const result = { ...base, croissant: { bound_files: [], unbound_files: [] } };
    const payload = env.payload;
    const checks = [];
    const d = doc;
    const rec = prop(d, "record");
    for (const [local, expected] of [["recordId", payload.record_id], ["manifestSha256", payload.manifest_sha256], ["assuranceLevel", payload.assurance_level]]) {
        const v = prop(rec, local);
        if (v === undefined)
            continue;
        checks.push({ name: `croissant cdr:${local}`, result: v === expected ? "pass" : "fail", detail: v === expected ? undefined : `Croissant says ${String(v)}, record says ${expected}` });
    }
    const dist = Array.isArray(d.distribution) ? d.distribution : [];
    const byPath = new Map(payload.files.map((f) => [f.path, f]));
    for (const fo of dist) {
        const id = String(fo["@id"] ?? fo.name ?? "(unnamed)");
        const recordPath = prop(fo, "recordPath");
        if (typeof recordPath !== "string") {
            result.croissant.unbound_files.push(id);
            continue;
        }
        const f = byPath.get(recordPath);
        if (!f) {
            checks.push({ name: `croissant ${id}`, result: "fail", detail: `cdr:recordPath ${recordPath} is not in the signed record` });
            continue;
        }
        const sha = typeof fo.sha256 === "string" ? fo.sha256.toLowerCase() : undefined;
        const sizeMatch = typeof fo.contentSize === "string" ? /^(\d+)\s*(B)?$/i.exec(fo.contentSize.trim()) : null;
        const problems = [];
        if (sha !== f.sha256)
            problems.push(`sha256 ${sha ?? "(none)"} vs signed ${f.sha256}`);
        if (sizeMatch && Number(sizeMatch[1]) !== f.size_bytes)
            problems.push(`contentSize ${sizeMatch[1]} vs signed ${f.size_bytes}`);
        checks.push({ name: `croissant ${id}`, result: problems.length ? "fail" : "pass", detail: problems.join("; ") || undefined });
        if (!problems.length)
            result.croissant.bound_files.push(id);
    }
    result.checks.push(...checks);
    const failed = checks.some((c) => c.result === "fail");
    if (failed && (result.verdict === "VALID" || result.verdict === "DATASET_MISMATCH")) {
        return { ...result, verdict: "INVALID", reason: "the Croissant metadata disagrees with the signed record" };
    }
    return result;
}
//# sourceMappingURL=croissant.js.map