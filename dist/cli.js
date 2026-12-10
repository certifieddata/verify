#!/usr/bin/env node
import { fetchCert } from "./fetch-cert.js";
import { loadKeys } from "./keys.js";
import { verifyCertificate } from "./verify.js";
import { isCertV2, verifyCertificateV2 } from "./cert-v2.js";
import { fetchReceipt, loadReceiptKey, verifyReceiptEnvelope } from "./receipt.js";
import { resolveArtifactKind } from "./resolve.js";
import { formatRecord, readLocalRecord, recordExitCode, runRecord } from "./record-cli.js";
const HELP = `cd-verify <record.cdr.json | croissant.json> --dir <folder> --keys <keys.json> [options]

Check a dataset folder against its signed record (Certified Dataset Record,
CDR v1), or a Croissant file that carries one. Runs offline: the signature,
the file list and every file hash are checked on this machine.
Spec: https://certifieddata.io/spec/cdr/v1

  --dir <path>      folder holding the files the record lists. Files in it
                    that the record does not list are named in a note.
  --strict          also fail when the folder has files the record does not list
  --keys <path>     the issuer's public keys file (signing-keys.v1) to trust.
                    Without it, CertifiedData's published keys are used.
                    A pass is only as good as where you got this file.
  --offline         do not touch the network (use with --keys)
  --json            machine-readable output
  --version, --help

Assurance levels (what the issuer says it did):
  fingerprinted     saw these exact bytes at this time. Nothing more.
  attested          the submitter made claims about the data; the issuer signed
                    the fingerprint, not the claims
  generated         the issuer's own pipeline produced the files and recorded how
  reviewed          a named third party examined the claims and signed too
                    (needs two valid signatures)

Exit codes:
  0   VALID             signature good and every listed file matches
  1   INVALID           the record was changed after signing, or a signature is bad
  1   DATASET_MISMATCH  the record is fine but a file differs or is missing
  2   UNKNOWN_KEY       no signature from a key in the keys file you trust
  3   MALFORMED         not a readable record or certificate
  4   NETWORK           a needed download failed
  64  USAGE             bad arguments

A dataset record signed by a key listed under revoked or retired is INVALID (1).
For hosted certificates and receipts, a revoked or retired key is UNKNOWN_KEY (2).

Make your own record: cdr-issue --help

Hosted CertifiedData certificates and Agent Commerce receipts:
  cd-verify <certificate id | path.json | https://... | ->
  --dataset <path>  compare a file's SHA-256 to the certificate's dataset_hash
  --type <t>        certificate | receipt (needed only if an id is both)
  --keys <path>     local keys document instead of CertifiedData's published one
  --key <pem>       receipts: local Agent Commerce public-key PEM
  --no-cache        do not use the 24-hour key cache in ~/.certifieddata/keys.json
  These fetch the certificate from CertifiedData, then check its Ed25519
  signature locally against the published key.`;
const EXIT = {
    VALID: 0, INVALID: 1, UNKNOWN_KEY: 2, MALFORMED: 3, NETWORK: 4, USAGE: 64,
};
const COLOR = process.stdout.isTTY && !process.env.NO_COLOR;
const c = {
    green: (s) => COLOR ? `\x1b[32m${s}\x1b[0m` : s,
    red: (s) => COLOR ? `\x1b[31m${s}\x1b[0m` : s,
    yellow: (s) => COLOR ? `\x1b[33m${s}\x1b[0m` : s,
    dim: (s) => COLOR ? `\x1b[2m${s}\x1b[0m` : s,
};
export async function main(argv) {
    let args;
    try {
        args = parseArgs(argv);
    }
    catch (e) {
        process.stderr.write(`error: ${e.message}\n${HELP}\n`);
        return EXIT.USAGE;
    }
    if (args.help) {
        process.stdout.write(HELP + "\n");
        return EXIT.VALID;
    }
    if (args.version) {
        process.stdout.write(await readVersion() + "\n");
        return EXIT.VALID;
    }
    if (args.positional.length !== 1) {
        process.stderr.write(`error: expected exactly one certificate argument\n${HELP}\n`);
        return EXIT.USAGE;
    }
    const target = args.positional[0];
    // ── Certified Dataset Record / Croissant (local files) ─────────────────
    const record = await readLocalRecord(target);
    if (record) {
        try {
            const r = await runRecord(record, { keys: args.keys, dir: args.dir, offline: args.offline, noCache: args.noCache, strict: args.strict });
            if (args.json)
                process.stdout.write(JSON.stringify(r) + "\n");
            else
                process.stdout.write(formatRecord(r, (tag, ok) => (ok === true ? c.green(tag) : ok === null ? c.yellow(tag) : c.red(tag))));
            return recordExitCode(r);
        }
        catch (err) {
            const reason = err.message;
            process.stderr.write(`${c.red("✗ ERROR")}  ${reason}\n`);
            return /fetch|HTTP \d|ENOTFOUND|ECONN/i.test(reason) ? EXIT.NETWORK : EXIT.UNKNOWN_KEY;
        }
    }
    // ── Artifact-kind resolution (verify#2) ────────────────────────────────
    let kind;
    if (args.type) {
        kind = args.type;
    }
    else {
        const resolved = await resolveArtifactKind(target, { offline: args.offline });
        if (resolved.kind === "ambiguous") {
            process.stderr.write(`${c.yellow("? AMBIGUOUS")}  ${target} exists as BOTH a certificate and a receipt.\n` +
                `  Re-run with --type certificate or --type receipt.\n`);
            return EXIT.USAGE;
        }
        if (resolved.kind === "not_found") {
            process.stderr.write(`${c.red("✗ NOT_FOUND")}  ${target} is neither a known certificate nor a known receipt.\n`);
            return EXIT.MALFORMED;
        }
        if (resolved.kind === "transport_error") {
            process.stderr.write(`${c.red("✗ NETWORK")}  could not determine artifact kind for ${target} — an endpoint failed.\n` +
                `  A server failure is not evidence of absence. Retry, or pass --type explicitly.\n`);
            return EXIT.NETWORK;
        }
        kind = resolved.kind;
    }
    // ── Receipt path ───────────────────────────────────────────────────────
    if (kind === "receipt") {
        let rres;
        try {
            const env = await fetchReceipt(target, { offline: args.offline });
            const pem = await loadReceiptKey({ keyFile: args.key, offline: args.offline });
            rres = verifyReceiptEnvelope(env, pem);
        }
        catch (err) {
            const reason = err.message;
            const keyUnavailable = /public key unavailable|requires --key/i.test(reason);
            const isNetwork = /HTTP \d|ENOTFOUND|ECONN|getaddrinfo|fetch/i.test(reason);
            if (args.json) {
                process.stdout.write(JSON.stringify({ artifact_type: "receipt", artifact_id: null, verdict: keyUnavailable ? "UNKNOWN_KEY" : "MALFORMED", reason }) + "\n");
            }
            else {
                const tag = keyUnavailable ? c.yellow("? KEY_UNAVAILABLE") : c.red("✗ ERROR");
                process.stderr.write(`${tag}  ${reason}\n`);
                if (keyUnavailable) {
                    process.stderr.write(`  ${c.dim("Independent verification is impossible without the published key —")}\n`);
                    process.stderr.write(`  ${c.dim("the server's own verdict is NOT accepted as a substitute.")}\n`);
                }
            }
            return keyUnavailable ? EXIT.UNKNOWN_KEY : isNetwork ? EXIT.NETWORK : EXIT.MALFORMED;
        }
        if (args.json) {
            process.stdout.write(JSON.stringify(rres) + "\n");
        }
        else {
            printReceiptHuman(rres);
        }
        switch (rres.verdict) {
            case "VALID": return EXIT.VALID;
            case "INVALID": return EXIT.INVALID;
            case "UNKNOWN_KEY": return EXIT.UNKNOWN_KEY;
            case "MALFORMED": return EXIT.MALFORMED;
        }
    }
    // ── Certificate path ───────────────────────────────────────────────────
    // cert.v1 and cert.v2 sign different bytes and name the signer in different
    // places, so the schema decides which verifier runs. Both return the same
    // VerifyResult, so output and exit codes are identical either way.
    let result;
    try {
        const doc = await fetchCert(target, { offline: args.offline });
        const keys = await loadKeys({ keysFile: args.keys, offline: args.offline, noCache: args.noCache });
        result = isCertV2(doc)
            ? await verifyCertificateV2(doc, keys, args.dataset)
            : await verifyCertificate(doc, keys, args.dataset);
    }
    catch (err) {
        const reason = err.message;
        const isNetwork = /failed to fetch|HTTP \d|ENOTFOUND|ECONN|getaddrinfo/i.test(reason);
        if (args.json) {
            process.stdout.write(JSON.stringify(networkErrorResult(reason)) + "\n");
        }
        else {
            process.stderr.write(`${c.red("✗ ERROR")}  ${reason}\n`);
        }
        return isNetwork ? EXIT.NETWORK : EXIT.MALFORMED;
    }
    if (args.json) {
        process.stdout.write(JSON.stringify(result) + "\n");
    }
    else {
        printHuman(result);
    }
    return verdictToExit(result);
}
function parseArgs(argv) {
    const out = { positional: [], json: false, offline: false, noCache: false, strict: false, help: false, version: false };
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        switch (a) {
            case "--help":
            case "-h":
                out.help = true;
                break;
            case "--version":
            case "-v":
                out.version = true;
                break;
            case "--json":
                out.json = true;
                break;
            case "--offline":
                out.offline = true;
                break;
            case "--no-cache":
                out.noCache = true;
                break;
            case "--strict":
                out.strict = true;
                break;
            case "--dataset":
                out.dataset = requireValue(argv, ++i, a);
                break;
            case "--dir":
                out.dir = requireValue(argv, ++i, a);
                break;
            case "--keys":
                out.keys = requireValue(argv, ++i, a);
                break;
            case "--key":
                out.key = requireValue(argv, ++i, a);
                break;
            case "--type": {
                const v = requireValue(argv, ++i, a);
                if (v !== "certificate" && v !== "receipt")
                    throw new Error("--type must be certificate or receipt");
                out.type = v;
                break;
            }
            default:
                if (a.startsWith("--"))
                    throw new Error(`unknown option: ${a}`);
                out.positional.push(a);
        }
    }
    return out;
}
function requireValue(argv, i, flag) {
    const v = argv[i];
    if (v === undefined)
        throw new Error(`${flag} requires a value`);
    return v;
}
function verdictToExit(r) {
    switch (r.verdict) {
        case "VALID": return EXIT.VALID;
        case "INVALID":
        case "DATASET_MISMATCH": return EXIT.INVALID;
        case "UNKNOWN_KEY": return EXIT.UNKNOWN_KEY;
        case "MALFORMED": return EXIT.MALFORMED;
    }
}
function printHuman(r) {
    const id = r.certification_id ?? "(unknown)";
    switch (r.verdict) {
        case "VALID": {
            process.stdout.write(`${c.green("✓ VALID")}  certification_id ${id}\n`);
            const label = r.key_label ? `${r.key_id}  (${r.issuer}, ${r.key_label})` : `${r.key_id}  (${r.issuer})`;
            process.stdout.write(`  ${c.dim("signed by")}  ${label}\n`);
            // cert.v2 carries no column count, so only print a shape when we have
            // one. Printing "0 rows × 0 cols" for a v2 certificate states something
            // false about the artifact.
            const shape = r.rows !== undefined && r.columns !== undefined
                ? `${r.rows.toLocaleString("en-US")} rows × ${r.columns.toLocaleString("en-US")} cols  ·  `
                : r.rows !== undefined
                    ? `${r.rows.toLocaleString("en-US")} records  ·  `
                    : "";
            process.stdout.write(`  ${c.dim("algorithm")}  ${r.algorithm}  ·  ${shape}signed ${r.signed_at}\n`);
            if (r.checks.dataset_match === "pass") {
                process.stdout.write(`  ${c.dim("dataset")}    ${r.dataset_hash_actual} ${c.green("matches")}\n`);
            }
            break;
        }
        case "INVALID":
            process.stdout.write(`${c.red("✗ INVALID")}  certification_id ${id}\n  ${r.reason}\n`);
            break;
        case "DATASET_MISMATCH":
            process.stdout.write(`${c.red("✗ DATASET_MISMATCH")}  certification_id ${id}\n`);
            process.stdout.write(`  expected ${r.dataset_hash_expected}\n  actual   ${r.dataset_hash_actual}\n`);
            break;
        case "UNKNOWN_KEY":
            process.stdout.write(`${c.yellow("? UNKNOWN_KEY")}  certification_id ${id}\n  ${r.reason}\n`);
            break;
        case "MALFORMED":
            process.stdout.write(`${c.red("✗ MALFORMED")}  ${r.reason}\n`);
            break;
    }
}
function printReceiptHuman(r) {
    const id = r.artifact_id ?? "(unknown)";
    switch (r.verdict) {
        case "VALID": {
            process.stdout.write(`${c.green("✓ VALID")}  receipt ${id}\n`);
            process.stdout.write(`  ${c.dim("signed by")}    ${r.key_id ?? "(published Agent Commerce key)"} (${r.issuer ?? "CertifiedData.io"})\n`);
            process.stdout.write(`  ${c.dim("signature")}    ${r.checks.signature}\n`);
            process.stdout.write(`  ${c.dim("payload hash")} ${r.checks.payload_hash}\n`);
            process.stdout.write(`  ${c.dim("public key")}   /.well-known/certifieddata-public-key.pem\n`);
            // What the signature covers. Printed only on VALID, and only from the
            // payload that just passed both the signature and hash checks — so
            // everything below is inside the signed bytes, not alongside them.
            const b = r.bindings ?? {};
            const money = r.amount_cents !== null && r.amount_cents !== undefined
                ? `${(r.amount_cents / 100).toFixed(2)} ${(r.currency ?? "").toUpperCase()}`.trim()
                : null;
            const rows = [
                ["amount", money],
                ["settlement", r.settlement_state],
                ["settled at", b.settled_at],
                ["rail", b.rail],
                ["purpose", b.purpose],
                ["agent", b.agent_id],
                ["policy", b.policy_id],
                ["policy hash", b.policy_hash],
                ["authorization", b.authorization_id],
                ["decision", b.decision_record_id],
                ["artifact hash", b.artifact_hash],
                ["certificate", b.certificate_id],
                ["transaction", b.transaction_id],
                ["payment ref", b.external_reference],
            ];
            const shown = rows.filter(([, v]) => v !== null && v !== undefined && v !== "");
            if (shown.length > 0) {
                process.stdout.write(`\n  ${c.dim("── bound by this signature ──")}\n`);
                const width = Math.max(...shown.map(([k]) => k.length));
                for (const [k, v] of shown) {
                    process.stdout.write(`  ${c.dim(k.padEnd(width))}  ${v}\n`);
                }
            }
            process.stdout.write(`\n  ${c.dim("The verdict above was computed locally — not taken from the server.")}\n`);
            break;
        }
        case "INVALID":
            process.stdout.write(`${c.red("✗ INVALID")}  receipt ${id}\n  ${r.reason}\n`);
            break;
        case "UNKNOWN_KEY":
            process.stdout.write(`${c.yellow("? UNKNOWN_KEY")}  receipt ${id}\n  ${r.reason}\n`);
            break;
        case "MALFORMED":
            process.stdout.write(`${c.red("✗ MALFORMED")}  ${r.reason}\n`);
            break;
    }
}
function networkErrorResult(reason) {
    return {
        verdict: "MALFORMED",
        certification_id: null, key_id: null, issuer: null, algorithm: null, signed_at: null,
        dataset_hash_expected: null, dataset_hash_actual: null,
        checks: { signature: "skipped", key_trust: "skipped", dataset_match: "skipped" },
        reason,
    };
}
async function readVersion() {
    try {
        const { readFile } = await import("node:fs/promises");
        const { fileURLToPath } = await import("node:url");
        const { dirname, join } = await import("node:path");
        const here = dirname(fileURLToPath(import.meta.url));
        const pkg = JSON.parse(await readFile(join(here, "..", "package.json"), "utf8"));
        return `@certifieddata/verify ${pkg.version}`;
    }
    catch {
        return "@certifieddata/verify (unknown version)";
    }
}
// ── Entry point ─────────────────────────────────────────────────────────────
//
// Run unconditionally. There is deliberately no "was I invoked directly?" guard,
// because the guard that used to be here made this tool FAIL OPEN:
//
//   if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
//
// Invoked through a bin, process.argv[1] is the symlink npm created
// (node_modules/.bin/verify) while import.meta.url is the resolved real path
// (node_modules/@certifieddata/verify/dist/cli.js). Those never match, so main()
// was never called: the process started, printed nothing, and exited 0.
//
// A verifier that exits 0 without verifying is the worst failure this tool can
// have. Not a crash, not a false negative — silent assent. `verify $ID && deploy`
// passed for a receipt nobody checked, and a nonsense id returned success.
//
// It was invisible on Windows, which is why it shipped: npm writes .cmd shims
// there that pass the real path as argv[1], so the comparison matched. On Linux
// and macOS npm writes a true symlink and it never did.
//
// A realpathSync() comparison would also fix the symlink case, but it keeps a
// conditional on the critical path — and every way that conditional can be wrong
// fails silently and open. This file is only ever an entry point; nothing in the
// repo imports it. So it just runs.
//
// exitCode rather than process.exit(): process.exit() tears the process down
// immediately, and if a libuv handle is mid-close — true on any path that did fs
// or network I/O — Node aborts with
// "Assertion failed: !(handle->flags & UV_HANDLE_CLOSING)". The verdict is
// printed before that, so output looks right while the shell sees 127 instead of
// the documented code. Assigning exitCode lets Node close its handles and exit
// normally.
process.exitCode = await main(process.argv.slice(2));
//# sourceMappingURL=cli.js.map