#!/usr/bin/env node
// cdr-verify: check one or more Certified Dataset Records (or Croissant files
// carrying one) in a single run. Built for pre-commit and CI.
//
//   cdr-verify data/*.cdr.json            files are looked up next to each record
//   cdr-verify croissant.json --dir data  files are looked up in data/
//   cdr-verify rec.cdr.json --record-only signature and manifest only
import { formatRecord, readLocalRecord, recordExitCode, runRecord } from "./record-cli.js";
const HELP = `cdr-verify <record.json>... [options]

Verify Certified Dataset Records (CDR v1) or Croissant files that carry one.
Spec: https://certifieddata.io/spec/cdr/v1

Options:
  --keys <path>    the issuer's public keys file to trust (default: CertifiedData's published keys)
  --dir <path>     folder the record's files live in (default: the record's folder)
  --record-only    check the signature and manifest, not the data files
  --strict         also fail when the folder has files the record does not list
  --offline        no network (needs --keys or a fresh key cache)
  --json           one JSON result per line
  --help

Exit code is the worst result:
  0   VALID             signature good and every listed file matches
  1   INVALID           the record was changed after signing, or a signature is bad
  1   DATASET_MISMATCH  the record is fine but a file differs or is missing
  2   UNKNOWN_KEY       no signature from a key in the keys file you trust
  3   MALFORMED         not a readable record
  64  usage error

A record signed by a key listed under revoked or retired is INVALID (1), not UNKNOWN_KEY.`;
const COLOR = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (tag, ok) => !COLOR ? tag : ok === true ? `\x1b[32m${tag}\x1b[0m` : ok === null ? `\x1b[33m${tag}\x1b[0m` : `\x1b[31m${tag}\x1b[0m`;
export async function main(argv) {
    const files = [];
    let keys, dir;
    let json = false, offline = false, recordOnly = false, strict = false;
    for (let i = 0; i < argv.length; i++) {
        const a = argv[i];
        if (a === "--help" || a === "-h") {
            process.stdout.write(HELP + "\n");
            return 0;
        }
        else if (a === "--json")
            json = true;
        else if (a === "--offline")
            offline = true;
        else if (a === "--record-only")
            recordOnly = true;
        else if (a === "--strict")
            strict = true;
        else if (a === "--keys" || a === "--dir") {
            const v = argv[++i];
            if (!v) {
                process.stderr.write(`${a} needs a value\n`);
                return 64;
            }
            if (a === "--keys")
                keys = v;
            else
                dir = v;
        }
        else if (a.startsWith("--")) {
            process.stderr.write(`unknown option ${a}\n${HELP}\n`);
            return 64;
        }
        else
            files.push(a);
    }
    if (!files.length) {
        process.stderr.write(HELP + "\n");
        return 64;
    }
    let worst = 0;
    const rank = (code) => (code === 64 ? 4 : code);
    for (const f of files) {
        const rec = await readLocalRecord(f);
        if (!rec) {
            const msg = `${f}: not a Certified Dataset Record or a Croissant file with cdr:record`;
            if (json)
                process.stdout.write(JSON.stringify({ file: f, verdict: "MALFORMED", reason: msg }) + "\n");
            else
                process.stderr.write(paint("✗ MALFORMED", false) + "  " + msg + "\n");
            worst = Math.max(worst, 3);
            continue;
        }
        try {
            const r = await runRecord(rec, { keys, dir: recordOnly ? undefined : dir, offline, strict, dirFromRecord: !recordOnly });
            if (json)
                process.stdout.write(JSON.stringify({ file: f, ...r }) + "\n");
            else
                process.stdout.write(`${f}\n` + formatRecord(r, paint));
            const code = recordExitCode(r);
            if (rank(code) > rank(worst))
                worst = code;
        }
        catch (e) {
            process.stderr.write(paint("✗ ERROR", false) + `  ${f}: ${e.message}\n`);
            worst = Math.max(worst, 2);
        }
    }
    return worst;
}
process.exitCode = await main(process.argv.slice(2));
//# sourceMappingURL=cdr-verify.js.map