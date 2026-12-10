#!/usr/bin/env node
// cdr-issue: make a Certified Dataset Record for a folder, signed with your own Ed25519 key.
//
//   cdr-issue keygen mykey
//   cdr-issue sign ./data --key mykey.key.pem --key-id mykey --issuer "My Lab" --keys-url https://example.org/keys.json --name my-dataset
import { readdir, readFile, writeFile } from "node:fs/promises";
import { basename, join, relative, resolve, sep } from "node:path";
import { ASSURANCE_LEVELS } from "./cdr.js";
import { issueCdr, newKeyPair } from "./cdr-issue.js";
async function walk(root, dir, skip, out) {
    for (const e of (await readdir(dir, { withFileTypes: true })).sort((a, b) => (a.name < b.name ? -1 : 1))) {
        if (e.name.startsWith("."))
            continue;
        const full = join(dir, e.name);
        if (e.isDirectory())
            await walk(root, full, skip, out);
        else if (e.isFile()) {
            const rel = relative(root, full).split(sep).join("/");
            if (!skip(rel))
                out.push({ path: rel, bytes: await readFile(full) });
        }
    }
}
const HELP = `cdr-issue: make a Certified Dataset Record for a folder, signed with your own key.
Spec: https://certifieddata.io/spec/cdr/v1

  cdr-issue keygen <name> [--issuer "Your name"]
      Writes <name>.key.pem (keep it private) and <name>.keys.json (publish it).

  cdr-issue sign <folder> --key <key.pem> --key-id <id> --issuer <name> --keys-url <url> --name <dataset>
                 [--version 1.0.0] [--assurance fingerprinted|attested|generated] [--out <file>]
      Hashes every file in the folder (dotfiles and *.cdr.json are skipped) and writes the signed record.
      Default output: <folder>/<name>.cdr.json. Then check it with:
        cd-verify <record> --dir <folder> --keys <name>.keys.json

The record names what it does not attest (accuracy, bias, legal compliance). This tool never talks to a server.`;
export async function main(argv) {
    const [cmd, ...rest] = argv;
    if (!cmd || cmd === "--help" || cmd === "-h") {
        process.stdout.write(HELP + "\n");
        return cmd ? 0 : 64;
    }
    const pos = [];
    const opt = {};
    for (let i = 0; i < rest.length; i++) {
        if (rest[i].startsWith("--")) {
            const v = rest[++i];
            if (v === undefined) {
                process.stderr.write(`${rest[i - 1]} needs a value\n`);
                return 64;
            }
            opt[rest[i - 1].slice(2)] = v;
        }
        else
            pos.push(rest[i]);
    }
    try {
        if (cmd === "keygen") {
            const name = pos[0];
            if (!name) {
                process.stderr.write(HELP + "\n");
                return 64;
            }
            const { privateKeyPem, keysDoc } = newKeyPair(basename(name), opt.issuer ?? basename(name));
            await writeFile(`${name}.key.pem`, privateKeyPem, { mode: 0o600, flag: "wx" });
            await writeFile(`${name}.keys.json`, JSON.stringify(keysDoc, null, 2) + "\n", { flag: "wx" });
            process.stdout.write(`wrote ${name}.key.pem (private: keep it safe) and ${name}.keys.json (public: publish it)\nkey id: ${basename(name)}\n`);
            return 0;
        }
        if (cmd === "sign") {
            const folder = pos[0];
            const need = ["key", "key-id", "issuer", "keys-url", "name"].filter((k) => !opt[k]);
            if (!folder || need.length) {
                process.stderr.write(`missing: ${folder ? "" : "<folder> "}${need.map((k) => "--" + k).join(" ")}\n${HELP}\n`);
                return 64;
            }
            const assurance = (opt.assurance ?? "fingerprinted");
            if (!ASSURANCE_LEVELS.includes(assurance) || assurance === "reviewed") {
                process.stderr.write("--assurance must be fingerprinted, attested or generated (a reviewed record needs two signers)\n");
                return 64;
            }
            const root = resolve(folder);
            const outPath = resolve(opt.out ?? join(root, `${opt.name}.cdr.json`));
            const files = [];
            await walk(root, root, (rel) => rel.endsWith(".cdr.json") || join(root, rel) === outPath, files);
            const rec = issueCdr({
                files, privateKeyPem: await readFile(opt.key, "utf8"), keyId: opt["key-id"],
                issuer: { name: opt.issuer, keys_url: opt["keys-url"] },
                dataset: { name: opt.name, version: opt.version ?? "1.0.0" },
                assurance_level: assurance,
            });
            await writeFile(outPath, JSON.stringify(rec, null, 2) + "\n");
            process.stdout.write(`signed ${files.length} file${files.length === 1 ? "" : "s"}; record ${rec.payload.record_id}\nwrote ${outPath}\n`);
            return 0;
        }
        process.stderr.write(`unknown command ${cmd}\n${HELP}\n`);
        return 64;
    }
    catch (e) {
        process.stderr.write(`cdr-issue: ${e.message}\n`);
        return 1;
    }
}
process.exitCode = await main(process.argv.slice(2));
//# sourceMappingURL=cdr-issue-cli.js.map