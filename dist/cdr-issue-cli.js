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

  cdr-issue keygen <name> --issuer "Your name"
      Writes <name>.key.pem (private: keep it safe) and <name>.keys.json
      (public: publish it, or hand it to whoever checks your records).

  cdr-issue sign <folder> --key <name>.key.pem --name <dataset>
      Hashes every file in the folder (dotfiles and *.cdr.json are skipped)
      and writes <folder>/<dataset>.cdr.json, signed with your key.
      The key id and issuer come from <name>.keys.json next to the key.

      --keys-url <url>  where you publish <name>.keys.json. Optional for a
                        test; without it the record says the keys are not
                        published yet (urn:cdr:unpublished-keys:<key id>).
      --version <v>     dataset version (default 1.0.0)
      --assurance <a>   fingerprinted (default): you saw these exact bytes
                        attested: you also make claims about the data
                        generated: your own pipeline produced the files
      --key-id, --issuer  override what the keys file says
      --out <file>      write the record somewhere else

  Then check it:
      cd-verify <folder>/<dataset>.cdr.json --dir <folder> --keys <name>.keys.json

The record names what it does not attest (accuracy, bias, legal compliance).
This tool never talks to a server.`;
/** Read key id and issuer from the <name>.keys.json written next to <name>.key.pem by keygen. */
async function siblingKeys(keyPath) {
    const path = keyPath.replace(/\.key\.pem$/, "") + ".keys.json";
    if (path === keyPath)
        return {};
    try {
        const doc = JSON.parse(await readFile(path, "utf8"));
        return { keyId: doc.keys?.length === 1 ? doc.keys[0].key_id : undefined, issuer: doc.issuer, path };
    }
    catch {
        return {};
    }
}
export async function main(argv) {
    const [cmd, ...rest] = argv;
    if (!cmd || cmd === "--help" || cmd === "-h") {
        process.stdout.write(HELP + "\n");
        return cmd ? 0 : 64;
    }
    const pos = [];
    const opt = {};
    for (let i = 0; i < rest.length; i++) {
        if (rest[i] === "--help" || rest[i] === "-h") {
            process.stdout.write(HELP + "\n");
            return 0;
        }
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
            const keyId = basename(name);
            const issuer = opt.issuer ?? keyId;
            const { privateKeyPem, keysDoc } = newKeyPair(keyId, issuer);
            await writeFile(`${name}.key.pem`, privateKeyPem, { mode: 0o600, flag: "wx" });
            await writeFile(`${name}.keys.json`, JSON.stringify(keysDoc, null, 2) + "\n", { flag: "wx" });
            process.stdout.write(`wrote ${name}.key.pem (private: keep it safe) and ${name}.keys.json (public)\nkey id: ${keyId}, issuer: ${issuer}\n`);
            if (!opt.issuer)
                process.stdout.write(`tip: pass --issuer "Your name" so records say who signed them\n`);
            return 0;
        }
        if (cmd === "sign") {
            const folder = pos[0];
            if (!folder || !opt.key || !opt.name) {
                process.stderr.write(`missing: ${[folder ? "" : "<folder>", opt.key ? "" : "--key", opt.name ? "" : "--name"].filter(Boolean).join(" ")}\n\n${HELP}\n`);
                return 64;
            }
            const side = await siblingKeys(opt.key);
            const keyId = opt["key-id"] ?? side.keyId;
            const issuer = opt.issuer ?? side.issuer;
            if (!keyId || !issuer) {
                process.stderr.write(`could not find ${opt.key.replace(/\.key\.pem$/, "")}.keys.json next to the key, so pass --key-id and --issuer\n`);
                return 64;
            }
            if (side.issuer && opt.issuer && side.issuer !== opt.issuer) {
                process.stderr.write(`note: --issuer "${opt.issuer}" differs from "${side.issuer}" in ${side.path}\n`);
            }
            const assurance = (opt.assurance ?? "fingerprinted");
            if (!ASSURANCE_LEVELS.includes(assurance) || assurance === "reviewed") {
                process.stderr.write("--assurance must be fingerprinted, attested or generated (a reviewed record needs two signers)\n");
                return 64;
            }
            const keysUrl = opt["keys-url"] ?? `urn:cdr:unpublished-keys:${encodeURIComponent(keyId)}`;
            const root = resolve(folder);
            const outPath = resolve(opt.out ?? join(root, `${opt.name}.cdr.json`));
            const files = [];
            await walk(root, root, (rel) => rel.endsWith(".cdr.json") || join(root, rel) === outPath, files);
            const rec = issueCdr({
                files, privateKeyPem: await readFile(opt.key, "utf8"), keyId,
                issuer: { name: issuer, keys_url: keysUrl },
                dataset: { name: opt.name, version: opt.version ?? "1.0.0" },
                assurance_level: assurance,
            });
            await writeFile(outPath, JSON.stringify(rec, null, 2) + "\n");
            process.stdout.write(`signed ${files.length} file${files.length === 1 ? "" : "s"} as ${issuer} (key ${keyId}); record ${rec.payload.record_id}\nwrote ${outPath}\n`);
            if (!opt["keys-url"])
                process.stdout.write(`note: no --keys-url, so the record says your keys are not published yet. Fine for a test; pass --keys-url before you share it.\n`);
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