# @certifieddata/verify

## Direction: agent acquisition and independent verification

Free, independent verification is central to agent adoption: a buyer should be able to check compatible evidence and exact delivered bytes without a CertifiedData account or paid subscription. The roadmap prioritizes offline conformance vectors, machine-readable outcomes, explicit issuer trust, key rotation and negative tests across supported record types. A valid signature is not a compliance verdict or proof of the truth of signed claims. See [agent commerce SDK and examples](https://github.com/certifieddata/certifieddata-agent-commerce-public).


[![npm](https://img.shields.io/npm/v/@certifieddata/verify.svg)](https://www.npmjs.com/package/@certifieddata/verify)
[![CI](https://github.com/certifieddata/verify/actions/workflows/ci.yml/badge.svg)](https://github.com/certifieddata/verify/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node](https://img.shields.io/node/v/@certifieddata/verify.svg)](package.json)

> Verify CertifiedData.io certificates from the command line. Audit-friendly, zero crypto dependencies.

## Verify real production evidence yourself

<!-- Absolute raw URL rather than a relative path: the GIF lives under docs/
     and is deliberately NOT in the published tarball (package.json `files` is
     an allowlist of dist/, README.md and LICENSE), so a relative link would
     break on npm. This URL renders on both GitHub and npmjs.com. -->
![Verifying a real CertifiedData payment receipt with the public npm verifier: the command runs, prints VALID, and lists the policy hash, authorization, decision record, artifact hash, certificate and Stripe settlement bound by the signature](https://raw.githubusercontent.com/certifieddata/verify/main/docs/media/verify-demo.gif)

No install, no account, nothing of ours on your machine:

```bash
npx --package @certifieddata/verify cd-verify d6da041f-a70c-4945-93b7-dff1e42a00d0 --type certificate
# → ✓ VALID  certification_id d6da041f-a70c-4945-93b7-dff1e42a00d0
#     signed by  ed25519-prod-2025-02  (Certified Data LLC)

npx --package @certifieddata/verify cd-verify 2492a060-8fbc-40ae-beab-7258aefb0608 --type receipt
# → ✓ VALID  receipt 2492a060-8fbc-40ae-beab-7258aefb0608
#     settlement   succeeded_live
```

Both ids are real production artifacts, and both verdicts are computed locally
against the issuer's published key — not read back from our API. If our servers
disagreed with the maths, this tool would side with the maths.

The receipt above carries signed bindings for the policy snapshot that
authorized the spend, the authorization and decision records, the live Stripe
settlement, the artifact hash and the certificate issued for it. The recording
uses the short `npx @certifieddata/verify …` form; the longer form above is the
one that also works on Windows, where `verify` is a cmd.exe built-in.

What that signature establishes is narrow and worth stating exactly: that
CertifiedData issued the record, that its bytes have not changed since, and
which policy, authorization, decision, artifact and settlement were bound
together at the moment of signing. It does **not** establish that the policy was
a good one, that any control was effective, or that anyone is compliant with any
regulation.

## Certified Dataset Records and Croissant

Since 0.2.0 this package reads the [Certified Dataset Record (CDR) v1](https://certifieddata.io/spec/cdr/v1):
a signed list of a dataset's files and hashes, a short account of where the data
came from, an assurance level (`fingerprinted`, `attested`, `generated` or
`reviewed`), and a required list of what the record does **not** prove.

It also reads [Croissant](https://docs.mlcommons.org/croissant/docs/croissant-spec-1.1.html)
files, the dataset metadata Hugging Face, Kaggle and OpenML publish, when they carry
a record under the `cdr:` vocabulary. The verifier checks the signed record, then
checks that each Croissant `FileObject` hash agrees with it.

```bash
# a record plus the folder its files are in
npx --package @certifieddata/verify cd-verify dataset.cdr.json --dir ./data

# a Croissant file with a cdr:record block
npx --package @certifieddata/verify cd-verify croissant.json --dir ./data

# many records at once (what the pre-commit hook runs)
npx --package @certifieddata/verify cdr-verify data/*.cdr.json
```

Make a record for your own folder with your own key, then check it. Nothing leaves your machine.

```bash
npm i -g @certifieddata/verify          # or prefix each command with: npx -p @certifieddata/verify

cdr-issue keygen mykey --issuer "My Lab"
cdr-issue sign ./data --key mykey.key.pem --name my-dataset
cd-verify ./data/my-dataset.cdr.json --dir ./data --keys mykey.keys.json
```

`sign` takes the key id and issuer from `mykey.keys.json`, which `keygen` writes next to the key. Add
`--keys-url https://...` once you publish that file somewhere; without it the record says the keys are not published yet,
which is fine for a test.

A pass looks like this, and names the keys it trusted:

```
✓ VALID  record 9b3e…
    dataset     my-dataset@1.0.0
    assurance   fingerprinted
    issuer      My Lab
    signed by   mykey
    keys from   /home/you/mykey.keys.json
    ...
    signature, manifest and every listed file match
    Trust comes from where you got that keys file. This check can't tell you whether the signer is who they say.
```

Change one character in a file and you get `DATASET_MISMATCH` (exit 1). Delete a file and you get the same, with the file
marked missing. Edit the record (say, the issuer name) and you get `INVALID`. Add a file the record does not list and it
still passes, with a note naming that file; add `--strict` to make that fail too.

A pass means the listed files are the ones that were signed, by a key you chose to trust. It does not say the data is
accurate, fair or legal to use. [SECURITY.md](SECURITY.md) lists what is and is not covered, including that only the
file hashes and the record inside a Croissant file are checked, not its descriptions or licences.

Keys are scoped by product. In the published key registry a key id starting with `cdm-evidence-` may sign only the CDM
products, whatever its `products` list says; any other key may sign the products it lists, or the core products when it lists
none. A signature from a key that is out of scope for that kind of record fails, even if the signature itself is valid.

Test vectors with a published test key live in [`fixtures/cdr/`](fixtures/cdr/).
Regenerate them with `npm run vectors`.

**Your own issuer, no CertifiedData servers.** [INDEPENDENT-ISSUER.md](INDEPENDENT-ISSUER.md) walks through one party
signing a folder with its own key and another checking it offline.

**Conformance suite.** [`fixtures/cdr/conformance/`](fixtures/cdr/conformance/) has 25 cases (6 must pass, 19 must not)
with expected exit codes. Run it against any verifier's command line, in any language:

```bash
node fixtures/cdr/conformance/run.mjs --cmd "cdr-verify {record} --keys {keys} {dir} {strict} --offline"
```

This package and the Python twin both pass all 25. A case passes only on the right exit code *and* the right verdict word;
a verifier that crashes or cannot be started scores 0, not a pass (runner exit 2). With this package installed the same runner is
`cdr-conformance`. Details: [fixtures/cdr/conformance/README.md](fixtures/cdr/conformance/README.md).

### Python

The same record and Croissant checks, with the same verdicts and exit codes, are on PyPI:

```bash
pip install certifieddata-verify
cdr-verify dataset.cdr.json --dir ./data
```

Source: [certifieddata-public/python/certifieddata-verify](https://github.com/certifieddata/certifieddata-public/tree/main/python/certifieddata-verify).

### pre-commit

```yaml
repos:
  - repo: https://github.com/certifieddata/verify
    rev: v0.2.0
    hooks:
      - id: cdr-verify             # records and the data files beside them
      # - id: cdr-verify-record-only  # signature and manifest only
```

### Library

```ts
import { loadKeys, verifyCdr, verifyCroissant, verifyManifest } from "@certifieddata/verify";

const keys = await loadKeys();                       // CertifiedData's published keys
const result = await verifyCdr(record, keys, { dir: "./data" });
console.log(result.verdict, result.assurance_level);
```

`verifyManifest`, `verifyManifestFile`, `verifyBundleDirectory` and `verifyBundleZip`
(previously in a second copy of this package inside `certifieddata-public`) now live
here, and use the same RFC 8785 canonicalization production signs with.

## Install

```bash
npm install -g @certifieddata/verify
cd-verify <certificate-id> --dataset path/to/data.csv
```

> **On Windows use `cd-verify`, not `verify`.** `verify` is a built-in cmd.exe
> command and shadows the bin, which fails silently with exit 1. The
> `cd-verify` and `certifieddata-verify` aliases work everywhere.

## What this verifies

- **The signature.** An Ed25519 signature over the RFC 8785 JCS canonicalization of the certificate payload. We re-canonicalize, re-verify, and refuse to claim a cert is valid unless the signature checks out.
- **The signer.** The certificate's signing key must appear in the issuer's published [signing-keys document](https://certifieddata.io/.well-known/signing-keys.json) and must not be revoked. That URL is pinned in this package; we deliberately do **not** follow the `public_key_url` inside a certificate, because a document that has not been verified yet must not choose the keys it is verified against.
- **The dataset (optional).** When `--dataset <path>` is supplied, we stream-hash the file and refuse to claim a match unless its SHA-256 is bit-identical to the digest in the certificate.

## Certificate schemas

Both issued schemas are supported, and the CLI picks the right one from the
document itself — you never pass a flag for it.

| | `cert.v1` | `cert.v2` (current) |
|---|---|---|
| Signature location | `cert.signature`, inside the document | detached, beside the payload |
| Canonicalized bytes | certificate **minus** `signature` | the **whole** payload |
| Signer named at | `cert.key_id` | `payload.issuer.signing_key_id` |
| Artifact digest | `cert.dataset_hash` (`sha256:…`) | `payload.artifact_hash` (bare hex) |

A `cert.v2` document is an envelope. Note that the outer `schema_version` names
the envelope, not the certificate, and that `signature` is an **object** rather
than a bare string:

```json
{
  "schema_version": "certifieddata.manifest.v1",
  "payload":   { "schema_version": "cert.v2", "certificate_id": "d6da041f-…", "…": "…" },
  "signature": { "alg": "Ed25519", "key_id": "ed25519-prod-2025-02", "value": "base64…" }
}
```

Because the v2 signature is detached, the payload is canonicalized exactly as
issued — nothing is removed before verification. A bare base64 `signature`
string is also accepted.

### Which endpoint to verify against

Resolving a bare certificate id fetches
`https://api.certifieddata.io/api/certificates/<id>/signed-payload`.

Use that one. `…/api/certificates/<id>` (without the suffix) returns a
`certifieddata.cert.v1`-shaped **display projection** of the same certificate.
It carries the real signature bytes, but the signature covers the v2 payload
rather than the projection, so verifying that document reports `INVALID` —
which reads as tampering when nothing has been tampered with.

> **Note on `hashes.certificate_payload_sha256`.** Some v2 payloads carry a
> self-referential digest field. It is *not* part of the trust decision and this
> verifier ignores it: the Ed25519 signature over the canonicalized payload is
> what establishes integrity. The published value is not reproducible from the
> stored document under JCS, plain `JSON.stringify`, sorted-key stringify, or
> pretty-printed JSON — most likely it was computed over insertion-ordered JSON,
> which Postgres `jsonb` does not preserve. Do not treat a mismatch in that
> field as a verification failure.

## Why audit-friendly

The whole verification routine lives in [`src/verify.ts`](src/verify.ts) — under 100 lines, no clever indirection, no third-party crypto. We use `node:crypto` directly:

```ts
const ok = crypto.verify('ed25519', canonicalBytes, publicKey, signatureBytes);
```

If you can read TypeScript, you can audit our verifier in five minutes.

## Exit codes

| Code | Verdict | Meaning |
|------|---------|---------|
| 0 | `VALID` | Signature verified and key is trusted (and dataset matches if `--dataset` was passed) |
| 1 | `INVALID` / `DATASET_MISMATCH` | Signature does not verify, or a file or dataset hash differs. For dataset records (`*.cdr.json`, Croissant), also a signature from a key listed under `revoked` or `retired` |
| 2 | `UNKNOWN_KEY` | `key_id` is not in the trusted keys document. For hosted certificates and receipts, also a key listed under `revoked` or `retired` |
| 3 | `MALFORMED` | Certificate JSON is missing required fields, has bad base64, etc. |
| 4 | `NETWORK` | Could not reach the API or `.well-known` endpoint and no fresh cache is available |
| 64 | `USAGE` | Bad command-line flags |

## `--json` schema

```json
{
  "verdict": "VALID | INVALID | UNKNOWN_KEY | DATASET_MISMATCH | MALFORMED",
  "certification_id": "ce_...",
  "key_id": "ck_...",
  "issuer": "CertifiedData.io",
  "algorithm": "CTGAN",
  "signed_at": "2026-03-18T20:31:45Z",
  "dataset_hash_expected": "sha256:...",
  "dataset_hash_actual": "sha256:... | null",
  "checks": {
    "signature": "pass | fail | skipped",
    "key_trust": "pass | fail | skipped",
    "dataset_match": "pass | fail | skipped"
  },
  "reason": "human-readable explanation"
}
```

## Use in CI

```yaml
- name: Verify training-data certificate
  run: |
    npm install -g @certifieddata/verify
    certifieddata-verify "${{ env.TRAINING_CERT_ID }}" --dataset data/training.csv --json \
      | tee verify-result.json
- uses: actions/upload-artifact@v4
  with: { name: cert-verification, path: verify-result.json }
```

The non-zero exit codes fail the job automatically — a CI run will not pass if your training data has drifted from the cert.

## Offline / air-gapped audit

```bash
# Pre-stage a copy of the issuer's keys document, then verify with no network.
curl -O https://certifieddata.io/.well-known/signing-keys.json
certifieddata-verify ./received-cert.json --keys ./signing-keys.json --offline
```

`--offline` refuses to make any network call. Combined with `--keys`, it produces a fully reproducible audit you can replay months later.

## Verifying payment receipts

Receipts are a different artifact from certificates, with a different trust root
(`/.well-known/certifieddata-public-key.pem` rather than the keys document).

```bash
npx --package @certifieddata/verify cd-verify 2492a060-8fbc-40ae-beab-7258aefb0608 --type receipt
```

That id is a real production receipt for a live 99-cent settlement, so the
command above works as written rather than needing a placeholder substituted.

The canonicalization, the exact bytes that are signed, and the test vectors are
specified normatively in **[RECEIPT-VERIFICATION.md](./RECEIPT-VERIFICATION.md)**.
It is RFC 8785 (JCS) — not `json-stable-stringify`; the two produce different
bytes for the same document. `fixtures/valid-receipt.json` is a real production
receipt and `src/receipt-vectors.test.ts` pins its digest, so an outside
implementation can check itself against a known-good value.

The server's `signatureValid` boolean is never used to decide the verdict. It is
CertifiedData's opinion about CertifiedData's own signature.

## How CertifiedData certificates work

CertifiedData.io currently issues `cert.v2` documents (`cert.v1` is still
supported here and still verifies). Both bind together:

1. An **artifact hash** — `sha256(file_bytes)` for binary data (CSV, Parquet, ZIP) or `sha256(JCS(payload))` for structured data.
2. **Provenance** — the issuing engine, a record count, the issuance timestamp, and an opaque certificate id.
3. A **signer** — a `signing_key_id`, with the public key fetched from the issuer's pinned `.well-known` signing-keys document.

In `cert.v1` the signature is computed over the JCS canonicalization of the
certificate **with the `signature` field omitted**. In `cert.v2` the signature is
detached and travels beside the payload, so the **whole** payload is
canonicalized with nothing stripped. Either way, nothing signs the field that
holds its own signature.

We use Ed25519 because it is fast, deterministic, has small keys (32 bytes) and small signatures (64 bytes), and is built into Node's `crypto` module. We never sign the field that contains the signature, and we never claim a verdict beyond what the cert actually says — for example, we will not call a CTGAN cert "differentially private" unless the metadata explicitly carries a non-null `epsilon` and the algorithm is `DP-CTGAN`.

## Reporting vulnerabilities

See [SECURITY.md](SECURITY.md). Please do not open a public issue for cryptographic findings — use GitHub's private "Report a vulnerability" button or the [contact form](https://certifieddata.io/contact), and we will respond within 48 hours.

## Related projects

- [`@certifieddata/pii-scan`](https://github.com/certifieddata/pii-scan) — scan datasets for PII before certifying them
- [`certifieddata/reference-impl`](https://github.com/certifieddata/reference-impl) — a 50-line EU AI Act Article 12 reference application that uses this CLI

## License

MIT — see [LICENSE](LICENSE).
