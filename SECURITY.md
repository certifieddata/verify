# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub (Security tab → "Report a vulnerability") or the contact form at https://certifieddata.io/contact (choose "Security").

- Please do not open a public GitHub issue for cryptographic findings until a fix is released.
- We aim to acknowledge reports within **48 hours**, ship a fix or workaround within **7 days** for high-severity findings, and request a CVE for any cryptographic finding.
- We will credit you in the release notes unless you ask us not to.

## Test vectors

The CDR v1 test vectors (a valid record, tampered copies and the keys file for a published test key) are at https://certifieddata.io/spec/cdr/v1/vectors/README.txt and in this repo under [`fixtures/cdr/`](https://github.com/certifieddata/verify/tree/main/fixtures/cdr). An independent implementation should give the same verdict on each.

## Scope

In scope:

- Bypass of signature verification in `verifyCertificate`, `verifyCdr` or `verifyCroissant` (a false `VALID` verdict on a certificate, record or Croissant file that should not verify).
- A changed data file, or a changed signed field, that still reports `VALID`.
- A mismatch between the bytes we canonicalize (RFC 8785) and the bytes another implementation canonicalizes.
- Incorrect handling of revoked keys, malformed payloads, or non-canonical JSON that produces an exploitable mismatch between signed and verified bytes.
- Any path where the CLI returns exit code 0 for a certificate that does not actually verify.
- Cache poisoning of `~/.certifieddata/keys.json` that could elevate an untrusted key to "trusted".

Out of scope:

- Issues in upstream Node.js `node:crypto` — please report those to the Node.js project.
- DoS on a single host (e.g. very large fixtures making `sha256File` slow).
- Anything depending on a compromised local environment that already has write access to your home directory.

## What a passing check means, and what it does not

A `VALID` verdict means three things and no more: the record was not edited after it was signed, the signature came from a key you chose to trust, and (when you pass `--dir`) the files in that folder have the hashes the record lists.

It does not mean:

- **The data is good.** Accuracy, fairness, representativeness and legality are outside what a record can say. Every record carries a `does_not_attest` list for this reason.
- **The issuer is honest or competent.** A record from someone you do not trust is a signed statement from someone you do not trust.
- **The signing time is independent evidence.** `issued_at` is written by the issuer. There is no third-party timestamp in CDR v1, so a record cannot prove it existed before a given date. A key that is later revoked is the main defence, see below.
- **Everything in a Croissant file is covered.** Only the signed record, the `cdr:` summary fields and the hash and size of each bound `FileObject` are checked. Descriptions, licences, record sets and `contentUrl` values are not signed.
- **The folder holds only the listed files.** Files in the folder that the record does not list are named in a note but do not fail the check, unless you pass `--strict`. Without it the check is "every listed file matches", not "nothing else is there".

## Trusting keys

The verifier never trusts a key because a record names it. You decide which keys document to trust:

- Without `--keys` the verifier uses CertifiedData's published keys (`https://certifieddata.io/.well-known/signing-keys.json`, cached in `~/.certifieddata/keys.json` for 24 hours). Records from any other issuer need that issuer's keys document passed with `--keys`, taken from a source you trust. The record's own `issuer.keys_url` tells you where to look. It is a pointer, not a trust decision.
- A keys document lists `keys`, plus `retired` and `revoked` key ids. **Today the reference verifier treats a key listed under either `retired` or `revoked` as no longer trusted (a dataset record signed by one is `INVALID`, exit 1; the message says which list it was in), and any record signed with it fails.** A record cannot prove when it was signed (see above), so the verifier does not try to guess which older records are safe.
- Rotating a key therefore means: publish the new key in `keys` and sign new records with it, and leave the old key in `keys` for as long as the records it signed should keep verifying. Move a key to `retired` or `revoked` only when you want its records to stop verifying.
- If a private key leaks, add its id to `revoked`. Every record signed with it fails, honest older ones included, so re-issue those under a new key. Verifiers using a cached keys file see the change after the cache expires (24 hours, or `--no-cache` for a fresh copy).
- Letting a retired key keep verifying records issued before its retirement date is an open question for a later version. It would rest on the issuer's own `issued_at`.
- You can make this stricter by pinning: save a keys document you reviewed and always pass it with `--keys`.

You can run your own issuer. `cdr-issue keygen` makes a key pair and `cdr-issue sign` makes a record. Every passing check prints which keys file it trusted, because that file is the whole basis of trust. Nobody needs CertifiedData's permission or servers for that.

## Known limits of this project

- One signature scheme (Ed25519). No post-quantum scheme yet.
- No transparency log or third-party timestamp for CDR v1 records.
- Duplicate object keys in a record are resolved the way `JSON.parse` does it (the last one wins). Other parsers may differ, so a record is only meaningful once it has passed the schema checks here.
- Reading very large files is not tuned. Memory and time grow with file size.

## Supported versions

Until 1.0.0, we support the latest minor release on the `0.x` line. After 1.0.0, we will support the two most recent minor versions.

This package follows [semantic versioning](https://semver.org/). Any breaking change to the verification path, the `cert.v1` shape or the CDR v1 shape is a major version bump.
