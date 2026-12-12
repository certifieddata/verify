# CDR v1 test vectors

Everything here is made up, and the signing key is a **test key** derived from a
published seed (see `generate.mjs`). It is not in any production keys document.

| File | Expected result |
|---|---|
| `valid.cdr.json` + `data/` | VALID |
| `valid.cdr.json` + `tampered-data/` | DATASET_MISMATCH |
| `tampered-record.cdr.json` | INVALID (payload edited after signing) |
| `unsorted-files.cdr.json` | MALFORMED (files not sorted by path) |
| `data/croissant.json` + `data/` | VALID (Croissant 1.1 file carrying the record; passes `mlcroissant validate`) |
| `croissant-hash-mismatch.json` | INVALID (a FileObject sha256 disagrees with the signed record) |
| `canonical-payload.txt` | the exact RFC 8785 bytes that were signed |
| `keys.json` | the test key, in the published signing-keys.v1 format |

The full conformance suite (25 positive and negative cases, plus a runner for any verifier) is in
[`conformance/`](conformance/).

Regenerate with `npm run vectors`. Ed25519 signatures are deterministic, so the
output is byte-for-byte reproducible.
