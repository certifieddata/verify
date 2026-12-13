# CDR v1 conformance suite

25 cases that any Certified Dataset Record verifier should agree on: 6 that must pass and 19 that must not.
Every key here is a test key derived from a published seed in `generate.mjs`; none of them is in a
production keys document, and "Example Independent Lab" is made up.

Run it against any verifier's command line, in any language:

```bash
# the npm verifier (npm i -g @certifieddata/verify)
node run.mjs --cmd "cdr-verify {record} --keys {keys} {dir} {strict} --offline"
# the Python twin (pip install certifieddata-verify) installs a console script with the same name
node run.mjs --cmd "cdr-verify {record} --keys {keys} {dir} {strict} --offline"
# yours
node run.mjs -- /path/to/your-verifier {record} --keys {keys} {dir} {strict}
```

With the npm package installed, `cdr-conformance` is the same runner: `cdr-conformance --cmd "your-verifier {record} --keys {keys} {dir} {strict}"`.
The Python twin has no `python -m` entry point; use its `cdr-verify` command.

`{dir}` becomes `--dir <folder>` (or `--record-only` when a case has no folder) and `{strict}` becomes
`--strict` when a case asks for it. Rename those flags with `--dir-flag`, `--record-only-flag` and
`--strict-flag`. Add `--json` for a machine-readable report or `--only id,id` to run a few cases.

## What a verifier has to do

A case passes only when the verifier does both of these:

1. **Exit with the expected code:** 0 VALID, 1 INVALID or DATASET_MISMATCH, 2 UNKNOWN_KEY, 3 MALFORMED.
2. **Say the verdict:** print exactly one of the words `VALID`, `INVALID`, `DATASET_MISMATCH`, `UNKNOWN_KEY`,
   `MALFORMED` on stdout or stderr, as a plain line (`✗ INVALID  record ...`) or in `--json` output
   (`"verdict":"INVALID"`). Both of our verifiers already do. The word must be the expected one, and no other
   verdict word may appear in the same run (INVALID and DATASET_MISMATCH share exit code 1, so the word is what tells them apart).

A crash is not a rejection. These are counted as **runtime failures**, never as a pass, whatever exit code they leave:

- the command cannot be started (not found, not executable, exit 126 or 127), is killed by a signal, or runs past `--timeout`
- an uncaught exception or stack trace on stderr: a Python `Traceback` or `ModuleNotFoundError`, a Node `Cannot find module`
  or `at file:line:col` trace, a panic, and similar

Python and Node both exit 1 on an uncaught exception, which looks exactly like INVALID. That is why an earlier version of this
runner scored a command that did not exist (`python3 -m some_module_that_is_not_installed`) at 11/25. It now scores it 0/25.

The runner exits 0 when every case passes, 1 when a verifier answered but some cases failed, 2 when it crashed or could not run
(with a RUNTIME FAILURE message on stderr, separate from the case list), and 64 on a usage error.
`--exit-code-only` skips the verdict-word check for a verifier that cannot print one; crash detection stays on.

| Case | Expected | What it checks |
|---|---|---|
| valid | VALID | signature, manifest and every listed file match |
| valid-record-only | VALID | record checked without the files |
| valid-unlisted-file | VALID | an extra file is reported but does not fail a normal check |
| croissant | VALID | a Croissant 1.1 file carrying the record |
| independent-issuer | VALID | an unrelated issuer signs the same files with its own key |
| key-rotation | VALID | signed by a newer key; the keys file lists old and new |
| independent-issuer-not-trusted | UNKNOWN_KEY | a good signature from a key you did not choose to trust |
| rotated-key-not-published | UNKNOWN_KEY | signed by a key the keys file does not list yet |
| reviewed-one-signature | UNKNOWN_KEY | a reviewed record needs a second, reviewer signature |
| tampered-record | INVALID | one claim edited after signing |
| substituted-signer | INVALID | a different key signs while claiming the trusted key id |
| non-canonical-signature | INVALID | signed over JSON.stringify bytes, not RFC 8785 |
| wrong-algorithm | INVALID | a signature labelled with something other than Ed25519 |
| manifest-mismatch | INVALID | manifest_sha256 does not match the files list |
| revoked-key | INVALID | the signing key is listed under revoked[] |
| retired-key | INVALID | the signing key is listed under retired[] |
| croissant-hash-mismatch | INVALID | a Croissant FileObject hash disagrees with the record |
| tampered-data | DATASET_MISMATCH | one data file changed by one row |
| missing-file | DATASET_MISMATCH | a listed file is missing |
| unlisted-file-strict | DATASET_MISMATCH | with --strict, an unlisted file fails |
| unsorted-files | MALFORMED | files not sorted by path |
| no-signatures | MALFORMED | empty signatures list |
| wrong-schema-version | MALFORMED | not certifieddata.cdr.v1 |
| missing-does-not-attest | MALFORMED | the required does_not_attest list is missing |
| unsafe-path | MALFORMED | a file path that climbs out of the dataset folder |

`manifest.json` lists the same cases with file paths, so you can also load it from your own test runner.

Both verifiers we maintain pass all 25: `@certifieddata/verify` on npm and `certifieddata-verify` on PyPI.
If you write another one, we'd love to hear how it goes, including where the spec was unclear. Open an issue at
https://github.com/certifieddata/verify/issues.

Regenerate with `npm run vectors` in https://github.com/certifieddata/verify. Ed25519 signatures are
deterministic, so the output is byte-for-byte reproducible.
