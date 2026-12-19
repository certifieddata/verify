# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.5] - 2026-12-19

### Security
- Signing-key product scope is now enforced (already in `src/`, unreleased until now). A registry key whose id starts with
  `cdm-evidence-` (case-insensitive) is restricted to the CDM products (`portable_evidence`, `cdm_receipts`,
  `cdm_dataset_records`); an explicit `products` list cannot widen it. Any other key may sign the products in its `products`
  list, or `certificates`, `decisions` and `datasets` when it lists none.
- Certificates (`cert.v2` and v1) fail with UNKNOWN_KEY unless the key may sign `certificates`.
- Dataset records (CDR) fail a signature whose key may sign neither `datasets` nor `cdm_dataset_records` ("not scoped for dataset
  records"), and croissant files that carry a record follow the same rule. Revocation is still checked first.
- Payment receipts are refused when the declared signing key is a `cdm-evidence-*` key.
- `isCdmEvidenceKeyId`, `productsForKey` and `keyMaySign` are exported.
- `keys[].products` is carried through when the key document is parsed.

## [0.3.4] - 2026-12-12

### Fixed
- The conformance runner (`run.mjs`) no longer counts a crash as a rejection. It compared only exit codes, and Python and Node both
  exit 1 on an uncaught exception, so `python3 -m a_module_that_is_not_installed` scored 11/25 (every INVALID and DATASET_MISMATCH case).
  A case now passes only on the expected exit code plus the expected verdict word (VALID, INVALID, DATASET_MISMATCH, UNKNOWN_KEY, MALFORMED)
  on stdout or stderr. A command that cannot start, exits 126 or 127, is killed by a signal, times out, or leaves a traceback or stack trace
  on stderr is reported as a runtime failure: it scores nothing, and the runner exits 2 (1 means a verifier answered but some cases failed).
- The runner's usage comment and the docs no longer show `python -m certifieddata_verify.cdr`, which does not exist. The Python twin's
  command is its console script, `cdr-verify`.

### Added
- `cdr-conformance` command and the CDR v1 vectors (`fixtures/cdr/`, without the generators) in the npm package, plus
  `INDEPENDENT-ISSUER.md`, so `npm i -g @certifieddata/verify` is enough to run the suite against another verifier.
- Runner options `--timeout <ms>` (default 60000) and `--exit-code-only` (skip the verdict-word check; crash detection stays on).
- Tests for the runner: missing command, crashing script, traceback after a verdict, exit 127, signal, timeout, wrong verdict word,
  `python3 -m` of a missing module (all 0/25), the real npm verifier and, in CI's python-twin job, the real Python `cdr-verify` (25/25).
- CDR v1 conformance suite in `fixtures/cdr/conformance/`: 25 cases (6 must pass, 19 must not) covering an independent
  issuer, key rotation, revoked and retired keys, a substituted signer, non-RFC 8785 signing, wrong algorithm, manifest
  mismatch, missing and unlisted files, unsafe paths and schema errors. `run.mjs` checks any verifier's command line
  against it; `npm run conformance` runs it against this package. The Python twin (0.3.3) also passes all 25.
- `INDEPENDENT-ISSUER.md`: issue a record with your own key and verify it offline, with no CertifiedData servers. The
  test suite runs those steps with the network disabled.

## [0.3.3] - 2026-12-09

### Fixed
- A key listed under `retired[]` now says so: "key retired (listed in retired[]); this verifier fails records signed by retired keys, like revoked ones", instead of "key revoked".
- The exit-code docs now match the code: a dataset record signed by a revoked or retired key is `INVALID` (exit 1), not `UNKNOWN_KEY`. Hosted certificates and receipts still report `UNKNOWN_KEY` (exit 2) for those keys. Help, README and SECURITY.md say this.
- The npm package now includes `SECURITY.md` (with a pointer to the test vectors) and `CHANGELOG.md`.
- Test suite: the packed-install test no longer rebuilds `dist/` while other tests run it (the cause of the occasional CI flake).

## [0.3.2] - 2026-12-09

### Fixed

- `require('@certifieddata/verify')` works from CommonJS on Node versions with require(esm) (20.19+, 22.12+).
  `exports` now has a `default` condition next to `import`; ESM users see no change.

## [0.3.1] - 2026-12-09

### Changed

- `cd-verify` names files in `--dir` that the record does not list, and the summary now reads "every listed file
  match". New `--strict` flag (also on `cdr-verify`) fails on unlisted files.
- A passing check prints the keys file or URL it trusted and the key id, plus a line on where trust comes from.
- `cdr-issue sign` reads the key id and issuer from the `.keys.json` that `keygen` writes, so `--key-id` and `--issuer`
  are optional. `--keys-url` is optional too (the record then says the keys are not published yet). It warns if
  `--issuer` disagrees with the keys file.
- `cd-verify --help` leads with dataset records, documents every exit code (including `DATASET_MISMATCH`) and each
  assurance level, and moves hosted certificates and receipts to their own section.
- A missing keys file or key cache gives a hint to pass `--keys` instead of a raw `ENOENT`.

## [0.3.0] - 2026-12-09

### Added

- **`cdr-issue`** (`cdr-issue keygen`, `cdr-issue sign`, and `issueCdr()` / `newKeyPair()` in the library): make a
  Certified Dataset Record for a folder with your own Ed25519 key, entirely offline.

### Changed

- `SECURITY.md` now covers records and Croissant files: what a passing check does and does not mean, how keys are
  trusted, rotated and revoked, and the known limits.

## [0.2.0] - 2026-12-09

### Added

- **Certified Dataset Record (CDR) v1.** `verifyCdr()` and `cd-verify <record.cdr.json> --dir <data>`
  check the schema rules, the sorted file list, `manifest_sha256`, every signature against the keys you
  trust, and each file's hash and size. Spec: https://certifieddata.io/spec/cdr/v1
- **Croissant support.** `verifyCroissant()` reads a Croissant 1.1 file carrying `cdr:record`, verifies
  the embedded signed record, and fails if any `FileObject` hash or size disagrees with it.
- **`cdr-verify` bin** for many files at once, plus `.pre-commit-hooks.yaml` (`cdr-verify`,
  `cdr-verify-record-only`).
- **Manifest and bundle verification** (`verifyManifest`, `verifyManifestFile`, `verifyBundleDirectory`,
  `verifyBundleZip`), moved here from the duplicate package in `certifieddata-public`. They now use
  RFC 8785, the canonicalization production signs with; a live production manifest is a test fixture.
- Test vectors with a published test key in `fixtures/cdr/` (`npm run vectors`).

## [0.1.1] - 2026-09-15

### Added

- Verified receipts now report **what the signature binds**, not just that it is
  valid. A receipt that says nothing but `VALID` asks the reader to take the
  substance on trust, which is the opposite of the point of an independent
  verifier. The output now lists the amount, settlement state and time, rail,
  purpose, agent, policy id and policy hash, authorization id, decision record
  id, artifact hash, certificate id, transaction id and payment reference —
  each read from the payload that just passed both the signature and
  payload-hash checks, so nothing is shown as covered by a signature that does
  not cover it.
- `bindings` on `ReceiptVerifyResult`, so library consumers get the same fields
  programmatically rather than re-parsing the payload.

### Fixed

- **The amount was silently dropped on every real receipt.** Production emits
  `amount` as a string (`"99"`); the code tested `typeof p.amount === "number"`
  and so reported no amount at all. Both forms are now accepted, and a
  non-numeric value is dropped rather than coerced into something wrong.

## [0.1.0] - 2026-09-07

### Added

- Initial public release of `@certifieddata/verify`.
- `certifieddata-verify` and `cd-verify` binaries.
- RFC 8785 JCS canonicalizer (`canonicalize.ts`).
- Ed25519 signature verification using `node:crypto` only — zero third-party crypto dependencies.
- `cert.v1` schema support.
- `cert.v2` schema support (`cert-v2.ts`) — the schema production has issued
  since 2026-02. v2 differs from v1 in three ways that matter: the signature is
  detached rather than a field inside the signed document (so the whole payload
  is canonicalized, with nothing stripped), the signer is named at
  `payload.issuer.signing_key_id`, and the artifact digest is bare hex at
  `payload.artifact_hash`. Signed bytes are Ed25519 over JCS of the payload,
  confirmed empirically against the live production certificate committed as
  `fixtures/valid-cert-v2.json`.
- Payment receipt verification against the published Agent Commerce key.
- `--dataset`, `--json`, `--offline`, `--keys`, `--no-cache` flags.
- Trusted-keys document fetched from the issuer's `.well-known` signing-keys
  document, with TTL cache at `~/.certifieddata/keys.json`.
- Six exit codes documented in the README and `--help`.
- 93 tests across canonicalize, verify, cert-v2, receipt, exit-code and CLI suites.

### Fixed

- **The certificate path could not verify any production certificate.** Two
  independent causes, both addressed here:
  - Every issued certificate is `cert.v2`; the verifier implemented only
    `cert.v1` and rejected v2 as `MALFORMED` on a missing `certification_id`
    (v2 names it `certificate_id`).
  - The pinned keys URL was `/.well-known/certifieddata-keys.json`, which
    returns 404 and was never deployed, so verification exited `NETWORK` before
    reaching the signature. It now points at
    `/.well-known/signing-keys.json` — the document the issuer actually
    publishes and that every certificate's own `public_key_url` references.
- Resolving a bare certificate id now fetches `…/signed-payload` rather than
  the plain `…/api/certificates/<id>` projection. The projection carries the
  real signature bytes but the signature covers the v2 payload, not the
  projection, so verifying it reported `INVALID` on untampered certificates.
- The keys-document parser accepts both published dialects
  (`public_key` / `public_key_pem`, per-key `revoked_at` / top-level
  `revoked[]` and `retired[]`, CRLF in PEM bodies) and compares `algorithm`
  case-insensitively. Previously an `algorithm` of `"Ed25519"` — the spelling
  the issuer publishes — yielded `UNKNOWN_KEY`, a security verdict, for a
  difference of one capital letter. A revocation entry that cannot be parsed is
  now an error rather than being skipped, so an unreadable revocation record can
  never be mistaken for a good key.
- Human output no longer prints `0 rows × 0 cols` for `cert.v2`, which has no
  column count.
