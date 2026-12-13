# Issue and verify your own dataset records, with no CertifiedData servers

The Certified Dataset Record (CDR v1) format is open. You don't need a CertifiedData account, key or
server to issue one, and the person checking it doesn't either. This walk-through has two people:

- **the issuer**, who has a folder of data and wants to sign it with their own key, and
- **the buyer**, who receives the folder and wants to check it hasn't changed, offline.

Everything below runs locally. The test suite runs these exact steps with the network switched off
(`src/cdr-conformance.test.ts`).

## 1. Issuer: make a key and sign the folder

```bash
npm i -g @certifieddata/verify        # or prefix each command with: npx -p @certifieddata/verify

cdr-issue keygen acme-2026 --issuer "Acme Data Lab"
#   acme-2026.key.pem    private. Keep it safe; never send it to anyone.
#   acme-2026.keys.json  public. Publish it, or hand it to the buyer.

cdr-issue sign ./my-dataset --key acme-2026.key.pem --name acme-prices \
  --keys-url https://acme.example/cdr/keys.json
#   writes ./my-dataset/acme-prices.cdr.json
```

Use `--assurance generated` if your own pipeline produced the files, or `attested` if you are also making
claims about them. The default, `fingerprinted`, only says you saw these exact bytes. Every record also lists
what it does **not** prove: accuracy, freedom from bias, legal compliance.

## 2. Hand over three things

1. the data folder,
2. the record (`acme-prices.cdr.json`), and
3. your public keys file (`acme-2026.keys.json`), through a channel the buyer already trusts: your own
   website at the `--keys-url` address, a signed release, or a pinned copy in their repo.

The third one is where trust comes from. A record only says "whoever holds this key signed these bytes".

## 3. Buyer: verify offline

```bash
cdr-verify my-dataset/acme-prices.cdr.json --keys acme-2026.keys.json --offline
```

Or in Python, with the independent twin:

```bash
pip install certifieddata-verify
cdr-verify my-dataset/acme-prices.cdr.json --keys acme-2026.keys.json --offline
```

| Result | Exit | Meaning |
|---|---|---|
| VALID | 0 | signed by a key in the file you trusted, and every listed file matches |
| DATASET_MISMATCH | 1 | the record is fine but a file changed or is missing |
| INVALID | 1 | the record was edited after signing, or the key was revoked or retired |
| UNKNOWN_KEY | 2 | no signature from a key in the keys file you passed |
| MALFORMED | 3 | not a readable CDR v1 record |

Change one byte of a data file and you get DATASET_MISMATCH. Check Acme's record against somebody else's keys file
and you get UNKNOWN_KEY, never VALID.

## 4. Rotating or retiring a key

Add the new key to `keys.json` next to the old one and sign new records with it; old records keep verifying.
To stop trusting a key, move its id into `revoked` (or `retired`), and records signed by it come back INVALID.
The conformance suite has cases for all three.

## Writing your own verifier or issuer

Run the [conformance suite](fixtures/cdr/conformance/) against it. It is 25 cases with expected exit codes and verdict
words, and needs only your command line. A verifier that crashes or cannot start scores 0, never a pass:

```bash
node fixtures/cdr/conformance/run.mjs --cmd "your-verifier {record} --keys {keys} {dir} {strict}"
```

The spec is at https://certifieddata.io/spec/cdr/v1 and the JSON Schema at
https://certifieddata.io/spec/cdr/v1/schema.json. Questions, gaps and disagreements are welcome as issues:
https://github.com/certifieddata/verify/issues.
