// Issue (sign) a Certified Dataset Record. Command line: cdr-issue-cli.ts.
// cdr-issue: make a Certified Dataset Record for a folder, signed with your own Ed25519 key.
//
//   cdr-issue keygen mykey                  writes mykey.key.pem and mykey.keys.json
//   cdr-issue sign ./data --key mykey.key.pem --key-id mykey-2026 --issuer "My Lab" \
//             --keys-url https://example.org/keys.json --name my-dataset
//
// Nothing here talks to a server. The record is only as trustworthy as the key you sign it with,
// and a verifier only trusts a key it has chosen to trust (see SECURITY.md).
import { createPrivateKey, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import { canonicalize } from "./canonicalize.js";
import {
  CDR_ENVELOPE_VERSION, CDR_PAYLOAD_VERSION, computeManifestSha256, sha256HexBytes, validateCdrPayload,
  type AssuranceLevel, type CdrEnvelope, type CdrFile, type CdrPayload,
} from "./cdr.js";

export interface IssueInput {
  /** Files to cover: path relative to the dataset folder, using "/" separators. */
  files: { path: string; bytes: Uint8Array; media_type?: string }[];
  privateKeyPem: string;
  keyId: string;
  issuer: { name: string; keys_url: string };
  dataset: { name: string; version: string; description?: string };
  assurance_level?: AssuranceLevel;
  issued_at?: string;
  record_id?: string;
  attests?: string[];
  does_not_attest?: string[];
}

export const DEFAULT_ATTESTS = [
  "The files listed here had these exact SHA-256 hashes when this record was signed.",
];
export const DEFAULT_DOES_NOT_ATTEST = [
  "That the data is accurate, representative or fit for any purpose.",
  "That the data is free of bias.",
  "That anyone complies with any law or standard because of this record.",
];

const MEDIA: Record<string, string> = { csv: "text/csv", json: "application/json", jsonl: "application/jsonl", txt: "text/plain", md: "text/markdown", parquet: "application/vnd.apache.parquet", tsv: "text/tab-separated-values" };

/** Build and sign a record. Throws if the result would not pass the spec's own structural checks. */
export function issueCdr(input: IssueInput): CdrEnvelope {
  if (input.files.length === 0) throw new Error("no files to certify");
  const files: CdrFile[] = input.files
    .map((f) => {
      const ext = f.path.split(".").pop()?.toLowerCase() ?? "";
      const media_type = f.media_type ?? MEDIA[ext];
      const out: CdrFile = { path: f.path, sha256: sha256HexBytes(f.bytes), size_bytes: f.bytes.length };
      if (media_type) out.media_type = media_type;
      return out;
    })
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const payload: CdrPayload = {
    schema_version: CDR_PAYLOAD_VERSION,
    record_id: input.record_id ?? randomUUID(),
    issued_at: input.issued_at ?? new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    issuer: input.issuer,
    assurance_level: input.assurance_level ?? "fingerprinted",
    dataset: input.dataset,
    files,
    manifest_sha256: computeManifestSha256(files),
    attests: input.attests ?? DEFAULT_ATTESTS,
    does_not_attest: input.does_not_attest ?? DEFAULT_DOES_NOT_ATTEST,
  };
  const problems = validateCdrPayload(payload);
  if (problems.length) throw new Error("record would not be valid: " + problems.join("; "));
  const key = createPrivateKey(input.privateKeyPem);
  if (key.asymmetricKeyType !== "ed25519") throw new Error("the key must be an Ed25519 private key");
  const value = sign(null, Buffer.from(canonicalize(payload), "utf8"), key).toString("base64url");
  return { schema_version: CDR_ENVELOPE_VERSION, payload, signatures: [{ alg: "Ed25519", key_id: input.keyId, value }] };
}

/** A new Ed25519 key pair: the private key (PKCS#8 PEM) and a public signing-keys.v1 document. */
export function newKeyPair(keyId: string, issuerName: string) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    keysDoc: {
      schema: "signing-keys.v1",
      issuer: issuerName,
      keys: [{ key_id: keyId, algorithm: "Ed25519", public_key_pem: publicKey.export({ type: "spki", format: "pem" }).toString() }],
      retired: [] as string[],
      revoked: [] as string[],
    },
  };
}
