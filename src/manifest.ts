// Manifest envelope verification (GET /api/cert/:id/manifest).
//
// This used to live in a second package of the same name inside
// certifieddata/certifieddata-public. That copy canonicalized with
// json-stable-stringify. Production signs RFC 8785 (JCS) bytes, so this
// version uses the same hand-written JCS as the rest of this package. For
// the payloads CertifiedData issues the two agree, but JCS is the rule, and
// the spec now says so. Checked against the live envelope for certificate
// d6da041f-a70c-4945-93b7-dff1e42a00d0 on Dec 9, 2026.

import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { canonicalizeToBytes } from "./canonicalize.js";

export interface CertifiedDataSignature {
  alg: "Ed25519" | "HMAC-SHA256" | string;
  key_id: string | null;
  /** base64 or base64url signature bytes. Both are accepted. */
  value: string | null;
}

export interface CertifiedDataCertPayload {
  schema_version: string;
  certificate_id?: string;
  certificate_type?: string;
  issued_at?: string;
  issuer?: { name?: string; environment?: string; signing_key_id?: string; signature_alg?: string };
  subject?: Record<string, unknown>;
  hashes?: {
    certificate_payload_sha256?: string;
    datasets?: Record<string, { sha256: string; size_bytes?: number; row_count?: number }>;
  };
  [key: string]: unknown;
}

export interface CertifiedDataManifestEnvelope {
  schema_version: "certifieddata.manifest.v1" | "sdaas.manifest.v1";
  payload: CertifiedDataCertPayload;
  signature: CertifiedDataSignature;
}

export type ManifestVerifyResult =
  | { verified: true; alg: string; key_id: string | null }
  | { verified: false; alg?: string; key_id?: string | null; reason: string };

/** Older name kept so code written against the certifieddata-public copy keeps compiling. */
export type SdaasManifestEnvelope = CertifiedDataManifestEnvelope;

/** RFC 8785 canonical bytes of a payload: exactly what was signed. */
export function canonicalPayloadBytes(payload: unknown): Buffer {
  return Buffer.from(canonicalizeToBytes(payload));
}

export function normalizePem(pem: string): string {
  return pem
    .replace(/\\n/g, "\n")
    .replace(/\r\n/g, "\n")
    .replace(/(-----BEGIN [A-Z ]+-----)\s+/g, "$1\n")
    .replace(/\s+(-----END [A-Z ]+-----)/g, "\n$1")
    .trim();
}

/** Decode base64 or base64url. Node accepts both alphabets; padding is optional. */
export function decodeSignature(value: string): Buffer {
  return Buffer.from(value.trim(), "base64");
}

export function verifyEd25519(payloadBytes: Uint8Array, signature: string, publicKeyPem: string): boolean {
  const key = createPublicKey(normalizePem(publicKeyPem));
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error(`expected an Ed25519 public key, got ${key.asymmetricKeyType}`);
  }
  return cryptoVerify(null, payloadBytes, key, decodeSignature(signature));
}

function shapeError(envelope: unknown): ManifestVerifyResult | null {
  if (!envelope || typeof envelope !== "object") return { verified: false, reason: "Input is not an object" };
  const e = envelope as Record<string, unknown>;
  const sv = e.schema_version;
  if (sv !== "certifieddata.manifest.v1" && sv !== "sdaas.manifest.v1") {
    return { verified: false, reason: `Unknown schema_version: ${String(sv)}` };
  }
  if (!e.payload || typeof e.payload !== "object") return { verified: false, reason: "Missing or invalid payload" };
  if (!e.signature || typeof e.signature !== "object") return { verified: false, reason: "Missing signature object" };
  const sig = e.signature as Record<string, unknown>;
  if (typeof sig.alg !== "string") return { verified: false, reason: "Missing signature.alg" };
  if (sig.value === null || sig.value === undefined) {
    return { verified: false, alg: sig.alg, key_id: (sig.key_id as string | null) ?? null, reason: "signature.value is null" };
  }
  if (sig.alg !== "Ed25519") {
    return {
      verified: false,
      alg: sig.alg,
      key_id: (sig.key_id as string | null) ?? null,
      reason: `Unsupported signature algorithm: ${sig.alg}. Only Ed25519 is independently verifiable.`,
    };
  }
  return null;
}

/**
 * Verify a manifest envelope against a PEM public key. Fully offline.
 * The caller chooses the key (normally from /.well-known/signing-keys.json by key_id).
 */
export async function verifyManifest(
  envelope: unknown,
  publicKeyPem: string,
  expectedKeyId?: string,
): Promise<ManifestVerifyResult> {
  const err = shapeError(envelope);
  if (err) return err;
  const e = envelope as CertifiedDataManifestEnvelope;
  const { alg, key_id } = e.signature;
  if (expectedKeyId && key_id !== expectedKeyId) {
    return { verified: false, alg, key_id, reason: `key_id mismatch: expected "${expectedKeyId}", got "${key_id}"` };
  }
  try {
    const ok = verifyEd25519(canonicalPayloadBytes(e.payload), String(e.signature.value), publicKeyPem);
    return ok ? { verified: true, alg, key_id } : { verified: false, alg, key_id, reason: "Signature verification failed" };
  } catch (error) {
    return { verified: false, alg, key_id, reason: (error as Error).message };
  }
}
