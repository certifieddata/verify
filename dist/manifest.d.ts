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
    issuer?: {
        name?: string;
        environment?: string;
        signing_key_id?: string;
        signature_alg?: string;
    };
    subject?: Record<string, unknown>;
    hashes?: {
        certificate_payload_sha256?: string;
        datasets?: Record<string, {
            sha256: string;
            size_bytes?: number;
            row_count?: number;
        }>;
    };
    [key: string]: unknown;
}
export interface CertifiedDataManifestEnvelope {
    schema_version: "certifieddata.manifest.v1" | "sdaas.manifest.v1";
    payload: CertifiedDataCertPayload;
    signature: CertifiedDataSignature;
}
export type ManifestVerifyResult = {
    verified: true;
    alg: string;
    key_id: string | null;
} | {
    verified: false;
    alg?: string;
    key_id?: string | null;
    reason: string;
};
/** Older name kept so code written against the certifieddata-public copy keeps compiling. */
export type SdaasManifestEnvelope = CertifiedDataManifestEnvelope;
/** RFC 8785 canonical bytes of a payload: exactly what was signed. */
export declare function canonicalPayloadBytes(payload: unknown): Buffer;
export declare function normalizePem(pem: string): string;
/** Decode base64 or base64url. Node accepts both alphabets; padding is optional. */
export declare function decodeSignature(value: string): Buffer;
export declare function verifyEd25519(payloadBytes: Uint8Array, signature: string, publicKeyPem: string): boolean;
/**
 * Verify a manifest envelope against a PEM public key. Fully offline.
 * The caller chooses the key (normally from /.well-known/signing-keys.json by key_id).
 */
export declare function verifyManifest(envelope: unknown, publicKeyPem: string, expectedKeyId?: string): Promise<ManifestVerifyResult>;
//# sourceMappingURL=manifest.d.ts.map