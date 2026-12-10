import type { KeyDoc } from "./types.js";
export declare const CDR_PAYLOAD_VERSION = "certifieddata.cdr.v1";
export declare const CDR_ENVELOPE_VERSION = "certifieddata.cdr.envelope.v1";
export declare const ASSURANCE_LEVELS: readonly ["fingerprinted", "attested", "generated", "reviewed"];
export type AssuranceLevel = (typeof ASSURANCE_LEVELS)[number];
export interface CdrFile {
    path: string;
    sha256: string;
    size_bytes: number;
    rows?: number;
    media_type?: string;
}
export interface CdrPayload {
    schema_version: typeof CDR_PAYLOAD_VERSION;
    record_id: string;
    issued_at: string;
    issuer: {
        name: string;
        keys_url: string;
        status_url?: string;
    };
    assurance_level: AssuranceLevel;
    dataset: {
        name: string;
        version: string;
        [k: string]: unknown;
    };
    files: CdrFile[];
    manifest_sha256: string;
    attests: string[];
    does_not_attest: string[];
    [k: string]: unknown;
}
export interface CdrSignature {
    alg: string;
    key_id: string;
    value: string;
}
export interface CdrEnvelope {
    schema_version: typeof CDR_ENVELOPE_VERSION;
    payload: CdrPayload;
    signatures: CdrSignature[];
}
export type CdrVerdict = "VALID" | "INVALID" | "UNKNOWN_KEY" | "DATASET_MISMATCH" | "MALFORMED";
export interface CdrCheck {
    name: string;
    result: "pass" | "fail" | "skipped";
    detail?: string;
}
export interface CdrVerifyResult {
    verdict: CdrVerdict;
    record_id: string | null;
    assurance_level: AssuranceLevel | null;
    issuer: string | null;
    issued_at: string | null;
    dataset: string | null;
    manifest_sha256: string | null;
    valid_signers: string[];
    checks: CdrCheck[];
    reason: string;
    /** Files in --dir that the record does not list (dotfiles and *.cdr.json are ignored). */
    unlisted_files?: string[];
    /** Where the keys that were trusted came from (set by the command line tools). */
    trusted_keys?: string;
}
export declare function sha256HexBytes(bytes: Uint8Array): string;
/** SHA-256 of the RFC 8785 canonical bytes of the files array: the dataset version's identity. */
export declare function computeManifestSha256(files: CdrFile[]): string;
/** True for a CDR envelope, or a bare CDR payload. */
export declare function isCdr(doc: unknown): boolean;
/** Accepts `signatures: [...]` or a single `signature: {...}` (the existing manifest envelope shape). */
export declare function toCdrEnvelope(doc: unknown): CdrEnvelope;
/**
 * Structural checks from the spec (sections 3, 4, 10, 11). Returns a list of
 * problems; empty means the payload is well formed. Kept dependency-free on
 * purpose: the JSON Schema at /spec/cdr/v1/schema.json says the same thing.
 */
export declare function validateCdrPayload(p: unknown): string[];
export interface VerifyCdrOptions {
    /** Folder the record's file paths are relative to. When omitted, file contents are not checked. */
    dir?: string;
    /** Extra keys documents (for example a reviewer's), checked after the main one. */
    extraKeys?: KeyDoc[];
    /** Fail (DATASET_MISMATCH) when the folder holds files the record does not list. */
    strict?: boolean;
    /** Absolute paths inside dir to leave out of the unlisted-files check (for example the Croissant file itself). */
    ignore?: string[];
}
/**
 * Verify a CDR envelope. Steps follow spec section 8:
 * schema, file rules, manifest hash, signatures, file hashes.
 */
export declare function verifyCdr(doc: unknown, keys: KeyDoc, opts?: VerifyCdrOptions): Promise<CdrVerifyResult>;
/** Wording for a key that is no longer trusted. Retired keys fail like revoked ones in this verifier. */
export declare function revokedDetail(key: {
    revoked_at?: string | null;
    revoked_via?: "revoked" | "retired";
}): string;
//# sourceMappingURL=cdr.d.ts.map