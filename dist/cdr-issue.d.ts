import { type AssuranceLevel, type CdrEnvelope } from "./cdr.js";
export interface IssueInput {
    /** Files to cover: path relative to the dataset folder, using "/" separators. */
    files: {
        path: string;
        bytes: Uint8Array;
        media_type?: string;
    }[];
    privateKeyPem: string;
    keyId: string;
    issuer: {
        name: string;
        keys_url: string;
    };
    dataset: {
        name: string;
        version: string;
        description?: string;
    };
    assurance_level?: AssuranceLevel;
    issued_at?: string;
    record_id?: string;
    attests?: string[];
    does_not_attest?: string[];
}
export declare const DEFAULT_ATTESTS: string[];
export declare const DEFAULT_DOES_NOT_ATTEST: string[];
/** Build and sign a record. Throws if the result would not pass the spec's own structural checks. */
export declare function issueCdr(input: IssueInput): CdrEnvelope;
/** A new Ed25519 key pair: the private key (PKCS#8 PEM) and a public signing-keys.v1 document. */
export declare function newKeyPair(keyId: string, issuerName: string): {
    privateKeyPem: string;
    keysDoc: {
        schema: string;
        issuer: string;
        keys: {
            key_id: string;
            algorithm: string;
            public_key_pem: string;
        }[];
        retired: string[];
        revoked: string[];
    };
};
//# sourceMappingURL=cdr-issue.d.ts.map