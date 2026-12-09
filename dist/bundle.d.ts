import { type ManifestVerifyResult as VerifyResult } from "./manifest.js";
export interface VerifyFileOptions {
    /**
     * Path to a PEM-encoded Ed25519 public key. If omitted, the verifier will
     * look for a `public_key.pem` next to the manifest file.
     */
    publicKeyPemPath?: string;
    /** Raw PEM string (overrides publicKeyPemPath). */
    publicKeyPem?: string;
    /** Assert the signature key_id matches this value. */
    expectedKeyId?: string;
}
/**
 * Verify a manifest JSON file against a public-key PEM loaded from disk.
 * Runs entirely offline.
 */
export declare function verifyManifestFile(manifestPath: string, opts?: VerifyFileOptions): Promise<VerifyResult>;
export interface VerifyBundleOptions {
    /** Basename of the manifest JSON inside the bundle. Default: certificate.json. */
    manifestBasename?: string;
    /** Basename of the public key PEM inside the bundle. Default: public_key.pem. */
    publicKeyBasename?: string;
    /** Assert the signature key_id matches this value. */
    expectedKeyId?: string;
}
/**
 * Verify an unpacked certificate bundle directory. Fully offline.
 *
 * Expected layout:
 *   <dir>/certificate.json
 *   <dir>/public_key.pem
 */
export declare function verifyBundleDirectory(dirPath: string, opts?: VerifyBundleOptions): Promise<VerifyResult>;
/**
 * Verify a zipped certificate bundle. Fully offline.
 *
 * Expected contents:
 *   certificate.json
 *   public_key.pem
 *
 * Supports STORE and DEFLATE compression methods.
 */
export declare function verifyBundleZip(zipPath: string, opts?: VerifyBundleOptions): Promise<VerifyResult>;
//# sourceMappingURL=bundle.d.ts.map