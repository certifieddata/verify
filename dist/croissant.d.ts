import type { KeyDoc } from "./types.js";
import { type CdrVerifyResult, type VerifyCdrOptions } from "./cdr.js";
export declare const CDR_NS = "https://certifieddata.io/ns/cdr#";
/** True when the document looks like Croissant JSON-LD carrying a cdr:record. */
export declare function isCroissantWithCdr(doc: unknown): boolean;
/** Pull the signed envelope out of a Croissant file. Throws when it is missing. */
export declare function extractCdrFromCroissant(doc: unknown): unknown;
export interface CroissantVerifyResult extends CdrVerifyResult {
    croissant: {
        /** FileObjects whose sha256 matched the signed record. */
        bound_files: string[];
        /** FileObjects with no cdr:recordPath; the record says nothing about them. */
        unbound_files: string[];
    };
}
/**
 * Verify a Croissant file that carries a CDR. Runs the full CDR check on the
 * embedded envelope, then makes sure the Croissant metadata agrees with it:
 * each FileObject with cdr:recordPath must have the same sha256 (and, if
 * given, the same byte size) as the signed record, and the summary fields on
 * cdr:record must match the payload.
 */
export declare function verifyCroissant(doc: unknown, keys: KeyDoc, opts?: VerifyCdrOptions): Promise<CroissantVerifyResult>;
//# sourceMappingURL=croissant.d.ts.map