import type { KeyDoc, KeyEntry } from "./types.js";
/**
 * The pinned trust root.
 *
 * This is the document the issuer actually publishes, and the one every
 * certificate's own `public_key_url` points at. It is pinned here rather than
 * read out of the certificate: a URL taken from an unverified document would
 * let whoever supplied the document choose the keys it is checked against.
 *
 * `certifieddata-keys.json` — the path this used to point at — returns 404 and
 * was never deployed. Both dialects are accepted by `parseKeyDoc`, so if that
 * document is published later it will work without a code change.
 */
export declare const DEFAULT_KEYS_URL = "https://certifieddata.io/.well-known/signing-keys.json";
export declare const CACHE_PATH: string;
export declare const CACHE_TTL_MS: number;
export interface LoadKeysOptions {
    url?: string;
    keysFile?: string;
    noCache?: boolean;
    offline?: boolean;
    cachePath?: string;
}
export declare function loadKeys(opts?: LoadKeysOptions): Promise<KeyDoc>;
export declare function findKey(doc: KeyDoc, keyId: string): KeyEntry | undefined;
export declare const CDM_EVIDENCE_KEY_ID_PREFIX = "cdm-evidence-";
export declare const CORE_SIGNING_KEY_PRODUCTS: readonly ["certificates", "decisions", "datasets", "payment_receipts", "evidence_bundles"];
export declare const CDM_EVIDENCE_KEY_PRODUCTS: readonly ["portable_evidence", "cdm_receipts", "cdm_dataset_records"];
export declare function isCdmEvidenceKeyId(keyId: string | null | undefined): boolean;
/**
 * Products a key is allowed to sign. A CDM evidence key (`cdm-evidence-*`) is
 * always restricted to CDM products; an explicit `products` list cannot widen it.
 */
export declare function productsForKey(key: Pick<KeyEntry, "key_id" | "products">): string[];
export declare function keyMaySign(key: Pick<KeyEntry, "key_id" | "products">, product: string): boolean;
//# sourceMappingURL=keys.d.ts.map