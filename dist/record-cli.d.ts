import { type CdrVerifyResult } from "./cdr.js";
import { type CroissantVerifyResult } from "./croissant.js";
export type RecordKind = "cdr" | "croissant";
/** If `target` is a local JSON file holding a CDR or a Croissant file with a CDR, return it. */
export declare function readLocalRecord(target: string): Promise<{
    kind: RecordKind;
    doc: unknown;
    path: string;
} | null>;
export interface RecordRunOptions {
    keys?: string;
    dir?: string;
    offline?: boolean;
    noCache?: boolean;
    /** Default the data folder to the record's own folder. */
    dirFromRecord?: boolean;
    /** Fail when the folder has files the record does not list. */
    strict?: boolean;
}
/** A plain description of where the trusted keys came from. */
export declare function keysSource(opts: RecordRunOptions): string;
export declare function runRecord(rec: {
    kind: RecordKind;
    doc: unknown;
    path: string;
}, opts: RecordRunOptions): Promise<CdrVerifyResult | CroissantVerifyResult>;
export declare function recordExitCode(r: CdrVerifyResult): number;
export declare function formatRecord(r: CdrVerifyResult | CroissantVerifyResult, color: (tag: string, ok: boolean | null) => string): string;
//# sourceMappingURL=record-cli.d.ts.map