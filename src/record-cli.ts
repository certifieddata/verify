// Shared CDR / Croissant handling for both command-line entry points.
import { readFile, stat } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { isCdr, verifyCdr, type CdrVerifyResult } from "./cdr.js";
import { isCroissantWithCdr, verifyCroissant, type CroissantVerifyResult } from "./croissant.js";
import { loadKeys } from "./keys.js";

export type RecordKind = "cdr" | "croissant";

/** If `target` is a local JSON file holding a CDR or a Croissant file with a CDR, return it. */
export async function readLocalRecord(target: string): Promise<{ kind: RecordKind; doc: unknown; path: string } | null> {
  if (target === "-" || /^https?:\/\//i.test(target)) return null;
  const path = resolve(target);
  try {
    if (!(await stat(path)).isFile()) return null;
  } catch {
    return null;
  }
  let doc: unknown;
  try {
    doc = JSON.parse(await readFile(path, "utf8"));
  } catch {
    return null;
  }
  if (isCroissantWithCdr(doc)) return { kind: "croissant", doc, path };
  if (isCdr(doc)) return { kind: "cdr", doc, path };
  return null;
}

export interface RecordRunOptions {
  keys?: string;
  dir?: string;
  offline?: boolean;
  noCache?: boolean;
  /** Default the data folder to the record's own folder. */
  dirFromRecord?: boolean;
}

export async function runRecord(
  rec: { kind: RecordKind; doc: unknown; path: string },
  opts: RecordRunOptions,
): Promise<CdrVerifyResult | CroissantVerifyResult> {
  const keys = await loadKeys({ keysFile: opts.keys, offline: opts.offline, noCache: opts.noCache });
  const dir = opts.dir ? resolve(opts.dir) : opts.dirFromRecord ? dirname(rec.path) : undefined;
  return rec.kind === "croissant" ? verifyCroissant(rec.doc, keys, { dir }) : verifyCdr(rec.doc, keys, { dir });
}

export function recordExitCode(r: CdrVerifyResult): number {
  switch (r.verdict) {
    case "VALID": return 0;
    case "INVALID": case "DATASET_MISMATCH": return 1;
    case "UNKNOWN_KEY": return 2;
    case "MALFORMED": return 3;
  }
}

export function formatRecord(r: CdrVerifyResult | CroissantVerifyResult, color: (tag: string, ok: boolean | null) => string): string {
  const ok = r.verdict === "VALID";
  const head = `${color(ok ? "✓ VALID" : r.verdict === "UNKNOWN_KEY" ? "? UNKNOWN_KEY" : `✗ ${r.verdict}`, ok ? true : r.verdict === "UNKNOWN_KEY" ? null : false)}  record ${r.record_id ?? "(unknown)"}`;
  const lines = [head];
  if (r.dataset) lines.push(`    dataset     ${r.dataset}`);
  if (r.assurance_level) lines.push(`    assurance   ${r.assurance_level}`);
  if (r.issuer) lines.push(`    issuer      ${r.issuer}`);
  if (r.valid_signers.length) lines.push(`    signed by   ${r.valid_signers.join(", ")}`);
  for (const ch of r.checks) {
    const mark = ch.result === "pass" ? "ok  " : ch.result === "skipped" ? "skip" : "FAIL";
    lines.push(`    ${mark} ${ch.name}${ch.detail ? `  (${ch.detail})` : ""}`);
  }
  if ("croissant" in r && r.croissant.unbound_files.length) {
    lines.push(`    note: not covered by the record: ${r.croissant.unbound_files.join(", ")}`);
  }
  lines.push(`    ${r.reason}`);
  return lines.join("\n") + "\n";
}
