import { readFile } from "node:fs/promises";
import { fingerprintFor, type Finding } from "./types.ts";
import { VERSION } from "./version.ts";

/**
 * Baseline: fingerprint today's accepted findings so CI only fails on
 * NEW ones. Fingerprints hash rule + file + normalised *redacted*
 * evidence — a baseline file never contains a secret, and line moves
 * alone do not resurrect a baselined finding.
 */
export interface BaselineEntry {
  fingerprint: string;
  ruleId: string;
  file: string;
  line: number;
  /** ISO date the entry was accepted into the baseline. */
  createdAt: string;
}

export interface BaselineFile {
  version: 1;
  tool: "manifestsift";
  toolVersion: string;
  generatedAt: string;
  entries: BaselineEntry[];
}

export class BaselineError extends Error {}

export function fingerprintFinding(finding: Pick<Finding, "ruleId" | "file" | "evidence">): string {
  return fingerprintFor(finding.ruleId, finding.file, finding.evidence);
}

export function createBaseline(findings: Finding[], now = new Date()): BaselineFile {
  const seen = new Map<string, BaselineEntry>();
  for (const f of findings) {
    const fingerprint = fingerprintFinding(f);
    if (!seen.has(fingerprint)) {
      seen.set(fingerprint, {
        fingerprint, ruleId: f.ruleId, file: f.file, line: f.line,
        createdAt: now.toISOString(),
      });
    }
  }
  return {
    version: 1,
    tool: "manifestsift",
    toolVersion: VERSION,
    generatedAt: now.toISOString(),
    entries: [...seen.values()].sort((a, b) =>
      a.file.localeCompare(b.file) || a.ruleId.localeCompare(b.ruleId) || a.line - b.line),
  };
}

export function parseBaseline(text: string, source = "manifestsift-baseline.json"): BaselineFile {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch (err) {
    throw new BaselineError(`${source}: not valid JSON (parser details omitted for report privacy)`);
  }
  const obj = data as Partial<BaselineFile> | null;
  if (typeof obj !== "object" || obj === null || obj.version !== 1 || !Array.isArray(obj.entries)) {
    throw new BaselineError(`${source}: not a ManifestSift baseline (expected {version: 1, entries: [...]})`);
  }
  for (const entry of obj.entries) {
    if (typeof entry?.fingerprint !== "string" || typeof entry?.ruleId !== "string"
        || typeof entry?.file !== "string" || typeof entry?.createdAt !== "string") {
      throw new BaselineError(`${source}: malformed baseline entry (details omitted for report privacy)`);
    }
  }
  return obj as BaselineFile;
}

export async function loadBaseline(path: string): Promise<BaselineFile> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (err) {
    throw new BaselineError(`cannot read baseline "${path}": ${err instanceof Error ? err.message : String(err)}`);
  }
  return parseBaseline(text, path);
}

export interface BaselineApplication {
  kept: Finding[];
  suppressed: Finding[];
  /** Entries that no longer match any finding — safe to prune. */
  stale: BaselineEntry[];
  /** Entries older than the expiry window — re-review them. */
  expired: BaselineEntry[];
  warnings: string[];
}

export const DEFAULT_BASELINE_EXPIRY_DAYS = 90;

export function applyBaseline(
  findings: Finding[],
  baseline: BaselineFile,
  opts: { now?: Date; expiryDays?: number } = {},
): BaselineApplication {
  const now = opts.now ?? new Date();
  const expiryDays = opts.expiryDays ?? DEFAULT_BASELINE_EXPIRY_DAYS;
  const byFingerprint = new Map(baseline.entries.map((e) => [e.fingerprint, e]));
  const matched = new Set<string>();
  const kept: Finding[] = [];
  const suppressed: Finding[] = [];
  for (const f of findings) {
    const fp = fingerprintFinding(f);
    if (byFingerprint.has(fp)) {
      matched.add(fp);
      suppressed.push(f);
    } else {
      kept.push(f);
    }
  }
  const stale = baseline.entries.filter((e) => !matched.has(e.fingerprint));
  const expiryMs = expiryDays * 24 * 60 * 60 * 1000;
  const expired = baseline.entries.filter((e) => {
    const created = Date.parse(e.createdAt);
    return Number.isFinite(created) && now.getTime() - created > expiryMs;
  });
  const warnings: string[] = [];
  if (stale.length > 0) {
    warnings.push(
      `Baseline has ${stale.length} stale entr${stale.length === 1 ? "y" : "ies"} that no longer match any finding `
      + `(${stale.map((e) => `${e.ruleId} ${e.file}`).join(", ")}). Re-run "manifestsift baseline" to prune.`,
    );
  }
  if (expired.length > 0) {
    warnings.push(
      `Baseline has ${expired.length} entr${expired.length === 1 ? "y" : "ies"} older than ${expiryDays} days `
      + `(${expired.map((e) => `${e.ruleId} ${e.file} since ${e.createdAt.slice(0, 10)}`).join(", ")}). `
      + `Re-review and re-baseline, or fix the findings.`,
    );
  }
  return { kept, suppressed, stale, expired, warnings };
}
