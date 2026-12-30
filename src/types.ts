import { createHash } from "node:crypto";
import { redactKnownTokens, PRIVATE_KEY_HEADER } from "./secret-patterns.ts";

export type Severity = "critical" | "high" | "medium" | "low";
export type FileKind = "mcp-config" | "skill" | "other";

export interface Finding {
  ruleId: string;
  severity: Severity;
  title: string;
  file: string;
  line: number;
  /** Evidence sanitized for known token and credential shapes; not a guarantee for arbitrary sensitive values. */
  evidence: string;
  recommendation: string;
  /** Remediation guidance — same text as recommendation, explicit for consumers. */
  remediation: string;
  /** Stable fingerprint (rule + file + normalised redacted evidence). */
  fingerprint: string;
}

export interface ScanFile {
  /** Path relative to scan root, POSIX separators. */
  path: string;
  kind: FileKind;
  content: string;
}

export interface Rule {
  id: string;
  severity: Severity;
  title: string;
  recommendation: string;
  /** Which file kinds this rule applies to. Omit = all scanned kinds. */
  kinds?: FileKind[];
  check(file: ScanFile): Finding[];
}

export interface ScanResult {
  root: string;
  filesScanned: number;
  files: string[];
  findings: Finding[];
  summary: Record<Severity, number>;
  /** Non-fatal problems, e.g. an MCP config that is not valid JSON (still text-scanned). */
  warnings: string[];
  /** Findings suppressed by a baseline file. */
  suppressed: Finding[];
  suppressedCount: number;
  /** Findings suppressed by inline manifestsift-ignore comments, with reasons. */
  ignored: Array<{ ruleId: string; file: string; line: number; reason: string }>;
  /** Stale/expired baseline entry warnings. */
  baselineWarnings: string[];
}

export const SEVERITY_RANK: Record<Severity, number> = {
  low: 1, medium: 2, high: 3, critical: 4,
};

/** Sanitize supported secret shapes before truncating or fingerprinting evidence. */
export function redactMetadata(text: string): string {
  // Do not retain any suffix following a supported private-key marker on the
  // same source line (e.g. a JSON-escaped, multiline private key).
  if (PRIVATE_KEY_HEADER.test(text)) return "[private-key evidence redacted]";
  return redactKnownTokens(text)
    .replace(/gh[pousr]_[A-Za-z0-9]{5,}/g, "[redacted]")
    .replace(/sk-[A-Za-z0-9_-]{5,}/g, "[redacted]")
    .replace(/AKIA[0-9A-Z]{5,}/g, "[redacted]")
    .replace(/xox[baprs]-[A-Za-z0-9-]{5,}/g, "[redacted]")
    .replace(/((?:api[_-]?key|token|secret|password|passwd|AWS_SECRET_ACCESS_KEY|GOOGLE_APPLICATION_CREDENTIALS|SSH_AUTH_SOCK)\s*["']?\s*[:=]\s*["'])[^"']+/gi, "$1[redacted]")
    .replace(/(Bearer\s+)[A-Za-z0-9._-]+/g, "$1[redacted]");
}

export function redact(text: string): string {
  return redactMetadata(text).slice(0, 160);
}

/** Helper for line-based rules: yield [lineNumber, lineText]. */
export function lines(content: string): Array<[number, string]> {
  return content.split(/\r?\n/).map((text, i) => [i + 1, text]);
}

/** Stable fingerprint for baselines: rule + file + normalised redacted evidence. */
export function fingerprintFor(ruleId: string, file: string, evidence: string): string {
  const normalised = evidence.replace(/\s+/g, " ").trim();
  return createHash("sha256").update(`${ruleId}\0${file}\0${normalised}`).digest("hex");
}

export function makeFinding(rule: Rule, file: ScanFile, line: number, evidence: string): Finding {
  const redacted = redact(evidence.trim());
  return {
    ruleId: rule.id, severity: rule.severity, title: rule.title,
    file: file.path, line, evidence: redacted,
    recommendation: rule.recommendation,
    remediation: rule.recommendation,
    fingerprint: fingerprintFor(rule.id, file.path, redacted),
  };
}
