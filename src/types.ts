export type Severity = "critical" | "high" | "medium" | "low";
export type FileKind = "mcp-config" | "skill" | "other";

export interface Finding {
  ruleId: string;
  severity: Severity;
  title: string;
  file: string;
  line: number;
  /** Redacted evidence snippet — never contains a full secret. */
  evidence: string;
  recommendation: string;
  /** Remediation guidance — same text as recommendation, explicit for consumers. */
  remediation: string;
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
}

export const SEVERITY_RANK: Record<Severity, number> = {
  low: 1, medium: 2, high: 3, critical: 4,
};

/** Redact anything that looks like a secret value, keep a short prefix for context. */
export function redact(text: string): string {
  return text
    .replace(/(gh[pousr]_[A-Za-z0-9]{4})[A-Za-z0-9]+/g, "$1…[redacted]")
    .replace(/(sk-[A-Za-z0-9]{4})[A-Za-z0-9_-]+/g, "$1…[redacted]")
    .replace(/(AKIA[0-9A-Z]{4})[0-9A-Z]+/g, "$1…[redacted]")
    .replace(/(xox[baprs]-[A-Za-z0-9]{4})[A-Za-z0-9-]+/g, "$1…[redacted]")
    .replace(/((?:api[_-]?key|token|secret|password|passwd)\s*["']?\s*[:=]\s*["'])[^"']+/gi, "$1[redacted]")
    .replace(/(Bearer\s+)[A-Za-z0-9._-]+/g, "$1[redacted]")
    .slice(0, 160);
}

/** Helper for line-based rules: yield [lineNumber, lineText]. */
export function lines(content: string): Array<[number, string]> {
  return content.split(/\r?\n/).map((text, i) => [i + 1, text]);
}

export function makeFinding(rule: Rule, file: ScanFile, line: number, evidence: string): Finding {
  return {
    ruleId: rule.id, severity: rule.severity, title: rule.title,
    file: file.path, line, evidence: redact(evidence.trim()),
    recommendation: rule.recommendation,
    remediation: rule.recommendation,
  };
}
