import { sanitizeReportMetadata } from "./report-metadata.ts";
import type { ScanResult, Severity } from "./types.ts";

const ICON: Record<Severity, string> = {
  critical: "🔴 CRITICAL", high: "🟠 HIGH", medium: "🟡 MEDIUM", low: "🔵 LOW",
};

export function formatReport(rawResult: ScanResult): string {
  const result = sanitizeReportMetadata(rawResult);
  const s = result.summary;
  const lines: string[] = [
    `ManifestSift scan — ${result.root}`,
    `Files scanned: ${result.filesScanned} (MCP configs + Agent Skills)`,
    `Findings: ${result.findings.length}  ·  critical ${s.critical} · high ${s.high} · medium ${s.medium} · low ${s.low}`,
    "",
  ];
  for (const warning of result.warnings) lines.push(`⚠️  ${warning}`);
  for (const warning of result.baselineWarnings) lines.push(`⚠️  ${warning}`);
  if (result.warnings.length > 0 || result.baselineWarnings.length > 0) lines.push("");
  if (result.suppressedCount > 0) {
    lines.push(`Suppressed by baseline: ${result.suppressedCount} finding(s)`);
  }
  for (const ig of result.ignored) {
    lines.push(`Ignored inline: ${ig.ruleId} ${ig.file}:${ig.line} — ${ig.reason}`);
  }
  if (result.suppressedCount > 0 || result.ignored.length > 0) lines.push("");
  if (result.filesScanned === 0) {
    lines.push("No MCP configs (mcp.json, .mcp.json, claude_desktop_config.json, …) or SKILL.md files found.");
  }
  let currentFile = "";
  for (const f of result.findings) {
    if (f.file !== currentFile) { lines.push(f.file); currentFile = f.file; }
    lines.push(`  ${ICON[f.severity]}  ${f.ruleId} ${f.title} (line ${f.line})`);
    lines.push(`      ${f.evidence}`);
    lines.push(`      Fix: ${f.remediation}`);
  }
  if (result.findings.length === 0 && result.filesScanned > 0) {
    lines.push("✅ No findings. Still review third-party servers/skills manually — static checks are a floor, not a guarantee.");
  }
  return lines.join("\n");
}
