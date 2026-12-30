import { sanitizeReportMetadata } from "./report-metadata.ts";
import type { Finding, ScanResult, Severity } from "./types.ts";
import { VERSION } from "./version.ts";

/** Self-contained HTML report: inline CSS only, no external assets. */

export function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];
const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical", high: "High", medium: "Medium", low: "Low",
};

function findingRow(f: Finding): string {
  return `<tr class="sev-${f.severity}">
<td><span class="badge sev-${f.severity}">${SEVERITY_LABEL[f.severity]}</span></td>
<td><code>${escapeHtml(f.ruleId)}</code></td>
<td>${escapeHtml(f.title)}<br><code class="evidence">${escapeHtml(f.evidence)}</code></td>
<td><code>${escapeHtml(f.file)}:${f.line}</code></td>
<td>${escapeHtml(f.remediation)}</td>
</tr>`;
}

export function formatHtml(rawResult: ScanResult): string {
  const result = sanitizeReportMetadata(rawResult);
  const s = result.summary;
  const grouped = SEVERITY_ORDER
    .map((severity) => ({ severity, items: result.findings.filter((f) => f.severity === severity) }))
    .filter((g) => g.items.length > 0);

  const sections = grouped.map((g) => {
    const byRule = new Map<string, Finding[]>();
    for (const f of g.items) {
      if (!byRule.has(f.ruleId)) byRule.set(f.ruleId, []);
      byRule.get(f.ruleId)!.push(f);
    }
    const ruleSections = [...byRule.entries()].map(([ruleId, items]) => `
<h3><code>${escapeHtml(ruleId)}</code> ${escapeHtml(items[0].title)} (${items.length})</h3>
<p class="remediation"><strong>Remediation:</strong> ${escapeHtml(items[0].remediation)}</p>
<table><thead><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Location</th><th>Fix</th></tr></thead>
<tbody>${items.map(findingRow).join("\n")}</tbody></table>`).join("\n");
    return `<section><h2>${SEVERITY_LABEL[g.severity]} (${g.items.length})</h2>${ruleSections}</section>`;
  }).join("\n");

  const warnings = [...result.warnings, ...result.baselineWarnings];
  const warningsHtml = warnings.length > 0
    ? `<section class="warnings"><h2>Warnings</h2><ul>${warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("")}</ul></section>`
    : "";

  const suppressedHtml = result.suppressedCount > 0
    ? `<p>${result.suppressedCount} finding(s) suppressed by the baseline.</p>`
    : "";
  const ignoredHtml = result.ignored.length > 0
    ? `<section><h2>Inline ignores applied (${result.ignored.length})</h2><ul>${
        result.ignored.map((i) =>
          `<li><code>${escapeHtml(i.ruleId)}</code> ${escapeHtml(i.file)}:${i.line} — ${escapeHtml(i.reason)}</li>`).join("")
      }</ul></section>`
    : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ManifestSift report — ${escapeHtml(result.root)}</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem;color:#1a1a1a;background:#fff}
h1{font-size:1.5rem}h2{margin-top:2rem;border-bottom:2px solid #ddd;padding-bottom:.3rem}h3{margin-top:1.5rem}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1rem}
th,td{border:1px solid #ddd;padding:.45rem .6rem;text-align:left;vertical-align:top;font-size:.92rem}
th{background:#f5f5f5}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.88em;word-break:break-all}
.evidence{color:#555}
.badge{border-radius:.6rem;padding:.1rem .55rem;color:#fff;font-weight:600;font-size:.8rem;white-space:nowrap}
.sev-critical{background:#b00020}.sev-high{background:#e65100}.sev-medium{background:#f9a825;color:#222}.sev-low{background:#1565c0}
td .badge.sev-medium{color:#222}
.summary{display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0}
.summary div{border:1px solid #ddd;border-radius:.5rem;padding:.7rem 1rem;min-width:7rem;text-align:center}
.summary strong{display:block;font-size:1.4rem}
.warnings{background:#fff8e1;border:1px solid #ffe082;border-radius:.5rem;padding:.5rem 1rem}
.remediation{background:#f1f8e9;border-left:4px solid #7cb342;padding:.5rem .8rem}
footer{margin-top:3rem;color:#666;font-size:.85rem}
</style>
</head>
<body>
<h1>ManifestSift report</h1>
<p>Scanned <code>${escapeHtml(result.root)}</code> — ${result.filesScanned} file(s) (MCP configs + Agent Skills).</p>
<div class="summary">
<div><strong>${result.findings.length}</strong>findings</div>
<div><strong>${s.critical}</strong>critical</div>
<div><strong>${s.high}</strong>high</div>
<div><strong>${s.medium}</strong>medium</div>
<div><strong>${s.low}</strong>low</div>
<div><strong>${result.suppressedCount}</strong>baselined</div>
<div><strong>${result.ignored.length}</strong>inline-ignored</div>
</div>
${suppressedHtml}
${warningsHtml}
${result.findings.length === 0 ? "<p><strong>No findings.</strong> Still review third-party servers/skills manually — static checks are a floor, not a guarantee.</p>" : sections}
${ignoredHtml}
<footer>Generated by ManifestSift ${escapeHtml(VERSION)} — offline, zero runtime dependencies. Known credential patterns are redacted. Review reports before sharing; unknown sensitive values may remain.</footer>
</body>
</html>
`;
}
