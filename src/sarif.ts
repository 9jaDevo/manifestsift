import { sanitizeReportMetadata } from "./report-metadata.ts";
import { createHash } from "node:crypto";
import { rules } from "./rules/index.ts";
import { VERSION } from "./version.ts";
import type { ScanResult, Severity } from "./types.ts";

const LEVEL: Record<Severity, string> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

/**
 * SARIF 2.1.0 output for GitHub code scanning and other SARIF consumers.
 * Fully offline and deterministic: no timestamps, stable ordering, and
 * fingerprints derived only from rule/file/line/evidence. Evidence is
 * sanitized for known credential patterns; review reports before sharing.
 */
export function formatSarif(rawResult: ScanResult): string {
  const result = sanitizeReportMetadata(rawResult);
  const sarif = {
    $schema:
      "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ManifestSift",
            version: VERSION,
            informationUri: "https://github.com/Ajayprakashk7/manifestsift",
            rules: rules.map((rule) => ({
              id: rule.id,
              name: rule.title.replace(/[^A-Za-z0-9]+/g, ""),
              shortDescription: { text: rule.title },
              fullDescription: { text: rule.recommendation },
              help: { text: `Remediation: ${rule.recommendation}` },
              helpUri: `https://github.com/Ajayprakashk7/manifestsift/blob/main/docs/rules.md#${rule.id.toLowerCase()}`,
              defaultConfiguration: { level: LEVEL[rule.severity] },
              properties: {
                severity: rule.severity,
                tags: ["security", "mcp", "agent-skills"],
              },
            })),
          },
        },
        results: result.findings.map((f, i) => ({
          ruleId: f.ruleId,
          level: LEVEL[f.severity],
          message: {
            text: `${f.title}. Evidence: ${f.evidence} Remediation: ${f.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: {
                  startLine: f.line,
                  snippet: { text: f.evidence },
                },
              },
            },
          ],
          partialFingerprints: {
            "manifestsift/v1": createHash("sha256")
              .update(`${f.ruleId}\0${rawResult.findings[i].file}\0${f.line}\0${f.evidence}`)
              .digest("hex"),
          },
          properties: { severity: f.severity },
        })),
        properties: {
          filesScanned: result.filesScanned,
          summary: result.summary,
          warnings: result.warnings,
          baselineWarnings: result.baselineWarnings,
          suppressedCount: result.suppressedCount,
          ignored: result.ignored,
        },
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}
