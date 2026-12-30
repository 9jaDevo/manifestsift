import { redactMetadata, type ScanResult, type Finding } from "./types.ts";

/**
 * Reports are display projections, not a mutation of the raw scan result.
 * Baseline matching and operational paths keep their exact original values.
 * A path redacted in a rendered report may no longer resolve to the artifact.
 */
export function sanitizeReportMetadata(result: ScanResult): ScanResult {
  const display = (f: Finding): Finding => ({ ...f, file: redactMetadata(f.file) });
  return {
    ...result,
    root: redactMetadata(result.root),
    files: result.files.map(redactMetadata),
    findings: result.findings.map(display),
    suppressed: result.suppressed.map(display),
    warnings: result.warnings.map(redactMetadata),
    baselineWarnings: result.baselineWarnings.map(redactMetadata),
    ignored: result.ignored.map(i => ({ ...i, file: redactMetadata(i.file), reason: redactMetadata(i.reason) })),
  };
}
