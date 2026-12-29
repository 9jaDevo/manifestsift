export { scan, collectFiles, classify, type ScanOptions } from "./scanner.ts";
export { formatReport } from "./report.ts";
export { formatSarif } from "./sarif.ts";
export { formatHtml, escapeHtml } from "./html.ts";
export { VERSION } from "./version.ts";
export { rules } from "./rules/index.ts";
export { run, HELP } from "./run.ts";
export {
  loadConfig, loadConfigFile, parseConfig, ConfigError,
  type ManifestSiftConfig, type RuleConfig, type FailOn, type LoadedConfig,
} from "./config.ts";
export {
  createBaseline, parseBaseline, loadBaseline, applyBaseline,
  fingerprintFinding, BaselineError, DEFAULT_BASELINE_EXPIRY_DAYS,
  type BaselineFile, type BaselineEntry,
} from "./baseline.ts";
export { applyInlineIgnores, type IgnoredFinding } from "./ignore.ts";
export { changedFiles, ChangedFilesError } from "./changed.ts";
export { matchGlob, isExcluded } from "./glob.ts";
export type { Finding, Rule, ScanFile, ScanResult, Severity, FileKind } from "./types.ts";
