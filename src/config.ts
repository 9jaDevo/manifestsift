import { readFile, stat } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { rules } from "./rules/index.ts";
import type { Severity } from "./types.ts";

export type FailOn = Severity | "never";

export interface RuleConfig {
  enabled?: boolean;
  severity?: Severity;
}

export interface ManifestSiftConfig {
  /** Per-rule enable/disable and severity overrides, keyed by rule ID. */
  rules?: Record<string, RuleConfig | boolean>;
  /** Exclude globs / path prefixes, relative to the scan root. */
  exclude?: string[];
  failOn?: FailOn;
  /** Baseline file path, relative to the config file (or scan root). */
  baseline?: string;
  /** Warn when baseline entries are older than this many days (default 90). */
  baselineExpiryDays?: number;
}

export interface LoadedConfig {
  config: ManifestSiftConfig;
  /** Absolute path of the config file that was loaded. */
  path: string;
}

const SEVERITIES = ["critical", "high", "medium", "low"];
const FAIL_ON = [...SEVERITIES, "never"];
const KNOWN_KEYS = ["rules", "exclude", "failOn", "baseline", "baselineExpiryDays"];
export const CONFIG_NAMES = ["manifestsift.json", ".manifestsift.json"];

export class ConfigError extends Error {}

/** Parse and validate config text. Throws ConfigError with a clear message. */
export function parseConfig(text: string, source = "manifestsift.json"): ManifestSiftConfig {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch (err) {
    throw new ConfigError(`${source}: not valid JSON (${err instanceof Error ? err.message : String(err)})`);
  }
  if (typeof data !== "object" || data === null || Array.isArray(data)) {
    throw new ConfigError(`${source}: top level must be a JSON object`);
  }
  const obj = data as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!KNOWN_KEYS.includes(key)) {
      throw new ConfigError(`${source}: unknown key "${key}" (allowed: ${KNOWN_KEYS.join(", ")})`);
    }
  }
  const knownIds = new Set(rules.map((r) => r.id));
  if (obj.rules !== undefined) {
    if (typeof obj.rules !== "object" || obj.rules === null || Array.isArray(obj.rules)) {
      throw new ConfigError(`${source}: "rules" must be an object keyed by rule ID`);
    }
    for (const [id, value] of Object.entries(obj.rules as Record<string, unknown>)) {
      if (!knownIds.has(id)) {
        throw new ConfigError(`${source}: unknown rule "${id}" (known: ${[...knownIds].join(", ")})`);
      }
      if (typeof value === "boolean") continue;
      if (typeof value !== "object" || value === null || Array.isArray(value)) {
        throw new ConfigError(`${source}: rules.${id} must be a boolean or an object {enabled, severity}`);
      }
      const rc = value as Record<string, unknown>;
      for (const key of Object.keys(rc)) {
        if (key !== "enabled" && key !== "severity") {
          throw new ConfigError(`${source}: rules.${id} has unknown key "${key}" (allowed: enabled, severity)`);
        }
      }
      if (rc.enabled !== undefined && typeof rc.enabled !== "boolean") {
        throw new ConfigError(`${source}: rules.${id}.enabled must be true or false`);
      }
      if (rc.severity !== undefined && !SEVERITIES.includes(rc.severity as string)) {
        throw new ConfigError(`${source}: rules.${id}.severity must be one of ${SEVERITIES.join("|")}`);
      }
    }
  }
  if (obj.exclude !== undefined) {
    if (!Array.isArray(obj.exclude) || obj.exclude.some((e) => typeof e !== "string" || e.length === 0)) {
      throw new ConfigError(`${source}: "exclude" must be an array of non-empty strings`);
    }
  }
  if (obj.failOn !== undefined && !FAIL_ON.includes(obj.failOn as string)) {
    throw new ConfigError(`${source}: "failOn" must be one of ${FAIL_ON.join("|")}`);
  }
  if (obj.baseline !== undefined && (typeof obj.baseline !== "string" || obj.baseline.length === 0)) {
    throw new ConfigError(`${source}: "baseline" must be a non-empty string path`);
  }
  if (obj.baselineExpiryDays !== undefined
      && (typeof obj.baselineExpiryDays !== "number" || !Number.isFinite(obj.baselineExpiryDays) || obj.baselineExpiryDays < 0)) {
    throw new ConfigError(`${source}: "baselineExpiryDays" must be a non-negative number`);
  }
  return obj as ManifestSiftConfig;
}

/**
 * Discover manifestsift.json / .manifestsift.json starting at `startDir`
 * and walking up to the filesystem root. Returns null when none exists.
 * An invalid config throws ConfigError — never silently ignored.
 */
export async function loadConfig(startDir: string): Promise<LoadedConfig | null> {
  let dir = resolve(startDir);
  try {
    if (!(await stat(dir)).isDirectory()) dir = dirname(dir);
  } catch {
    // Non-existent start: still walk from its parent chain; scan() will
    // surface the real IO error for the scan path itself.
    dir = dirname(dir);
  }
  for (;;) {
    for (const name of CONFIG_NAMES) {
      const candidate = join(dir, name);
      try {
        const text = await readFile(candidate, "utf8");
        return { config: parseConfig(text, candidate), path: candidate };
      } catch (err) {
        if (err instanceof ConfigError) throw err;
        // ENOENT etc: keep looking.
      }
    }
    const parent = dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

/** Load an explicit config path (--config). Throws ConfigError on problems. */
export async function loadConfigFile(path: string): Promise<LoadedConfig> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (err) {
    throw new ConfigError(`cannot read config "${path}": ${err instanceof Error ? err.message : String(err)}`);
  }
  return { config: parseConfig(text, path), path: resolve(path) };
}

export function ruleEnabled(config: ManifestSiftConfig | undefined, ruleId: string): boolean {
  const value = config?.rules?.[ruleId];
  if (value === undefined) return true;
  if (typeof value === "boolean") return value;
  return value.enabled !== false;
}

export function ruleSeverityOverride(
  config: ManifestSiftConfig | undefined, ruleId: string,
): Severity | undefined {
  const value = config?.rules?.[ruleId];
  if (value === undefined || typeof value === "boolean") return undefined;
  return value.severity;
}
