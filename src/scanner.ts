import { readdir, readFile, stat } from "node:fs/promises";
import { basename, join, relative, sep } from "node:path";
import type { FileKind, ScanFile, ScanResult, Severity } from "./types.ts";
import { rules } from "./rules/index.ts";

const MCP_NAMES = new Set([
  "mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_config.json",
  ".cursor/mcp.json", ".vscode/mcp.json", ".windsurf/mcp.json",
]);
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "coverage", ".next", "vendor"]);
const MAX_BYTES = 1_000_000;

export function classify(relPath: string): FileKind | null {
  const posix = relPath.split(sep).join("/");
  const base = basename(posix);
  if (MCP_NAMES.has(base) || MCP_NAMES.has(posix) || /(^|\/)\.(cursor|vscode|windsurf)\/mcp\.json$/.test(posix)) {
    return "mcp-config";
  }
  if (base === "SKILL.md" || /(^|\/)skills\/[^/]+\/[^/]+\.md$/.test(posix)) return "skill";
  return null;
}

function isExcluded(relPosix: string, excludes: string[]): boolean {
  return excludes.some((ex) => relPosix === ex || relPosix.startsWith(ex.replace(/\/?$/, "/")));
}

export async function collectFiles(
  root: string, excludes: string[] = [],
): Promise<ScanFile[]> {
  const out: ScanFile[] = [];
  const rootStat = await stat(root);

  const consider = async (abs: string) => {
    const rel = relative(rootStat.isDirectory() ? root : join(root, ".."), abs).split(sep).join("/");
    const kind = classify(rel);
    if (!kind || isExcluded(rel, excludes)) return;
    const info = await stat(abs);
    if (info.size > MAX_BYTES) return;
    out.push({ path: rel, kind, content: await readFile(abs, "utf8") });
  };

  if (!rootStat.isDirectory()) {
    await consider(root);
    return out;
  }
  const walk = async (dir: string): Promise<void> => {
    const entries = (await readdir(dir, { withFileTypes: true }))
      .sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        continue; // never follow links: avoids cycles and escaping the scan root
      } else if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) await walk(join(dir, entry.name));
      } else if (entry.isFile()) {
        await consider(join(dir, entry.name));
      }
    }
  };
  await walk(root);
  return out.sort((a, b) => a.path.localeCompare(b.path));
}

export async function scan(
  root: string, opts: { excludes?: string[] } = {},
): Promise<ScanResult> {
  const files = await collectFiles(root, opts.excludes ?? []);
  const findings = files.flatMap((file) =>
    rules
      .filter((rule) => !rule.kinds || rule.kinds.includes(file.kind))
      .flatMap((rule) => rule.check(file)),
  ).sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.ruleId.localeCompare(b.ruleId));

  const summary: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) summary[f.severity]++;

  const warnings: string[] = [];
  for (const file of files) {
    if (file.kind !== "mcp-config") continue;
    try {
      JSON.parse(file.content);
    } catch {
      warnings.push(`${file.path}: not valid JSON — text-scanned anyway; fix the syntax so MCP clients can load it safely.`);
    }
  }

  return {
    root, filesScanned: files.length, files: files.map((f) => f.path),
    findings, summary, warnings,
  };
}
