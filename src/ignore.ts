import { lines, type Finding, type ScanFile } from "./types.ts";
import { rules } from "./rules/index.ts";

/**
 * Inline suppression, deliberately explicit and auditable:
 *
 *   manifestsift-ignore MS007 -- pinned by the platform team in the image
 *
 * On the same line as a finding it suppresses that line; on its own
 * comment line it suppresses the next non-empty line. A reason after
 * `--` is required — an ignore without one is ignored itself and
 * reported as a warning. Every applied ignore is reported in output.
 */
export interface IgnoredFinding {
  ruleId: string;
  file: string;
  line: number;
  reason: string;
}

const IGNORE_RE = /manifestsift-ignore\s+([A-Za-z0-9, ]+?)\s+--\s*(\S.*)$/;
const BARE_IGNORE_RE = /manifestsift-ignore\b/;

export function applyInlineIgnores(
  files: ScanFile[],
  findings: Finding[],
): { kept: Finding[]; ignored: IgnoredFinding[]; warnings: string[] } {
  const knownIds = new Set(rules.map((r) => r.id));
  const warnings: string[] = [];
  // file -> line -> [{ruleIds | "all", reason}]
  const suppressions = new Map<string, Map<number, Array<{ ids: Set<string> | "all"; reason: string }>>>();

  const add = (file: string, line: number, ids: Set<string> | "all", reason: string) => {
    if (!suppressions.has(file)) suppressions.set(file, new Map());
    const byLine = suppressions.get(file)!;
    if (!byLine.has(line)) byLine.set(line, []);
    byLine.get(line)!.push({ ids, reason });
  };

  for (const file of files) {
    const fileLines = lines(file.content);
    for (const [n, text] of fileLines) {
      if (!BARE_IGNORE_RE.test(text)) continue;
      const m = text.match(IGNORE_RE);
      if (!m) {
        warnings.push(
          `${file.path}:${n}: manifestsift-ignore without "-- <reason>" was not applied. `
          + `Write e.g. "manifestsift-ignore MS007 -- why this is safe".`,
        );
        continue;
      }
      const idsRaw = m[1].split(/[,\s]+/).map((s) => s.trim().toUpperCase()).filter(Boolean);
      const reason = m[2].replace(/\s*(-->|\*\/)\s*$/, "").trim();
      if (reason.length < 3) {
        warnings.push(`${file.path}:${n}: manifestsift-ignore without "-- <reason>" was not applied (reason missing or too short).`);
        continue;
      }
      let ids: Set<string> | "all";
      if (idsRaw.includes("ALL")) {
        ids = "all";
      } else {
        const unknown = idsRaw.filter((id) => !knownIds.has(id));
        if (unknown.length > 0) {
          warnings.push(`${file.path}:${n}: manifestsift-ignore names unknown rule(s) ${unknown.join(", ")}; not applied.`);
          continue;
        }
        ids = new Set(idsRaw);
      }
      // Same line always; if the ignore is alone on its line (comment),
      // it also covers the next non-empty line.
      add(file.path, n, ids, reason);
      const before = text.slice(0, text.indexOf("manifestsift-ignore")).trim();
      const commentOnly = before === "" || /^(#+|\/\/+|\/\*+|<!--|;+|--+)$/.test(before);
      if (commentOnly) {
        for (let j = n; j < fileLines.length; j++) {
          if (fileLines[j][1].trim().length > 0) {
            add(file.path, fileLines[j][0], ids, reason);
            break;
          }
        }
      }
    }
  }

  const kept: Finding[] = [];
  const ignored: IgnoredFinding[] = [];
  for (const f of findings) {
    const candidates = suppressions.get(f.file)?.get(f.line) ?? [];
    const hit = candidates.find((c) => c.ids === "all" || c.ids.has(f.ruleId));
    if (hit) {
      ignored.push({ ruleId: f.ruleId, file: f.file, line: f.line, reason: hit.reason });
    } else {
      kept.push(f);
    }
  }
  return { kept, ignored, warnings };
}
