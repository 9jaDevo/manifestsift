import { scan } from "./scanner.ts";
import { formatReport } from "./report.ts";
import { formatSarif } from "./sarif.ts";
import { SEVERITY_RANK, type Severity } from "./types.ts";

export const HELP = `manifestsift — Offline security scanner for MCP configs and Agent Skills

Usage:
  npx manifestsift scan [path] [--json | --sarif] [--fail-on <level>] [--exclude <a,b>]

Arguments:
  path            Directory or file to scan (default: current directory)

Options:
  --json          Machine-readable JSON output
  --sarif         SARIF 2.1.0 output for GitHub code scanning
  --fail-on       Exit 1 when a finding at/above this severity exists:
                  critical | high | medium | low | never  (default: high)
  --exclude       Comma-separated relative paths/prefixes to skip
  -h, --help      Show this help

Fully offline: no network calls, no telemetry, zero runtime dependencies.
Exit codes: 0 = clean / below threshold · 1 = findings at/above threshold · 2 = usage or IO error
`;

const FAIL_ON = ["critical", "high", "medium", "low", "never"];

export async function run(
  argv: string[],
  io: { log: (s: string) => void; error: (s: string) => void } = console,
): Promise<number> {
  const args = argv.slice(2);
  if (args.includes("-h") || args.includes("--help")) { io.log(HELP); return 0; }
  if (args[0] !== "scan") { io.error(HELP); return 2; }

  let json = false;
  let sarif = false;
  let failOnRaw = "high";
  let excludes: string[] = [];
  let path: string | undefined;

  const rest = args.slice(1);
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "--json") json = true;
    else if (arg === "--sarif") sarif = true;
    else if (arg === "--fail-on" || arg === "--exclude") {
      const value = rest[++i];
      if (value === undefined || value.startsWith("--")) {
        io.error(`Error: ${arg} requires a value`);
        return 2;
      }
      if (arg === "--fail-on") failOnRaw = value;
      else excludes = value.split(",").map((s) => s.trim()).filter(Boolean);
    } else if (arg.startsWith("-")) {
      io.error(`Error: unknown option "${arg}"\n\n${HELP}`);
      return 2;
    } else if (path === undefined) {
      path = arg;
    } else {
      io.error(`Error: unexpected extra argument "${arg}" (scan one path at a time)`);
      return 2;
    }
  }
  path ??= ".";

  if (json && sarif) {
    io.error("Error: --json and --sarif are mutually exclusive; pick one output format");
    return 2;
  }
  if (!FAIL_ON.includes(failOnRaw)) {
    io.error(`Error: --fail-on must be critical|high|medium|low|never, got "${failOnRaw}"`);
    return 2;
  }

  try {
    const result = await scan(path, { excludes });
    io.log(sarif ? formatSarif(result) : json ? JSON.stringify(result, null, 2) : formatReport(result));
    if (failOnRaw === "never") return 0;
    const threshold = SEVERITY_RANK[failOnRaw as Severity];
    return result.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold) ? 1 : 0;
  } catch (err) {
    io.error(`Error: cannot scan "${path}": ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }
}
