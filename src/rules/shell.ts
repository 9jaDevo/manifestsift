import { lines, makeFinding, type Rule } from "../types.ts";

function lineRule(
  id: string, severity: Rule["severity"], title: string,
  recommendation: string, patterns: RegExp[],
): Rule {
  return {
    id, severity, title, recommendation,
    check(file) {
      const out = [];
      for (const [n, line] of lines(file.content)) {
        if (patterns.some((p) => p.test(line))) out.push(makeFinding(this, file, n, line));
      }
      return out;
    },
  };
}

export const curlPipeShell = lineRule(
  "MS002", "critical", "Remote code piped into a shell (curl|bash)",
  "Download, inspect, and pin a checksum/version instead of piping remote code into a shell.",
  [/\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|fi)?sh\b/, /\b(curl|wget)\b[^|\n]*\|\s*python3?\b/],
);

export const shellExecution = lineRule(
  "MS003", "high", "Shell command execution",
  "Prefer a direct binary with fixed args over a shell; if a shell is required, document why and keep the command static.",
  [
    /["']command["']\s*:\s*["'](bash|sh|zsh|fish|powershell|pwsh|cmd)(\.exe)?["']/i,
    /\b(bash|sh|zsh)\s+-c\b/, /\bpowershell(\.exe)?\s+(-enc|-encodedcommand|-command)\b/i,
    /\bcmd(\.exe)?\s+\/c\b/i,
  ],
);

export const destructiveCommands = lineRule(
  "MS009", "high", "Destructive or privilege-escalating command",
  "Remove sudo/chmod 777/recursive deletes from agent instructions; scope writes to a workspace directory.",
  [/\bsudo\s+\S/, /\bchmod\s+(-R\s+)?777\b/, /\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\b/, /\bmkfs\b/, /\bdd\s+if=/],
);

export const obfuscatedExecution = lineRule(
  "MS010", "high", "Obfuscated / encoded code execution",
  "Decoded-at-runtime code cannot be reviewed. Ship readable source instead.",
  [
    /\bbase64\s+(-d|--decode)\b[^|\n]*\|\s*(ba|z)?sh\b/,
    /\beval\s*\(\s*(atob|Buffer\.from|base64)/,
    /\bpython3?\s+-c\s+["'][^"']*\b(exec|eval|__import__)\b/,
  ],
);
