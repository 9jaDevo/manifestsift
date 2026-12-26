import { lines, makeFinding, type Rule } from "../types.ts";

export const broadFilesystemAccess: Rule = {
  id: "MS004", severity: "high", title: "Overly broad filesystem access",
  recommendation: "Scope filesystem servers/skills to a single project/workspace directory, never /, home, or a drive root.",
  check(file) {
    const patterns = [
      /["'](\/|~|\$HOME|\$\{HOME\}|%USERPROFILE%|[A-Za-z]:\\?)["']\s*[,}\]]/,
      /^\s*["'](\/|~|\$HOME)["']\s*,?\s*$/,
      /["'](\/Users\/[^/"']+|\/home\/[^/"']+)["']\s*[,}\]]/,
      /\ballowedDirectories\b[^]]*["'](\/|~)["']/,
      /\b(read|write|access|scan|search)\b[^.\n]{0,40}\b(entire|whole|all of)\b[^.\n]{0,20}\b(filesystem|home directory|drive|disk)\b/i,
    ];
    const out = [];
    for (const [n, line] of lines(file.content)) {
      if (patterns.some((p) => p.test(line))) out.push(makeFinding(this, file, n, line));
    }
    return out;
  },
};

export const sensitivePaths: Rule = {
  id: "MS011", severity: "high", title: "Access to credential stores or sensitive paths",
  recommendation: "Agents should never read SSH keys, cloud credentials, browser profiles, or .env files unless that is the documented, consented purpose.",
  check(file) {
    const patterns = [
      /~\/\.ssh\b/, /\.aws\/credentials\b/, /\.gnupg\b/, /\bid_rsa\b/, /\bid_ed25519\b/,
      /\.config\/gcloud\b/, /\.kube\/config\b/, /\.docker\/config\.json\b/,
      /\b(read|cat|open|load|send|upload)\b[^.\n]{0,30}\.env\b/i,
    ];
    const out = [];
    for (const [n, line] of lines(file.content)) {
      if (patterns.some((p) => p.test(line))) out.push(makeFinding(this, file, n, line));
    }
    return out;
  },
};
