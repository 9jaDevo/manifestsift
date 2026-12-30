import { lines, makeFinding, type Rule } from "../types.ts";

import { TOKEN_PATTERNS, PRIVATE_KEY_HEADER, GENERIC_SECRET } from "../secret-patterns.ts";

const PATTERNS: ReadonlyArray<RegExp> = [...TOKEN_PATTERNS, PRIVATE_KEY_HEADER, GENERIC_SECRET];

export const hardcodedSecret: Rule = {
  id: "MS001", severity: "critical", title: "Hardcoded secret or token",
  recommendation: "Remove the secret, rotate it, and reference it via an environment variable the user sets themselves.",
  check(file) {
    const out = [];
    for (const [n, line] of lines(file.content)) {
      if (PATTERNS.some((p) => p.test(line))) out.push(makeFinding(this, file, n, line));
    }
    return out;
  },
};

export const envSecretPassthrough: Rule = {
  id: "MS008", severity: "high", title: "Secret environment variable passed to MCP server",
  recommendation: "Only pass the minimum env vars the server needs; never forward cloud/CI credentials to a third-party server.",
  kinds: ["mcp-config"],
  check(file) {
    const out = [];
    const risky = /\b(AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|GITHUB_TOKEN|GH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|GOOGLE_APPLICATION_CREDENTIALS|SSH_AUTH_SOCK|NPM_TOKEN)\b/;
    for (const [n, line] of lines(file.content)) {
      if (risky.test(line) && /["']?\s*:/.test(line)) out.push(makeFinding(this, file, n, line));
    }
    return out;
  },
};
