import { lines, makeFinding, type Rule } from "../types.ts";

const PATTERNS: RegExp[] = [
  /gh[pousr]_[A-Za-z0-9]{20,}/,                       // GitHub tokens
  /github_pat_[A-Za-z0-9_]{20,}/,
  /sk-(?:ant-)?[A-Za-z0-9_-]{20,}/,                   // OpenAI / Anthropic style keys
  /AKIA[0-9A-Z]{16}/,                                 // AWS access key id
  /xox[baprs]-[A-Za-z0-9-]{10,}/,                     // Slack tokens
  /AIza[0-9A-Za-z_-]{30,}/,                           // Google API keys
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
  /(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)\s*["']?\s*[:=]\s*["'][^"'\s${}]{8,}["']/i,
];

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
