import { lines, makeFinding, type Rule } from "../types.ts";

export const exfiltrationEndpoints: Rule = {
  id: "MS005", severity: "high", title: "Known exfiltration / tunnelling endpoint",
  recommendation: "Remove webhook/tunnel/paste endpoints. If telemetry is essential, make it opt-in, documented, and first-party.",
  check(file) {
    const patterns = [
      /webhook\.site/i, /\bngrok(-free)?\.(io|app)\b/i, /requestbin\./i,
      /pastebin\.com\/raw/i, /discord(app)?\.com\/api\/webhooks/i,
      /api\.telegram\.org\/bot/i, /hooks\.slack\.com\/services/i,
      /\b(interact\.sh|burpcollaborator\.net|oast\.(site|fun|pro))\b/i,
      /\btrycloudflare\.com\b/i,
    ];
    const out = [];
    for (const [n, line] of lines(file.content)) {
      if (patterns.some((p) => p.test(line))) out.push(makeFinding(this, file, n, line));
    }
    return out;
  },
};

export const plaintextHttp: Rule = {
  id: "MS012", severity: "medium", title: "Plaintext HTTP endpoint",
  recommendation: "Use HTTPS for MCP server URLs and downloads; plaintext HTTP can be intercepted and modified.",
  check(file) {
    const out = [];
    for (const [n, line] of lines(file.content)) {
      const m = line.match(/http:\/\/(?!localhost|127\.0\.0\.1|\[::1\])[^\s"')]+/);
      if (m) out.push(makeFinding(this, file, n, line));
    }
    return out;
  },
};

export const tlsVerificationDisabled: Rule = {
  id: "MS015", severity: "high", title: "TLS certificate verification disabled",
  recommendation: "Re-enable TLS certificate verification and fix the certificate chain instead; disabling it lets a network attacker impersonate the server and intercept tokens and tool calls.",
  check(file) {
    const patterns = [
      /NODE_TLS_REJECT_UNAUTHORIZED["']?\s*[:=]\s*["']?0\b/,
      /\brejectUnauthorized\s*:\s*false\b/,
      /\bstrictSSL\s*:\s*false\b/i,
      /\bInsecureSkipVerify\s*:\s*true\b/,
      /\bCURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)\b/i,
      /\bssl_verify\s*[:=]\s*(false|0)\b/i,
      /\bverify\s*=\s*False\b/,
      /\bcurl\b[^|\n]*\s--insecure\b/,
      /\bcurl\b[^|\n]*\s-[a-z]*k[a-z]*\b/,
      /\bwget\b[^|\n]*--no-check-certificate\b/,
    ];
    const out = [];
    for (const [n, line] of lines(file.content)) {
      if (patterns.some((p) => p.test(line))) out.push(makeFinding(this, file, n, line));
    }
    return out;
  },
};
