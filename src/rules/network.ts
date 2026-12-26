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
