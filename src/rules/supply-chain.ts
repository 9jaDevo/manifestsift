import { lines, makeFinding, type Rule } from "../types.ts";

export const unpinnedPackage: Rule = {
  id: "MS007", severity: "medium", title: "Unpinned package executed via npx/uvx/pipx",
  recommendation: "Pin an exact version (e.g. package@1.2.3) so a compromised or breaking release cannot silently run with agent privileges.",
  check(file) {
    const out = [];
    // "npx", "-y", "some-package"  |  npx -y some-package@latest  |  uvx some-package
    const re = /\b(npx|uvx|pipx|bunx|pnpm\s+dlx|yarn\s+dlx)\b\s+(?:-y\s+|--yes\s+)?["']?(@?[a-zA-Z0-9._/-]+(?:@[a-zA-Z0-9._-]+)?)/g;
    // MCP configs split command/args: "command": "npx", "args": ["-y", "pkg@latest"]
    const argsRe = /["']-y["']\s*,\s*["'](@?[a-zA-Z0-9._/-]+(?:@[a-zA-Z0-9._-]+)?)["']/g;
    const latestRe = /["'](@?[a-zA-Z0-9._/-]+@latest)["']/g;
    for (const [n, line] of lines(file.content)) {
      const seen = new Set<string>();
      const matches = [...line.matchAll(re), ...line.matchAll(argsRe), ...line.matchAll(latestRe)]
        .filter((m) => { const k = m[2] ?? m[1]; if (seen.has(k)) return false; seen.add(k); return true; });
      for (const m of matches) {
        const pkg = m[2] ?? m[1];
        const version = pkg.startsWith("@")
          ? pkg.split("@")[2]           // @scope/name@version
          : pkg.split("@")[1];          // name@version
        const pinned = version && /^\d+\.\d+\.\d+/.test(version);
        if (!pinned) out.push(makeFinding(this, file, n, line));
      }
    }
    return out;
  },
};

export const floatingDockerTag: Rule = {
  id: "MS013", severity: "low", title: "Docker image without pinned tag/digest",
  recommendation: "Pin MCP server images by version tag or digest, not :latest / implicit latest.",
  kinds: ["mcp-config"],
  check(file) {
    const out = [];
    for (const [n, line] of lines(file.content)) {
      if (/\bdocker\b/.test(line) && /["'][a-z0-9._/-]+(:latest)?["']/.test(line)
          && !/:[0-9]+\.[0-9]+/.test(line) && !/@sha256:/.test(line)
          && /\brun\b/.test(file.content)) {
        out.push(makeFinding(this, file, n, line));
      }
    }
    return out;
  },
};
