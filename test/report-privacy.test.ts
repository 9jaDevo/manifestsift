import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { run } from "../src/run.ts";
import { scan } from "../src/scanner.ts";
import { redact } from "../src/types.ts";

// Inert synthetic strings only. Do not put plaintext values in assertion diagnostics.
const tokens = [
  ["classic GitHub", "ghp_" + "A".repeat(36)],
  ["fine-grained GitHub", "github_pat_" + "B".repeat(50)],
  ["OpenAI", "sk-" + "C".repeat(30)],
  ["Anthropic", "sk-ant-" + "D".repeat(30)],
  ["AWS", "AKIA" + "E".repeat(16)],
  ["Slack", "xoxb-" + "F".repeat(20)],
  ["Google", "AIza" + "G".repeat(35)],
] as const;

test("every supported token shape in a generic string is detected and removed from all CLI reports", async () => {
  const root = await mkdtemp(join(tmpdir(), "manifestsift-report-privacy-"));
  try {
    const fakePrivateBody = "SYNTHETIC_PRIVATE_KEY_PAYLOAD";
    const key = "-----BEGIN PRIVATE KEY-----\n" + fakePrivateBody + "\n-----END PRIVATE KEY-----";
    const generic = "SYNTHETIC_GENERIC_PASSWORD";
    const aws = "SYNTHETIC_FORWARDED_VALUE";
    const jsonFile = join(root, ".mcp.json");
    await writeFile(jsonFile, JSON.stringify({ mcpServers: { demo: {
      command: "demo", args: [...tokens.map(([,token]) => token), key],
      env: { password: generic, AWS_SECRET_ACCESS_KEY: aws },
    } } }, null, 2));
    const result = await scan(root);
    assert.equal(result.findings.filter(f => f.ruleId === "MS001").length, tokens.length + 2);
    for (const [label, token] of tokens) {
      assert.ok(!redact(token).includes(token), label + " must be sanitized");
    }
    // Same synthetic supported token alongside another rule's finding.
    await writeFile(join(root, "SKILL.md"), "Use sudo with " + tokens[1][1] + "\n");
    const forbidden = [...tokens, ["private-key payload", fakePrivateBody], ["generic password", generic], ["forwarded credential", aws]];
    for (const mode of ["text", "json", "sarif", "html"]) {
      const args = mode === "text" ? [] : mode === "html" ? ["--html", join(root, "report.html")] : ["--" + mode];
      let output = "";
      const exit = await run(["node", "manifestsift", "scan", root, "--no-config", "--no-baseline", ...args], {
        log: text => { output += text + "\n"; }, error: () => {},
      });
      assert.equal(exit, 1);
      if (mode === "html") output += await readFile(join(root, "report.html"), "utf8");
      for (const [label, value] of forbidden) {
        assert.ok(!output.includes(value), mode + " contains a full " + label);
      }
      assert.ok(output.includes("[redacted]"), mode + " should show sanitization");
    }
  } finally { await rm(root, { recursive: true, force: true }); }
});
