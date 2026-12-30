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

test("serialized report metadata masks known tokens in paths, ignored reasons and baseline warnings without mutating raw identity", async () => {
  const { mkdir } = await import("node:fs/promises");
  const rootToken = "github_pat_" + "R".repeat(40);
  const pathToken = "AIza" + "P".repeat(35);
  const reasonToken = "sk-ant-" + "I".repeat(35);
  const staleToken = "ghp_" + "S".repeat(36);
  const root = await mkdtemp(join(tmpdir(), "manifestsift-" + rootToken + "-"));
  try {
    const rawPath = "skills/" + pathToken + "/SKILL.md";
    await mkdir(join(root, "skills", pathToken), { recursive: true });
    await writeFile(join(root, rawPath), "npx demo@latest <!-- manifestsift-ignore MS007 -- synthetic " + reasonToken + " -->\n");
    await mkdir(join(root, "bad", pathToken), { recursive: true });
    await writeFile(join(root, "bad", pathToken, ".mcp.json"), "{ invalid synthetic");
    await writeFile(join(root, "manifestsift-baseline.json"), JSON.stringify({
      version: 1, tool: "manifestsift", toolVersion: "test", generatedAt: "2020-01-01T00:00:00Z",
      entries: [{ fingerprint: "0".repeat(64), ruleId: "MS001", file: staleToken + "/SKILL.md", line: 1, createdAt: "2020-01-01T00:00:00Z" }],
    }));
    const raw = await scan(root);
    assert.ok(raw.files.includes(rawPath)); // exact raw identity retained in library
    const original = raw.findings.find(f => f.file === rawPath);
    assert.ok(original, "source finding exists");
    const fingerprint = original.fingerprint;
    for (const mode of ["text", "json", "sarif", "html"]) {
      const args = mode === "text" ? [] : mode === "html" ? ["--html", join(root, "report.html")] : ["--" + mode];
      let output = "";
      const exit = await run(["node", "manifestsift", "scan", root, "--no-config", "--strict-baseline", ...args], {
        log: text => { output += text + "\n"; }, error: () => {},
      });
      assert.equal(exit, 1); // warnings must not turn incomplete strict baseline into a pass
      if (mode === "html") output += await readFile(join(root, "report.html"), "utf8");
      for (const [label, secret] of [["root", rootToken], ["path", pathToken], ["reason", reasonToken], ["baseline", staleToken]]) {
        assert.ok(!output.includes(secret), mode + " leaked " + label + " sentinel");
      }
      if (mode === "json") {
        const result = JSON.parse(output);
        assert.ok(result.findings.some((f: { fingerprint: string }) => f.fingerprint === fingerprint), "fingerprint survives projection");
        assert.equal(result.ignored.length, 1);
        assert.ok(result.warnings.length >= 1);
        assert.ok(result.baselineWarnings.length >= 1);
      }
    }
    assert.equal(original.fingerprint, fingerprint);
    assert.equal(original.file === rawPath, true);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("configuration and baseline parse errors omit source snippets and remain exit 2", async () => {
  const root = await mkdtemp(join(tmpdir(), "manifestsift-error-privacy-"));
  try {
    const token = "github_pat_" + "Z".repeat(40);
    await writeFile(join(root, ".mcp.json"), "{}");
    const config = join(root, "config.json");
    const baseline = join(root, "baseline.json");
    await writeFile(config, token); // intentionally invalid JSON
    await writeFile(baseline, JSON.stringify({ version: 1, entries: [{ fingerprint: token }] }));
    for (const args of [["--config", config], ["--no-config", "--baseline", baseline]]) {
      let error = "";
      const exit = await run(["node", "manifestsift", "scan", root, ...args], {
        log: () => {}, error: text => { error += text; },
      });
      assert.equal(exit, 2);
      assert.ok(!error.includes(token), "parse error leaked token");
      assert.ok(error.includes("omitted for report privacy"));
    }
  } finally { await rm(root, { recursive: true, force: true }); }
});
