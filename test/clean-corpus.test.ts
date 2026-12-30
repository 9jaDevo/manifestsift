import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { scan } from "../src/scanner.ts";

const here = dirname(fileURLToPath(import.meta.url));

// False-positive guard: tricky-but-safe configs/skills must scan clean.
// Localhost HTTP, pinned npx/uvx/git/docker, env references that are not
// credentials, checksum-verified downloads, base64 mentioned (not executed),
// and "do not ignore failing tests" must not fire any rule MS001-MS015.
test("clean corpus fixture produces zero findings", async () => {
  const result = await scan(join(here, "fixtures/clean-corpus"));
  assert.deepEqual(
    result.findings.map((f) => `${f.ruleId} ${f.path}:${f.line ?? ""} ${f.evidence}`),
    [],
  );
});
