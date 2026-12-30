/** Shared known secret shapes for detection and evidence sanitization.
 * These are heuristics, not a general secret detector. Keep the detector
 * and sanitizer tied to the same definitions.
 */
export const TOKEN_PATTERNS: ReadonlyArray<RegExp> = [
  /gh[pousr]_[A-Za-z0-9]{20,}/,
  /github_pat_[A-Za-z0-9_]{20,}/,
  /sk-(?:ant-)?[A-Za-z0-9_-]{20,}/,
  /AKIA[0-9A-Z]{16}/,
  /xox[baprs]-[A-Za-z0-9-]{10,}/,
  /AIza[0-9A-Za-z_-]{30,}/,
];

export const PRIVATE_KEY_HEADER = /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/;
export const GENERIC_SECRET = /(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)\s*["']?\s*[:=]\s*["'][^"'\s${}]{8,}["']/i;

export function redactKnownTokens(text: string): string {
  let result = text;
  for (const pattern of TOKEN_PATTERNS) {
    result = result.replace(new RegExp(pattern.source, "g"), "[redacted]");
  }
  return result;
}
