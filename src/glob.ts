/**
 * Minimal glob matching for exclude patterns — zero dependencies.
 * Supports `**` (any number of path segments), `*` (within a segment)
 * and `?` (single non-separator character). Patterns without glob
 * characters keep the historical prefix semantics: `test` excludes
 * `test` itself and everything under `test/`.
 */
export function matchGlob(pattern: string, path: string): boolean {
  const pat = pattern.replace(/\\/g, "/").replace(/^\.\//, "");
  const target = path.replace(/\\/g, "/").replace(/^\.\//, "");
  if (!/[*?]/.test(pat)) {
    return target === pat || target.startsWith(pat.replace(/\/?$/, "/"));
  }
  let re = "^";
  for (let i = 0; i < pat.length; i++) {
    const c = pat[i];
    if (c === "*") {
      if (pat[i + 1] === "*") {
        // `**/` matches zero or more leading segments; bare `**` matches all.
        if (pat[i + 2] === "/") { re += "(?:.*/)?"; i += 2; }
        else { re += ".*"; i += 1; }
      } else {
        re += "[^/]*";
      }
    } else if (c === "?") {
      re += "[^/]";
    } else {
      re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    }
  }
  re += "$";
  return new RegExp(re).test(target);
}

export function isExcluded(relPosix: string, excludes: string[]): boolean {
  return excludes.some((ex) => matchGlob(ex, relPosix));
}
