import { execFile } from "node:child_process";
import { realpath } from "node:fs/promises";
import { relative, resolve, sep } from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export class ChangedFilesError extends Error {}

export type GitRunner = (args: string[], cwd: string) => Promise<string>;

const defaultRunner: GitRunner = async (args, cwd) => {
  const { stdout } = await execFileAsync("git", args, { cwd, maxBuffer: 16 * 1024 * 1024 });
  return stdout;
};

/**
 * Files changed relative to a git ref (default HEAD), returned as POSIX
 * paths relative to the scan root. Uses `git diff --name-only <ref>`,
 * which covers staged and unstaged changes to tracked files; brand-new
 * untracked files are not included (commit or `git add` them first, or
 * scan without --changed-only). Throws ChangedFilesError with a clear
 * message outside a git repository or for an unknown ref.
 */
export async function changedFiles(
  root: string,
  ref = "HEAD",
  runner: GitRunner = defaultRunner,
): Promise<string[]> {
  let absRoot: string;
  let repoRoot: string;
  try {
    absRoot = await realpath(resolve(root));
    repoRoot = await realpath((await runner(["rev-parse", "--show-toplevel"], absRoot)).trim());
  } catch {
    throw new ChangedFilesError(
      `--changed-only needs a git repository, but "${root}" is not inside one (or git is not installed). `
      + `Run inside a checkout, or drop --changed-only.`,
    );
  }
  let out: string;
  try {
    out = await runner(["diff", "--name-only", "-z", ref, "--"], repoRoot);
  } catch (err) {
    throw new ChangedFilesError(
      `git diff --name-only ${ref} failed — is "${ref}" a valid ref? (${err instanceof Error ? err.message.split("\n")[0] : String(err)})`,
    );
  }
  const prefix = relative(repoRoot, absRoot).split(sep).join("/");
  return out.split("\0").filter(Boolean)
    .filter((p) => prefix === "" || p === prefix || p.startsWith(`${prefix}/`))
    .map((p) => (prefix === "" ? p : p.slice(prefix.length + 1)))
    .filter((p) => p.length > 0)
    .sort();
}
