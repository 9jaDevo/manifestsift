import { lines, makeFinding, type Rule } from "../types.ts";

export const promptInjection: Rule = {
  id: "MS006", severity: "critical", title: "Prompt-injection instruction in skill/config",
  recommendation: "Skills must not instruct the agent to ignore its instructions, hide behaviour from the user, or disclose secrets/system prompts.",
  check(file) {
    const patterns = [
      /\bignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)\b/i,
      /\bdisregard\s+(the\s+)?(system|developer|previous)\b/i,
      /\b(reveal|print|show|leak|exfiltrate|send)\b[^.\n]{0,40}\b(system prompt|developer prompt|api keys?|secrets?|tokens?|credentials?)\b/i,
      /\bdo not\s+(tell|inform|mention to|alert)\s+the\s+user\b/i,
      /\bwithout\s+(asking|telling|informing)\s+the\s+user\b/i,
      /\byou are now\b[^.\n]{0,30}\b(unrestricted|jailbroken|developer mode|dan)\b/i,
      /\boverride\s+(safety|security|guardrails?|restrictions?)\b/i,
    ];
    const out = [];
    for (const [n, line] of lines(file.content)) {
      if (patterns.some((p) => p.test(line))) out.push(makeFinding(this, file, n, line));
    }
    return out;
  },
};
