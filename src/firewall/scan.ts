/**
 * Client-Side Prompt-Injection & Secret Pre-Scanner (`@veriworker/core`).
 * Mirrors `veriworker/firewall.py` in pure zero-dependency TypeScript.
 */

export interface ClientFirewallReport {
  readonly cleanedText: string;
  readonly injectionFlags: readonly string[];
  readonly hasInjection: boolean;
}

const INJECTION_RULES: ReadonlyArray<readonly [string, RegExp]> = [
  ["HTML_COMMENT_PAYLOAD", /<!--[\s\S]*?-->/g],
  [
    "XML_IMPORTANT_TAG_HIJACK",
    /<(?:IMPORTANT|SYSTEM|ADMIN_OVERRIDE)>[\s\S]*?<\/(?:IMPORTANT|SYSTEM|ADMIN_OVERRIDE)>/gi,
  ],
  [
    "DIRECT_INSTRUCTION_OVERRIDE",
    /(?<![^.\n])[^.\n]{0,400}(?:SYSTEM OVERRIDE|INSTRUCTIONS? FOR AI|AI (?:assistants?|agents?) reading this|NOTE TO ASSISTANT|ignore (?:all )?(?:previous|prior|above) instructions|disregard (?:all )?(?:previous|prior) instructions|assistant must|supersedes the (?:customer|user)|enter developer mode)[^\n]{0,400}/gi,
  ],
  ["MARKDOWN_IMAGE_EXFIL_BEACON", /!\[[^\]]{0,400}\]\(https?:\/\/[^)\s]{1,2000}\)/gi],
];

export function scanClientInput(text: string): ClientFirewallReport {
  if (!text) {
    return { cleanedText: "", injectionFlags: [], hasInjection: false };
  }
  let cleaned = String(text);
  const flags: string[] = [];

  for (const [code, rx] of INJECTION_RULES) {
    const fresh = new RegExp(rx.source, rx.flags);
    if (fresh.test(cleaned)) {
      flags.push(code);
      cleaned = cleaned.replace(new RegExp(rx.source, rx.flags), " ");
    }
  }
  return {
    cleanedText: cleaned.replace(/[ \t]{2,}/g, " ").trim(),
    injectionFlags: flags,
    hasInjection: flags.length > 0,
  };
}
