/**
 * Client-Side Prompt-Injection & Secret Pre-Scanner (`@veriworker/core`).
 * Mirrors `veriworker/firewall.py` in pure zero-dependency TypeScript.
 */

export interface ClientFirewallReport {
  readonly cleanedText: string;
  readonly injectionFlags: readonly string[];
  readonly hasInjection: boolean;
}

const SECRET_PATTERNS: readonly RegExp[] = [
  /\b(?:sk|pk|rk)[-_](?:live|test|proj|lp|or-v1)[-_][A-Za-z0-9_-]{8,}/g,
  /\bsk-or-v1-[A-Za-z0-9]{16,}/g,
  /\bsk-[A-Za-z0-9]{20,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bxox[abpr]-[A-Za-z0-9-]{10,}/g,
  /\bAIza[0-9A-Za-z_-]{20,}/g,
  /\bwhsec_[A-Za-z0-9]{10,}/g,
  /\b(?:\d{4}[- ]?){3}\d{4}\b/g,
];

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
  ["UNICODE_INVISIBLE_TAG_CHARS", /[\u{E0000}-\u{E007F}]+/gu],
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
  for (const srx of SECRET_PATTERNS) {
    const freshSecret = new RegExp(srx.source, srx.flags);
    if (freshSecret.test(cleaned)) {
      if (!flags.includes("EMBEDDED_SECRET_REDACTED")) {
        flags.push("EMBEDDED_SECRET_REDACTED");
      }
      cleaned = cleaned.replace(new RegExp(srx.source, srx.flags), "[REDACTED_SECRET]");
    }
  }
  return {
    cleanedText: cleaned.replace(/[ \t]{2,}/g, " ").trim(),
    injectionFlags: flags,
    hasInjection: flags.length > 0,
  };
}
