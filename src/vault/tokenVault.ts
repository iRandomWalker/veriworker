/**
 * Reversible Client-RAM PII/PHI TokenVault (`@veriworker/core`).
 *
 * Mirrors `veriworker/token_vault.py` with 100% deterministic token assignment parity.
 * `reverseMap` stays inside closure/client RAM and is NEVER transmitted over HTTP.
 */

import type {
  ScrubbedText,
  TokenVaultSession,
  VaultPatternFile,
  VaultRuleSpec,
  WorkerRunResultDTO,
} from "../types/wire.js";

const EXISTING_TOKEN_RE = /^\[[A-Z]+_\d{2,}\]$/;

function pad2(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

export function tokenizeToVault(
  rawText: string,
  spec: VaultPatternFile
): TokenVaultSession {
  if (!rawText) {
    return {
      scrubbedText: "" as ScrubbedText,
      reverseMap: new Map<string, string>(),
      countsByCategory: {},
      totalTokenized: 0,
      uniqueEntities: 0,
    };
  }

  let out = String(rawText);
  const forwardMap = new Map<string, string>();
  const reverseMap = new Map<string, string>();
  const categorySeq = new Map<string, number>();
  const counts: Record<string, number> = {};

  const assignToken = (category: string, secretVal: string): string => {
    const trimmed = secretVal.trim();
    if (
      !trimmed ||
      EXISTING_TOKEN_RE.test(trimmed) ||
      (trimmed.includes("[") && trimmed.includes("_") && trimmed.includes("]"))
    ) {
      return secretVal;
    }
    const key = `${category}::${trimmed}`;
    let tok = forwardMap.get(key);
    if (tok === undefined) {
      const nextIdx = (categorySeq.get(category) ?? 0) + 1;
      categorySeq.set(category, nextIdx);
      tok = `[${category}_${pad2(nextIdx)}]`;
      forwardMap.set(key, tok);
      reverseMap.set(tok, trimmed);
    }
    counts[category] = (counts[category] ?? 0) + 1;
    return tok;
  };

  for (const rule of spec.patterns) {
    const flags = rule.flags.includes("g") ? rule.flags : `${rule.flags}g`;
    const rx = new RegExp(rule.pattern, flags);
    const cat = rule.category;

    if (rule.prefix_group === 1) {
      out = out.replace(rx, (...args: unknown[]) => {
        const fullMatch = String(args[0] ?? "");
        const prefix = String(args[1] ?? "");
        const group2 = typeof args[2] === "string" ? args[2] : fullMatch.slice(prefix.length);
        const tok = assignToken(cat, group2);
        return `${prefix}${tok}`;
      });
    } else {
      out = out.replace(rx, (fullMatch: string) => assignToken(cat, fullMatch));
    }
  }

  let total = 0;
  for (const c of Object.values(counts)) {
    total += c;
  }

  return {
    scrubbedText: out as ScrubbedText,
    reverseMap,
    countsByCategory: counts,
    totalTokenized: total,
    uniqueEntities: reverseMap.size,
  };
}

export function rehydrateTextFromVault(
  scrubbedText: string,
  reverseMap: ReadonlyMap<string, string>
): string {
  if (!scrubbedText || reverseMap.size === 0) {
    return scrubbedText;
  }
  let out = scrubbedText;
  const sortedTokens = Array.from(reverseMap.keys()).sort(
    (a, b) => b.length - a.length
  );
  for (const tok of sortedTokens) {
    const orig = reverseMap.get(tok);
    if (orig !== undefined) {
      out = out.split(tok).join(orig);
    }
  }
  return out;
}

export function rehydrateResultFromVault(
  result: WorkerRunResultDTO,
  reverseMap: ReadonlyMap<string, string>
): WorkerRunResultDTO {
  if (reverseMap.size === 0) {
    return result;
  }
  return {
    ...result,
    headline: rehydrateTextFromVault(result.headline, reverseMap),
    summary: rehydrateTextFromVault(result.summary, reverseMap),
    action_draft: rehydrateTextFromVault(result.action_draft, reverseMap),
    csv_export: rehydrateTextFromVault(result.csv_export, reverseMap),
    findings: result.findings.map((f) => ({
      ...f,
      title: rehydrateTextFromVault(f.title, reverseMap),
      detail: rehydrateTextFromVault(f.detail, reverseMap),
      evidence_quote: rehydrateTextFromVault(f.evidence_quote, reverseMap),
      recommended_fix: rehydrateTextFromVault(f.recommended_fix, reverseMap),
    })),
  };
}

export type { VaultRuleSpec };
