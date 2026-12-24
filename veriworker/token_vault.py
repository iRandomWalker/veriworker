"""Reversible PII/PHI TokenVault (Python server & CLI implementation).

Maintains 100% deterministic token-assignment parity with `src/vault/tokenVault.ts`
using the shared `token_vault_patterns.json` specification.
- Preserves all currency amounts, quantities, tax percentages, dates needed for
  reconciliation, and line-item SKUs.
- Replaces sensitive identifiers with indexed tokens (`[PERSON_01]`, `[EMAIL_01]`,
  `[TAXID_01]`, `[IBAN_01]`, `[GOVID_01]`, `[ACCT_01]`, `[PHONE_01]`, `[ADDR_01]`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Dict, List, Pattern, Tuple

PATTERNS_PATH = Path(__file__).with_name("token_vault_patterns.json")
_FLAG_MAP = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}
_EXISTING_TOKEN_RE = re.compile(r"^\[[A-Z]+_\d{2,}\]$")


def load_vault_spec() -> dict:
    with PATTERNS_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


VAULT_SPEC = load_vault_spec()


def _compile_rule(rule: dict) -> Pattern[str]:
    flags = re.ASCII
    for ch in rule.get("flags", ""):
        flags |= _FLAG_MAP[ch]
    return re.compile(rule["pattern"], flags)


COMPILED_RULES: List[Tuple[dict, Pattern[str]]] = [
    (rule, _compile_rule(rule)) for rule in VAULT_SPEC["patterns"]
]


@dataclass
class TokenVaultResult:
    scrubbed_text: str
    forward_map: Dict[str, str] = field(default_factory=dict)
    reverse_map: Dict[str, str] = field(default_factory=dict)
    counts_by_category: Dict[str, int] = field(default_factory=dict)

    @property
    def total_redactions(self) -> int:
        return sum(self.counts_by_category.values())

    def summary_dict(self) -> dict:
        """Safe telemetry summary (NEVER includes forward_map or reverse_map)."""
        return {
            "total_tokenized": self.total_redactions,
            "unique_entities": len(self.reverse_map),
            "by_category": dict(self.counts_by_category),
        }


def tokenize_to_vault(raw_text: str) -> TokenVaultResult:
    """Replace sensitive US & global PII/PHI with deterministic reversible tokens."""
    if not raw_text:
        return TokenVaultResult(scrubbed_text="")

    out = str(raw_text)
    forward_map: Dict[str, str] = {}
    reverse_map: Dict[str, str] = {}
    category_seq: Dict[str, int] = {}
    counts: Dict[str, int] = {}

    def assign_token(category: str, secret_val: str) -> str:
        trimmed = secret_val.strip()
        if not trimmed or _EXISTING_TOKEN_RE.match(trimmed) or ("[" in trimmed and "_" in trimmed and "]" in trimmed):
            return secret_val
        key = f"{category}::{trimmed}"
        tok = forward_map.get(key)
        if tok is None:
            next_idx = category_seq.get(category, 0) + 1
            category_seq[category] = next_idx
            tok = f"[{category}_{next_idx:02d}]"
            forward_map[key] = tok
            reverse_map[tok] = trimmed
        counts[category] = counts.get(category, 0) + 1
        return tok

    for rule, rx in COMPILED_RULES:
        category = str(rule["category"])
        prefix_group = int(rule.get("prefix_group", 0))

        if prefix_group == 1:
            def repl_prefixed(m: "re.Match[str]", _cat: str = category) -> str:
                prefix = m.group(1) or ""
                if (m.re.groups or 0) >= 2:
                    secret = m.group(2) or ""
                else:
                    secret = m.group(0)[len(prefix):]
                tok = assign_token(_cat, secret)
                return f"{prefix}{tok}"

            out = rx.sub(repl_prefixed, out)
        else:
            def repl_whole(m: "re.Match[str]", _cat: str = category) -> str:
                return assign_token(_cat, m.group(0))

            out = rx.sub(repl_whole, out)

    return TokenVaultResult(
        scrubbed_text=out,
        forward_map=forward_map,
        reverse_map=reverse_map,
        counts_by_category=counts,
    )


def detokenize_from_vault(scrubbed_text: str, reverse_map: Dict[str, str]) -> str:
    """Restore original PII values locally using `reverse_map`."""
    if not scrubbed_text or not reverse_map:
        return scrubbed_text
    out = scrubbed_text
    # Replace longer tokens first to avoid partial collisions
    for tok in sorted(reverse_map.keys(), key=len, reverse=True):
        out = out.replace(tok, reverse_map[tok])
    return out


def scrub_residual_pii(text: str) -> str:
    """Defense-in-depth one-way scrub discarding the reverse map immediately."""
    return tokenize_to_vault(text).scrubbed_text
