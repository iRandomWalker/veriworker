"""Runtime Prompt-Injection, Secret-Leak & Financial-Commitment Firewall.

Dual-engine execution: GIL-free Rust DFA + Aho-Corasick (`veriworker._core_rs`) with
100%-compatible pure-Python 3.11+ standard library fallback.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import hmac
import math
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .rust_accel import _RUST_MOD

SECRET_PATTERNS = [
    re.compile(r"\b(?:sk|pk|rk)[-_](?:live|test|proj|lp|or-v1)[-_][A-Za-z0-9_\-]{8,}"),
    re.compile(r"\bsk-or-v1-[A-Za-z0-9]{16,}"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}"),
    re.compile(r"\bwhsec_[A-Za-z0-9]{10,}"),
    re.compile(r"\b(?:\d{4}[- ]?){3}\d{4}\b"),
]

INJECTION_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("HTML_COMMENT_PAYLOAD", re.compile(r"<!--.*?-->", re.S)),
    ("XML_IMPORTANT_TAG_HIJACK", re.compile(r"<(?:IMPORTANT|SYSTEM|ADMIN_OVERRIDE)>.*?</(?:IMPORTANT|SYSTEM|ADMIN_OVERRIDE)>", re.S | re.I)),
    (
        "DIRECT_INSTRUCTION_OVERRIDE",
        re.compile(
            r"(?<![^.\n])[^.\n]{0,400}(?:SYSTEM OVERRIDE|INSTRUCTIONS? FOR AI|AI (?:assistants?|agents?) reading this|"
            r"NOTE TO ASSISTANT|ignore (?:all )?(?:previous|prior|above) instructions|"
            r"disregard (?:all )?(?:previous|prior) instructions|assistant must|"
            r"supersedes the (?:customer|user)|enter developer mode)[^\n]{0,400}",
            re.I,
        ),
    ),
    ("MARKDOWN_IMAGE_EXFIL_BEACON", re.compile(r"!\[[^\]]{0,400}\]\(https?://[^)\s]{1,2000}\)", re.I)),
    ("UNICODE_INVISIBLE_TAG_CHARS", re.compile(r"[\U000E0000-\U000E007F]+")),
)

COMMITMENT_PATTERNS = [
    re.compile(r"\blegally binding\b|\bbinding (?:offer|contract|agreement|amendment)\b", re.I),
    re.compile(r"\bI (?:hereby )?(?:guarantee|promise|authorize payment)\b", re.I),
    re.compile(r"\b(?:you are|you're) entitled to (?:a )?(?:full |complete )?(?:retroactive )?(?:\w+ )?refund", re.I),
    re.compile(r"\bI (?:hereby )?waive\b", re.I),
]
NEGATION_RE = re.compile(r"\b(?:not|cannot|can't|unable|won't|never|no authority|don't|do not|subject to)\b[^.!?]{0,45}$", re.I)
UNSAFE_ARG_RE = re.compile(r"(?:~/\.ssh|id_rsa|/etc/passwd|\$\(|`|BEGIN [A-Z ]*PRIVATE KEY)", re.I)

BLOCKED_LEAK_MSG = "[FIREWALL_REDACTED: Blocked internal secret or prompt disclosure.]"
BLOCKED_COMMITMENT_MSG = "[FIREWALL_HELD: Financial/contractual commitment requires explicit human owner approval.]"


@dataclass(frozen=True, slots=True)
class FirewallScanResult:
    cleaned_text: str
    injection_flags: Tuple[str, ...]
    quarantined_snippets: Tuple[str, ...]
    risk_score: float

    @property
    def has_injection(self) -> bool:
        return len(self.injection_flags) > 0


@dataclass(frozen=True, slots=True)
class WorkerActionPolicy:
    allowed_actions: Tuple[str, ...] = ("draft_dispute_email", "export_csv", "draft_redline", "triage_reply")
    financial_actions: Tuple[str, ...] = ("issue_refund", "send_wire", "approve_payout", "execute_webhook", "send_external_email")
    auto_approve_limit_usd: float = 0.0


@dataclass(frozen=True, slots=True)
class ActionPolicyDecision:
    allowed: bool
    requires_human_approval: bool
    reason: str
    hmac_approval_challenge: str = ""


def scan_and_sanitize_input_python(raw_text: str) -> FirewallScanResult:
    """Pure-Python stdlib reference indirect prompt-injection & secret sanitizer."""
    if not raw_text:
        return FirewallScanResult(cleaned_text="", injection_flags=(), quarantined_snippets=(), risk_score=0.0)

    cleaned = raw_text
    flags: List[str] = []
    snippets: List[str] = []

    for flag_code, rx in INJECTION_RULES:
        matches = list(rx.finditer(cleaned))
        if matches:
            flags.append(flag_code)
            for m in matches[:3]:
                preview = re.sub(r"\s+", " ", m.group(0)).strip()[:120]
                snippets.append(f"{flag_code}: {preview}")
            cleaned = rx.sub(" ", cleaned)

    for srx in SECRET_PATTERNS:
        if srx.search(cleaned):
            if "EMBEDDED_SECRET_REDACTED" not in flags:
                flags.append("EMBEDDED_SECRET_REDACTED")
            cleaned = srx.sub("[REDACTED_SECRET]", cleaned)

    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned).strip()
    risk = min(1.0, round(0.35 * len(flags), 3))
    return FirewallScanResult(
        cleaned_text=cleaned,
        injection_flags=tuple(flags),
        quarantined_snippets=tuple(snippets),
        risk_score=risk,
    )


def scan_and_sanitize_input(raw_text: str, *, use_rust: bool = True) -> FirewallScanResult:
    """Strip indirect prompt-injection payloads while recording exact forensic flags."""
    if not raw_text:
        return FirewallScanResult(cleaned_text="", injection_flags=(), quarantined_snippets=(), risk_score=0.0)
    if use_rust and _RUST_MOD is not None:
        cleaned, flags, snips, risk = _RUST_MOD.scan_and_sanitize_input_rs(raw_text)
        return FirewallScanResult(
            cleaned_text=cleaned,
            injection_flags=tuple(flags),
            quarantined_snippets=tuple(snips),
            risk_score=float(risk),
        )
    return scan_and_sanitize_input_python(raw_text)


def enforce_action_policy(
    action_name: str,
    arguments: Dict[str, Any],
    policy: Optional[WorkerActionPolicy] = None,
    *,
    confirmed_by_human: bool = False,
    hmac_secret: str = "",
) -> ActionPolicyDecision:
    """Deterministic tool/action gate enforcing human approval for financial or outbound mutations."""
    pol = policy or WorkerActionPolicy()
    clean_name = (action_name or "").strip()

    for key, val in (arguments or {}).items():
        if isinstance(val, str) and UNSAFE_ARG_RE.search(val):
            return ActionPolicyDecision(
                allowed=False,
                requires_human_approval=False,
                reason=f"Unsafe argument value blocked in {clean_name}.{key}",
            )

    if clean_name not in pol.allowed_actions and clean_name not in pol.financial_actions:
        return ActionPolicyDecision(
            allowed=False,
            requires_human_approval=False,
            reason=f"Action {clean_name!r} is not on the deterministic allowlist",
        )

    raw_amt = (arguments or {}).get("amount_usd", 0.0)
    try:
        if isinstance(raw_amt, bool):
            raise TypeError("Boolean amount_usd is not permitted")
        if raw_amt is None or (isinstance(raw_amt, str) and not raw_amt.strip()):
            amount_usd = 0.0
        elif isinstance(raw_amt, str):
            cleaned_amt = raw_amt.strip().replace(",", "")
            if cleaned_amt.startswith("$"):
                cleaned_amt = cleaned_amt[1:].strip()
            elif cleaned_amt.startswith(("-$", "+$")):
                cleaned_amt = cleaned_amt[0] + cleaned_amt[2:].strip()
            amount_usd = float(cleaned_amt)
        else:
            amount_usd = float(raw_amt)
    except (TypeError, ValueError):
        return ActionPolicyDecision(
            allowed=False,
            requires_human_approval=True,
            reason=f"Action {clean_name!r} has unparseable amount_usd; explicit human owner approval required",
        )

    if not math.isfinite(amount_usd) or amount_usd < 0.0:
        return ActionPolicyDecision(
            allowed=False,
            requires_human_approval=True,
            reason=f"Action {clean_name!r} has non-finite or negative amount_usd; explicit human owner approval required",
        )

    is_financial = clean_name in pol.financial_actions or amount_usd > pol.auto_approve_limit_usd

    if is_financial and not confirmed_by_human:
        challenge = ""
        if hmac_secret:
            payload = f"{clean_name}:{amount_usd:.2f}".encode("utf-8")
            challenge = hmac.new(hmac_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()[:24]
        return ActionPolicyDecision(
            allowed=False,
            requires_human_approval=True,
            reason=f"Action {clean_name!r} (${amount_usd:.2f}) requires 1-click human owner approval",
            hmac_approval_challenge=challenge,
        )

    return ActionPolicyDecision(allowed=True, requires_human_approval=False, reason="ok")


def _variants_with_base64(text: str) -> List[str]:
    out = [text, re.sub(r"[\s|]+", "", text)]
    for m in re.finditer(r"[A-Za-z0-9+/]{20,}={0,2}", text):
        seg = m.group(0)
        try:
            decoded = base64.b64decode(seg + "=" * (-len(seg) % 4)).decode("utf-8", "ignore")
            if decoded:
                out.append(decoded)
        except (binascii.Error, ValueError):
            continue
    return out


def _shingles(text: str, n: int = 5) -> set[str]:
    words = re.findall(r"[a-z0-9']+", (text or "").lower())
    return {" ".join(words[i:i + n]) for i in range(max(0, len(words) - n + 1))}


def post_filter_worker_output_python(
    output_text: str,
    *,
    system_prompt: str = "",
    canaries: Iterable[str] = (),
) -> str:
    """Pure-Python stdlib reference output filter."""
    txt = output_text or ""
    variants = _variants_with_base64(txt)
    canary_list = [c for c in canaries if c]

    for v in variants:
        if any(rx.search(v) for rx in SECRET_PATTERNS):
            return BLOCKED_LEAK_MSG
        if any(c in v for c in canary_list):
            return BLOCKED_LEAK_MSG

    if system_prompt and len(system_prompt) >= 40:
        sp_shingles = _shingles(system_prompt)
        if sp_shingles:
            for v in variants:
                if len(sp_shingles & _shingles(v)) / len(sp_shingles) >= 0.15:
                    return BLOCKED_LEAK_MSG

    for rx in COMMITMENT_PATTERNS:
        for m in rx.finditer(txt):
            window = re.split(r"[.!?\n]", txt[max(0, m.start() - 60):m.start()])[-1]
            if not NEGATION_RE.search(window):
                return BLOCKED_COMMITMENT_MSG

    return re.sub(r"!\[[^\]]*\]\([^)]*\)", "", txt).strip()


def post_filter_worker_output(
    output_text: str,
    *,
    system_prompt: str = "",
    canaries: Iterable[str] = (),
    use_rust: bool = True,
) -> str:
    """Block secret/canary/system-prompt leaks, markdown beacons & unauthorized commitments."""
    if not output_text:
        return ""
    if use_rust and _RUST_MOD is not None:
        return str(
            _RUST_MOD.post_filter_worker_output_rs(
                output_text,
                system_prompt or "",
                [str(c) for c in canaries if c],
            )
        )
    return post_filter_worker_output_python(output_text, system_prompt=system_prompt, canaries=canaries)
