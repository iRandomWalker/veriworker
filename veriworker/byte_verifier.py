"""Fail-Closed Byte/Character-Offset & `Decimal` Grounding Verifier.

Adapted from `PitSignal` (`pitsignal/extraction/verifier.py`) and extended with
`DECIMAL_FORMULA` verification over span-verified variable bindings.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from decimal import Decimal
from typing import Any, Dict, Mapping, Optional

from .locale_num import extract_locale_numbers
from .math_sandbox import evaluate_verified_formula


@dataclass(frozen=True, slots=True)
class EvidenceClaim:
    field_name: str
    extracted_value: str
    derivation_mode: str = "SPAN_QUOTE"  # 'SPAN_QUOTE' | 'DECIMAL_FORMULA'
    numeric_value: Optional[Decimal] = None
    currency_or_unit: str = "USD"
    evidence_quote: str = ""
    start_char: int = -1
    end_char: int = -1
    decimal_formula: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if self.numeric_value is not None:
            d["numeric_value"] = str(self.numeric_value)
        return d


@dataclass(frozen=True, slots=True)
class SpanVerificationOutcome:
    is_verified: bool
    status: str  # 'VERIFIED' | 'REJECTED_UNGROUNDED'
    rejection_reason: Optional[str] = None
    computed_decimal: Optional[Decimal] = None


def verify_claim_span(
    source_text: str,
    claim: EvidenceClaim,
    *,
    verified_bindings: Optional[Mapping[str, Decimal]] = None,
    decimal_tolerance: Decimal = Decimal("0.01"),
    min_quote_chars: int = 2,
) -> SpanVerificationOutcome:
    """Verify an extracted claim either by exact slice identity or by AST `Decimal` formula."""
    if claim.numeric_value is not None and (
        isinstance(claim.numeric_value, bool) or not claim.numeric_value.is_finite()
    ):
        return SpanVerificationOutcome(
            is_verified=False,
            status="REJECTED_UNGROUNDED",
            rejection_reason="non_finite_numeric_target",
        )

    if claim.derivation_mode == "DECIMAL_FORMULA":
        if claim.numeric_value is None or not claim.decimal_formula:
            return SpanVerificationOutcome(
                is_verified=False,
                status="REJECTED_UNGROUNDED",
                rejection_reason="missing_formula_or_numeric_target",
            )
        eval_res = evaluate_verified_formula(claim.decimal_formula, verified_bindings or {})
        if not eval_res.ok or eval_res.value is None:
            return SpanVerificationOutcome(
                is_verified=False,
                status="REJECTED_UNGROUNDED",
                rejection_reason=f"formula_eval_failed:{eval_res.error}",
            )
        if abs(eval_res.value - claim.numeric_value) > decimal_tolerance:
            return SpanVerificationOutcome(
                is_verified=False,
                status="REJECTED_UNGROUNDED",
                rejection_reason=f"formula_value_mismatch:expected={eval_res.value}:claimed={claim.numeric_value}",
                computed_decimal=eval_res.value,
            )
        return SpanVerificationOutcome(
            is_verified=True,
            status="VERIFIED",
            rejection_reason=None,
            computed_decimal=eval_res.value,
        )

    if claim.derivation_mode != "SPAN_QUOTE":
        return SpanVerificationOutcome(
            is_verified=False,
            status="REJECTED_UNGROUNDED",
            rejection_reason=f"unknown_derivation_mode:{claim.derivation_mode}",
        )

    if not source_text:
        return SpanVerificationOutcome(
            is_verified=False,
            status="REJECTED_UNGROUNDED",
            rejection_reason="empty_source_text",
        )

    start = claim.start_char
    end = claim.end_char
    quote = claim.evidence_quote

    if isinstance(start, bool) or isinstance(end, bool) or not isinstance(start, int) or not isinstance(end, int):
        return SpanVerificationOutcome(
            is_verified=False,
            status="REJECTED_UNGROUNDED",
            rejection_reason="non_integer_offsets",
        )
    if start < 0 or end <= start or end > len(source_text):
        return SpanVerificationOutcome(
            is_verified=False,
            status="REJECTED_UNGROUNDED",
            rejection_reason=f"out_of_bounds_offsets:{start}:{end}:len={len(source_text)}",
        )
    if not quote or len(quote.strip()) < min_quote_chars:
        return SpanVerificationOutcome(
            is_verified=False,
            status="REJECTED_UNGROUNDED",
            rejection_reason="quote_too_short",
        )
    if source_text[start:end] != quote:
        return SpanVerificationOutcome(
            is_verified=False,
            status="REJECTED_UNGROUNDED",
            rejection_reason="slice_mismatch_against_source_text",
        )

    if claim.numeric_value is not None:
        parsed_nums = extract_locale_numbers(quote, default_currency=claim.currency_or_unit)
        matched = any(abs(val - claim.numeric_value) <= decimal_tolerance for val, _, _, _ in parsed_nums)
        if not matched:
            found_vals = [str(v) for v, _, _, _ in parsed_nums]
            return SpanVerificationOutcome(
                is_verified=False,
                status="REJECTED_UNGROUNDED",
                rejection_reason=f"numeric_value_not_in_quote:claimed={claim.numeric_value}:found={found_vals}",
            )

    return SpanVerificationOutcome(
        is_verified=True,
        status="VERIFIED",
        rejection_reason=None,
        computed_decimal=claim.numeric_value,
    )
