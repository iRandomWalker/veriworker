"""Global multi-currency & multi-locale Decimal number parser (`8.5B` global user support).

Dual-engine execution: GIL-free Rust DFA + `i128` normalizer (`veriworker._core_rs`) with
100%-compatible pure-Python `Decimal` fallback.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import re
from typing import List, Optional, Tuple

from .rust_accel import _RUST_MOD

SYMBOL_TO_CURRENCY = {
    "$": "USD",
    "US$": "USD",
    "CA$": "CAD",
    "C$": "CAD",
    "A$": "AUD",
    "AU$": "AUD",
    "S$": "SGD",
    "MX$": "MXN",
    "€": "EUR",
    "£": "GBP",
    "₹": "INR",
    "R$": "BRL",
    "₦": "NGN",
    "₱": "PHP",
    "¥": "JPY",
    "₩": "KRW",
    "CHF": "CHF",
    "KES": "KES",
    "MXN": "MXN",
    "CAD": "CAD",
    "AUD": "AUD",
    "SGD": "SGD",
    "KRW": "KRW",
    "USD": "USD",
    "EUR": "EUR",
    "GBP": "GBP",
    "INR": "INR",
    "BRL": "BRL",
    "NGN": "NGN",
    "PHP": "PHP",
    "JPY": "JPY",
}

_CURRENCY_PREFIX_RE = re.compile(
    r"^\s*(\()?\s*([-+])?\s*(US\$|CA\$|AU\$|MX\$|R\$|A\$|S\$|C\$|CHF|USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|KES|MXN|CAD|AUD|SGD|KRW|[$€£₹₦₱¥₩])?\s*([-+])?\s*"
    r"([0-9][0-9.,' \u00A0]*[0-9]|[0-9]+)"
    r"\s*(USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|CHF|KES|MXN|CAD|AUD|SGD|KRW|[$€£₹₦₱¥₩])?\s*(\))?\s*$"
)

_SPAN_NUM_RE = re.compile(
    r"(?:(?<![\w\d])[-+]\s*)?"
    r"(?:(?:US\$|CA\$|AU\$|MX\$|R\$|A\$|S\$|C\$|CHF|USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|KES|MXN|CAD|AUD|SGD|KRW|[$€£₹₦₱¥₩])\s*)?"
    r"[-+]?(?:\d{1,3}(?:,\d{2})*,\d{3}(?:\.\d+)?|\d{1,3}(?:[.,' \u00A0]\d{3})+(?:[.,]\d+)?|\d+(?:[.,]\d+)?)"
    r"(?:\s*(?:USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|CHF|KES|MXN|CAD|AUD|SGD|KRW|[$€£₹₦₱¥₩]))?"
)


@dataclass(frozen=True, slots=True)
class ParsedCurrencyNumber:
    amount: Decimal
    currency: str
    raw_token: str


def _normalize_numeric_body(raw_digits: str) -> Decimal:
    cleaned = raw_digits.replace("\u00A0", " ").replace("'", "").strip().replace(" ", "")
    has_dot = "." in cleaned
    has_comma = "," in cleaned

    if has_dot and has_comma:
        last_dot = cleaned.rfind(".")
        last_comma = cleaned.rfind(",")
        if last_comma > last_dot:
            normalized = cleaned.replace(".", "").replace(",", ".")
        else:
            normalized = cleaned.replace(",", "")
    elif has_comma and not has_dot:
        parts = cleaned.split(",")
        if len(parts) == 2 and parts[0] == "0":
            normalized = "0." + parts[1]
        elif len(parts) == 2 and len(parts[1]) != 3:
            normalized = cleaned.replace(",", ".")
        else:
            normalized = cleaned.replace(",", "")
    elif has_dot and not has_comma:
        parts = cleaned.split(".")
        if len(parts) > 2:
            normalized = cleaned.replace(".", "")
        else:
            normalized = cleaned
    else:
        normalized = cleaned

    return Decimal(normalized)


def parse_currency_amount_python(raw: str, default_currency: str = "USD") -> Optional[ParsedCurrencyNumber]:
    """Pure-Python stdlib reference currency parser."""
    if not raw or not raw.strip():
        return None
    m = _CURRENCY_PREFIX_RE.match(raw.strip())
    if not m:
        return None
    open_paren, sign_ch, pre_sym, inner_sign_ch, body, post_sym, close_paren = m.groups()
    if bool(open_paren) != bool(close_paren):
        return None
    if sign_ch and inner_sign_ch:
        return None
    try:
        val = _normalize_numeric_body(body)
    except (InvalidOperation, ValueError):
        return None

    eff_sign = sign_ch or inner_sign_ch
    is_neg = (eff_sign == "-") or bool(open_paren and close_paren)
    if is_neg:
        val = -abs(val)

    sym = (pre_sym or post_sym or "").strip()
    currency = SYMBOL_TO_CURRENCY.get(sym, default_currency if default_currency != "AUTO" else "USD")
    return ParsedCurrencyNumber(amount=val, currency=currency, raw_token=raw.strip())


def parse_currency_amount(raw: str, default_currency: str = "USD", *, use_rust: bool = True) -> Optional[ParsedCurrencyNumber]:
    """Parse a localized currency string into an exact `Decimal` and ISO-4217 currency code."""
    if not raw or not raw.strip():
        return None
    if use_rust and _RUST_MOD is not None:
        res = _RUST_MOD.parse_currency_amount_rs(raw, default_currency)
        if res is None:
            return None
        dec_s, cur, tok = res
        return ParsedCurrencyNumber(amount=Decimal(dec_s), currency=cur, raw_token=tok)
    return parse_currency_amount_python(raw, default_currency=default_currency)


_PREFIXED_DOLLAR_RULES: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?<![A-Za-z])US\$"), "USD"),
    (re.compile(r"(?<![A-Za-z])CA\$"), "CAD"),
    (re.compile(r"(?<![A-Za-z])(?:AU|A)\$"), "AUD"),
    (re.compile(r"(?<![A-Za-z])S\$"), "SGD"),
    (re.compile(r"(?<![A-Za-z])MX\$"), "MXN"),
    (re.compile(r"(?<![A-Za-z])R\$"), "BRL"),
)


def detect_dominant_currency_python(text: str, fallback: str = "USD") -> str:
    """Pure-Python stdlib reference dominant currency detector."""
    if not text:
        return fallback if fallback != "AUTO" else "USD"
    counts: dict[str, int] = {}
    working = text
    for rx, iso in _PREFIXED_DOLLAR_RULES:
        matches = list(rx.finditer(working))
        if matches:
            counts[iso] = counts.get(iso, 0) + len(matches)
            working = rx.sub(" ", working)

    for sym, iso in (
        ("€", "EUR"),
        ("£", "GBP"),
        ("₹", "INR"),
        ("₦", "NGN"),
        ("₱", "PHP"),
        ("¥", "JPY"),
        ("₩", "KRW"),
        ("$", "USD"),
    ):
        hits = working.count(sym)
        if hits > 0:
            counts[iso] = counts.get(iso, 0) + hits

    for iso in ("CHF", "EUR", "GBP", "INR", "BRL", "NGN", "PHP", "JPY", "CAD", "AUD", "SGD", "MXN", "KES", "KRW", "USD"):
        iso_hits = len(re.findall(rf"\b{iso}\b", working))
        if iso_hits > 0:
            counts[iso] = counts.get(iso, 0) + iso_hits

    if not counts:
        return fallback if fallback != "AUTO" else "USD"
    return max(counts.items(), key=lambda kv: kv[1])[0]


def detect_dominant_currency(text: str, fallback: str = "USD", *, use_rust: bool = True) -> str:
    """Detect the dominant currency symbol/ISO code in `text`."""
    if not text:
        return fallback if fallback != "AUTO" else "USD"
    if use_rust and _RUST_MOD is not None:
        return str(_RUST_MOD.detect_dominant_currency_rs(text, fallback))
    return detect_dominant_currency_python(text, fallback=fallback)


def extract_locale_numbers_python(text: str, default_currency: str = "USD") -> List[Tuple[Decimal, str, int, int]]:
    """Pure-Python stdlib reference localized number span extractor."""
    out: List[Tuple[Decimal, str, int, int]] = []
    if not text:
        return out
    for m in _SPAN_NUM_RE.finditer(text):
        tok = m.group(0)
        start, end = m.start(), m.end()
        before = text[max(0, start - 8):start]
        after = text[end:min(len(text), end + 2)]
        if "[" in before and "]" in after:
            continue
        if start > 0 and end < len(text) and text[start - 1] == "(" and text[end] == ")":
            tok = f"({tok})"
            start -= 1
            end += 1
        parsed = parse_currency_amount_python(tok, default_currency=default_currency)
        if parsed is not None:
            out.append((parsed.amount, parsed.currency, start, end))
    return out


def extract_locale_numbers(
    text: str,
    default_currency: str = "USD",
    *,
    use_rust: bool = True,
) -> List[Tuple[Decimal, str, int, int]]:
    """Return `(Decimal, currency, start_char, end_char)` for every localized number in `text`."""
    if not text:
        return []
    if use_rust and _RUST_MOD is not None:
        raw_items = _RUST_MOD.extract_locale_numbers_rs(text, default_currency)
        return [(Decimal(dec_s), cur, int(st), int(en)) for dec_s, cur, st, en in raw_items]
    return extract_locale_numbers_python(text, default_currency=default_currency)
