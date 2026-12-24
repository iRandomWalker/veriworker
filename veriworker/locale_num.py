"""Global multi-currency & multi-locale Decimal number parser (`8.5B` global user support).

Deterministically parses:
  - US / UK / APAC comma-thousands, dot-decimal: `$1,240.50`, `£980.00`, `¥125,000`, `₱45,200.75`, `₦150,000.00`
  - EU / LatAm dot- or space-thousands, comma-decimal: `€1.240,50`, `1 240,50 €`, `R$ 3.450,00`
  - Swiss apostrophe-thousands: `CHF 1'240.50`
  - Indian Lakh / Crore grouping: `₹1,25,000.50`, `INR 12,34,567.00`
  - Accounting parentheses negatives: `($310.00)` -> `-310.00`
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import re
from typing import List, Optional, Tuple

SYMBOL_TO_CURRENCY = {
    "$": "USD",
    "US$": "USD",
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
    r"^\s*(\()?\s*([-+])?\s*(US\$|R\$|CHF|USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|KES|MXN|CAD|AUD|SGD|[$€£₹₦₱¥₩])?\s*"
    r"([0-9][0-9.,' \u00A0]*[0-9]|[0-9]+)"
    r"\s*(USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|CHF|[$€£₹₦₱¥₩])?\s*(\))?\s*$"
)

_SPAN_NUM_RE = re.compile(
    r"(?:(?:US\$|R\$|CHF|USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|KES|MXN|CAD|AUD|SGD|[$€£₹₦₱¥₩])\s*)?"
    r"[-+]?(?:\d{1,3}(?:,\d{2})*,\d{3}(?:\.\d+)?|\d{1,3}(?:[.,' \u00A0]\d{3})+(?:[.,]\d+)?|\d+(?:[.,]\d+)?)"
    r"(?:\s*(?:USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|CHF|[$€£₹₦₱¥₩]))?"
)


@dataclass(frozen=True, slots=True)
class ParsedCurrencyNumber:
    amount: Decimal
    currency: str
    raw_token: str


def _normalize_numeric_body(raw_digits: str) -> Decimal:
    cleaned = raw_digits.replace("\u00A0", " ").replace("'", "").strip()
    # Collapse spaces used as thousands separators (e.g. French `1 240,50`)
    cleaned = cleaned.replace(" ", "")

    has_dot = "." in cleaned
    has_comma = "," in cleaned

    if has_dot and has_comma:
        last_dot = cleaned.rfind(".")
        last_comma = cleaned.rfind(",")
        if last_comma > last_dot:
            # EU/LatAm: `1.240,50`
            normalized = cleaned.replace(".", "").replace(",", ".")
        else:
            # US/India/UK: `1,240.50` or `1,25,000.50`
            normalized = cleaned.replace(",", "")
    elif has_comma and not has_dot:
        parts = cleaned.split(",")
        # If single comma followed by 1 or 2 digits (e.g. `980,50` or `12,5`), treat comma as decimal
        if len(parts) == 2 and len(parts[1]) in (1, 2):
            normalized = cleaned.replace(",", ".")
        else:
            # Thousands grouping (`1,250` or Indian `1,25,000`)
            normalized = cleaned.replace(",", "")
    elif has_dot and not has_comma:
        parts = cleaned.split(".")
        if len(parts) > 2:
            # Multiple dots = thousands separator (`1.250.000`)
            normalized = cleaned.replace(".", "")
        elif len(parts) == 2 and len(parts[1]) == 3 and len(parts[0]) >= 1 and parts[0] != "0":
            # Keep standard dot decimal unless explicitly ambiguous; standard `.125` or `1240.50` works
            normalized = cleaned
        else:
            normalized = cleaned
    else:
        normalized = cleaned

    return Decimal(normalized)


def parse_currency_amount(raw: str, default_currency: str = "USD") -> Optional[ParsedCurrencyNumber]:
    """Parse a localized currency string into an exact `Decimal` and ISO-4217 currency code."""
    if not raw or not raw.strip():
        return None
    m = _CURRENCY_PREFIX_RE.match(raw.strip())
    if not m:
        return None
    open_paren, sign_ch, pre_sym, body, post_sym, close_paren = m.groups()
    try:
        val = _normalize_numeric_body(body)
    except (InvalidOperation, ValueError):
        return None

    is_neg = (sign_ch == "-") or bool(open_paren and close_paren)
    if is_neg:
        val = -abs(val)

    sym = (pre_sym or post_sym or "").strip()
    currency = SYMBOL_TO_CURRENCY.get(sym, default_currency if default_currency != "AUTO" else "USD")
    return ParsedCurrencyNumber(amount=val, currency=currency, raw_token=raw.strip())


def detect_dominant_currency(text: str, fallback: str = "USD") -> str:
    """Detect the dominant currency symbol/ISO code in `text`."""
    counts: dict[str, int] = {}
    for sym, iso in (
        ("US$", "USD"),
        ("R$", "BRL"),
        ("€", "EUR"),
        ("£", "GBP"),
        ("₹", "INR"),
        ("₦", "NGN"),
        ("₱", "PHP"),
        ("¥", "JPY"),
        ("CHF", "CHF"),
        ("EUR", "EUR"),
        ("GBP", "GBP"),
        ("INR", "INR"),
        ("$", "USD"),
    ):
        hits = text.count(sym)
        if hits > 0:
            counts[iso] = counts.get(iso, 0) + hits
    if not counts:
        return fallback if fallback != "AUTO" else "USD"
    return max(counts.items(), key=lambda kv: kv[1])[0]


def extract_locale_numbers(text: str, default_currency: str = "USD") -> List[Tuple[Decimal, str, int, int]]:
    """Return `(Decimal, currency, start_char, end_char)` for every localized number in `text`."""
    out: List[Tuple[Decimal, str, int, int]] = []
    if not text:
        return out
    for m in _SPAN_NUM_RE.finditer(text):
        tok = m.group(0)
        # Skip placeholders like `[PERSON_01]` or `[DATE_01]`
        before = text[max(0, m.start() - 8):m.start()]
        after = text[m.end():min(len(text), m.end() + 2)]
        if "[" in before and "]" in after:
            continue
        parsed = parse_currency_amount(tok, default_currency=default_currency)
        if parsed is not None:
            out.append((parsed.amount, parsed.currency, m.start(), m.end()))
    return out
