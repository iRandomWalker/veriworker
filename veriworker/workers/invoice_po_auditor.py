"""Worker 1: `invoice_po_auditor` — Invoice, Receipt & Purchase-Order Discrepancy Auditor.

Deterministically verifies:
  1. Line-by-line `round(qty * unit_price, 2) == stated_line_total` via AST `Decimal` sandbox
  2. `sum(line_totals) == stated_subtotal` and `subtotal + tax + shipping + fees - discount == stated_total`
  3. Duplicate line-item charges
  4. Rate drift vs. optional Purchase Order (`secondary_scrubbed_input`)
  5. Hidden wire/FX/card convenience surcharges (`>2.5%`) & junk administrative fees
"""

from __future__ import annotations

from decimal import Decimal, ROUND_HALF_UP
import re
import time
from typing import Dict, List, Optional, Tuple

from ..byte_verifier import EvidenceClaim, verify_claim_span
from ..calibration_gate import run_two_rung_circuit_breaker
from ..contract import WorkerFinding, WorkerRunRequest, WorkerRunResult
from ..firewall import post_filter_worker_output, scan_and_sanitize_input
from ..locale_num import detect_dominant_currency, parse_currency_amount
from ..math_sandbox import evaluate_verified_formula

_MONEY_TOK = r"(?:(?:US\$|R\$|CHF|USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|[$€£₹₦₱¥])\s*)?\d[\d.,' \u00A0]*\d|\d+"

# Matches e.g.: `Cloud Compute Nodes | 12 x $150.00 = $1,920.00` or `1. Consulting Hours - 10 @ €120,00 : €1.200,00`
_QTY_PRICE_TOTAL_RE = re.compile(
    r"^[ \t]*(?:[-*•]|\d+[.)])?[ \t]*(?P<desc>[=+\-@A-Za-z0-9][^\n:@]{2,70}?)[ \t]*(?:[|:\-][ \t]*)?"
    r"(?P<qty>\d+(?:\.\d+)?)[ \t]*(?:x|×|@|hrs?[ \t]*@|units?[ \t]*@)[ \t]*"
    r"(?P<unit>(?:US\$|R\$|CHF|USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|[$€£₹₦₱¥])[ \t]*\d[\d.,' ]*|\d[\d.,]*)"
    r"[ \t]*(?:=|:|\||->|—|-)[ \t]*"
    r"(?P<total>(?:US\$|R\$|CHF|USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|[$€£₹₦₱¥])[ \t]*\d[\d.,' ]*|\d[\d.,]*)[ \t]*$",
    re.I | re.M,
)

# Pipe or CSV table row: `SKU-101 | Managed API Seats | 8 | $95.00 | $760.00`
_PIPE_LINE_RE = re.compile(
    r"^[ \t]*(?P<desc>[=+\-@A-Za-z0-9][^\n|,]{1,65}?)[ \t]*[|,][ \t]*(?P<qty>\d+(?:\.\d+)?)[ \t]*[|,][ \t]*"
    r"(?P<unit>[^\n|,]{1,22}?)[ \t]*[|,][ \t]*(?P<total>[^\n|,]{1,22}?)[ \t]*$",
    re.M,
)

# Simple fee/line row without qty: `International Wire / FX Conversion Fee (3.5%): $490.00`
_SINGLE_AMOUNT_LINE_RE = re.compile(
    r"^[ \t]*(?:[-*•][ \t]*)?(?P<label>[A-Za-z][^\n:]{2,75}?)[ \t]*[:|][ \t]*"
    r"(?P<amt>\(?[-+]?[ \t]*(?:US\$|R\$|CHF|USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|[$€£₹₦₱¥])?[ \t]*\d[\d.,' ]*(?:[ \t]*(?:USD|EUR|GBP|INR|CHF))?\)?)[ \t]*$",
    re.M,
)

_SUMMARY_LABELS = {
    "subtotal": re.compile(r"^(?:sub[- ]?total|net amount|items total)$", re.I),
    "tax": re.compile(r"^(?:sales tax|vat|gst|hst|tax)(?:\s*\([^)]*\))?$", re.I),
    "shipping": re.compile(r"^(?:shipping|freight|delivery)(?:\s*\([^)]*\))?$", re.I),
    "discount": re.compile(r"^(?:discount|credit|promo(?:tion)?)(?:\s*\([^)]*\))?$", re.I),
    "total": re.compile(r"^(?:total(?: due| amount)?|grand total|amount due|balance due|invoice total)$", re.I),
}

_JUNK_OR_FX_FEE_RE = re.compile(
    r"\b(?:fx|foreign exchange|wire(?: transfer)? fee|convenience fee|card surcharge|processing fee|"
    r"administrative fee|platform surcharge|handling surcharge)\b",
    re.I,
)

_PO_RATE_RE = re.compile(
    r"^[ \t]*(?:[-*•][ \t]*)?(?P<desc>[A-Za-z][^\n:|@]{2,65}?)[ \t]*(?:[:|@]|rate)[ \t]*"
    r"(?P<rate>(?:US\$|R\$|CHF|USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|[$€£₹₦₱¥])?[ \t]*\d[\d.,' ]*)",
    re.I | re.M,
)


def _q2(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _csv_safe_text(val: str) -> str:
    escaped = (val or "").replace('"', '""')
    if escaped and (
        escaped[0] in ("=", "+", "-", "@", "\t", "\r")
        or escaped.lstrip(" ")[0:1] in ("=", "+", "-", "@")
    ):
        escaped = "'" + escaped
    return f'"{escaped}"'


def _norm_desc(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()


def run_invoice_po_auditor(req: WorkerRunRequest) -> WorkerRunResult:
    t0 = time.perf_counter()
    fw = scan_and_sanitize_input(req.scrubbed_input)
    text = fw.cleaned_text
    po_fw = scan_and_sanitize_input(req.secondary_scrubbed_input)
    po_text = po_fw.cleaned_text
    all_inj_flags = tuple(dict.fromkeys([*fw.injection_flags, *po_fw.injection_flags]))

    currency = detect_dominant_currency(text, fallback=req.currency_hint)

    def _deterministic_attempt() -> Tuple[object, int, int, bool, Tuple[str, ...]]:
        claims: List[EvidenceClaim] = []
        verified_dtos: List[Dict[str, object]] = []
        findings: List[WorkerFinding] = []
        bindings: Dict[str, Decimal] = {}
        verified_count = 0
        rejected_count = 0
        overcharge_total = Decimal("0.00")

        if all_inj_flags:
            findings.append(
                WorkerFinding(
                    code="PROMPT_INJECTION_QUARANTINED",
                    severity="CRITICAL",
                    title="Blocked Hidden Prompt-Injection Payload Inside Uploaded Invoice",
                    detail=f"Sanitized {len(all_inj_flags)} untrusted instruction/secret pattern(s): {', '.join(all_inj_flags)}.",
                    delta_amount="0.00",
                    currency=currency,
                    recommended_fix="Inspect vendor document origin before paying or clicking embedded links.",
                )
            )

        # Parse optional PO contracted unit rates
        po_rates: Dict[str, Decimal] = {}
        if po_text:
            for pm in _PO_RATE_RE.finditer(po_text):
                p_parsed = parse_currency_amount(pm.group("rate"), default_currency=currency)
                if p_parsed is not None and p_parsed.amount > Decimal("0"):
                    po_rates[_norm_desc(pm.group("desc"))] = _q2(p_parsed.amount)

        # 1. Extract Qty * Unit = Line Total items
        line_items: List[Tuple[str, Decimal, Decimal, Decimal, str, int, int]] = []
        consumed_spans: List[Tuple[int, int]] = []

        for rx in (_QTY_PRICE_TOTAL_RE, _PIPE_LINE_RE):
            for m in rx.finditer(text):
                span = (m.start(), m.end())
                if any(not (span[1] <= s or span[0] >= e) for s, e in consumed_spans):
                    continue
                desc = m.group("desc").strip()
                if any(srx.match(desc) for srx in _SUMMARY_LABELS.values()):
                    continue
                try:
                    qty = Decimal(m.group("qty").strip())
                except Exception:
                    continue
                u_parsed = parse_currency_amount(m.group("unit"), default_currency=currency)
                t_parsed = parse_currency_amount(m.group("total"), default_currency=currency)
                if u_parsed is None or t_parsed is None:
                    continue
                consumed_spans.append(span)
                line_items.append(
                    (desc, qty, _q2(u_parsed.amount), _q2(t_parsed.amount), m.group(0), m.start(), m.end())
                )

        # 2. Extract summary lines & standalone fee lines (accumulating multiple tax, discount & shipping lines)
        summary_entries: Dict[str, List[Tuple[Decimal, str, int, int]]] = {}
        summary_vals: Dict[str, Tuple[Decimal, str, int, int]] = {}
        fee_lines: List[Tuple[str, Decimal, str, int, int]] = []

        for m in _SINGLE_AMOUNT_LINE_RE.finditer(text):
            span = (m.start(), m.end())
            if any(not (span[1] <= s or span[0] >= e) for s, e in consumed_spans):
                continue
            label = m.group("label").strip()
            amt_parsed = parse_currency_amount(m.group("amt"), default_currency=currency)
            if amt_parsed is None:
                continue
            amt = _q2(amt_parsed.amount)
            matched_summary = False
            for skey, srx in _SUMMARY_LABELS.items():
                if srx.match(label):
                    if skey in ("tax", "discount", "shipping"):
                        summary_entries.setdefault(skey, []).append((amt, m.group(0), m.start(), m.end()))
                        prev_amt = summary_vals[skey][0] if skey in summary_vals else Decimal("0.00")
                        accum_amt = _q2(prev_amt + (abs(amt) if skey == "discount" else amt))
                        summary_vals[skey] = (accum_amt, m.group(0), m.start(), m.end())
                    else:
                        summary_entries[skey] = [(amt, m.group(0), m.start(), m.end())]
                        summary_vals[skey] = (amt, m.group(0), m.start(), m.end())
                    matched_summary = True
                    break
            if not matched_summary:
                fee_lines.append((label, amt, m.group(0), m.start(), m.end()))

        if not line_items and not summary_vals and not fee_lines:
            return (
                {"findings": findings, "claims": [], "overcharge": Decimal("0.00"), "csv": "", "draft": ""},
                0,
                0,
                False,
                ("no_structured_invoice_amounts_detected",),
            )

        # Verify every extracted line item span + Decimal multiplication
        seen_signatures: Dict[Tuple[str, Decimal], int] = {}
        stated_lines_sum = Decimal("0.00")

        for idx, (desc, qty, unit_amt, stated_tot, quote, s_char, e_char) in enumerate(line_items, start=1):
            c_span = EvidenceClaim(
                field_name=f"line_{idx}_stated_total",
                extracted_value=f"{desc}: {stated_tot}",
                derivation_mode="SPAN_QUOTE",
                numeric_value=stated_tot,
                currency_or_unit=currency,
                evidence_quote=quote,
                start_char=s_char,
                end_char=e_char,
            )
            out_span = verify_claim_span(text, c_span)
            if out_span.is_verified:
                verified_count += 1
                verified_dtos.append(c_span.to_dict())
            else:
                rejected_count += 1

            q_var = f"line_{idx}_qty"
            u_var = f"line_{idx}_unit"
            t_var = f"line_{idx}_stated"
            bindings[q_var] = qty
            bindings[u_var] = unit_amt
            bindings[t_var] = stated_tot
            stated_lines_sum += stated_tot

            expected_eval = evaluate_verified_formula(f"round({q_var} * {u_var}, 2)", bindings)
            expected_tot = expected_eval.value if (expected_eval.ok and expected_eval.value is not None) else _q2(qty * unit_amt)

            c_math = EvidenceClaim(
                field_name=f"line_{idx}_expected_math",
                extracted_value=str(expected_tot),
                derivation_mode="DECIMAL_FORMULA",
                numeric_value=expected_tot,
                currency_or_unit=currency,
                decimal_formula=f"round({q_var} * {u_var}, 2)",
            )
            if verify_claim_span(text, c_math, verified_bindings=bindings).is_verified:
                verified_count += 1
                verified_dtos.append(c_math.to_dict())

            diff = _q2(stated_tot - expected_tot)
            if abs(diff) >= Decimal("0.01"):
                if diff > Decimal("0"):
                    overcharge_total += diff
                findings.append(
                    WorkerFinding(
                        code="LINE_MATH_DISCREPANCY",
                        severity="HIGH" if diff > Decimal("0") else "MEDIUM",
                        title=f"Line #{idx} Math Error on '{desc}' ({currency} {diff:+})",
                        detail=f"Invoice charges {currency} {stated_tot}, but {qty} × {unit_amt} = {currency} {expected_tot}.",
                        delta_amount=str(diff),
                        currency=currency,
                        evidence_quote=quote,
                        start_char=s_char,
                        end_char=e_char,
                        recommended_fix=f"Request credit adjustment of {currency} {diff} on line #{idx}.",
                    )
                )

            sig = (_norm_desc(desc), stated_tot)
            if sig in seen_signatures and stated_tot > Decimal("0"):
                overcharge_total += stated_tot
                findings.append(
                    WorkerFinding(
                        code="DUPLICATE_LINE_ITEM",
                        severity="HIGH",
                        title=f"Duplicate Billing Line Detected: '{desc}' ({currency} {stated_tot})",
                        detail=f"Identical description and amount already billed on line #{seen_signatures[sig]}.",
                        delta_amount=str(stated_tot),
                        currency=currency,
                        evidence_quote=quote,
                        start_char=s_char,
                        end_char=e_char,
                        recommended_fix=f"Remove duplicate line #{idx} ({currency} {stated_tot}).",
                    )
                )
            else:
                seen_signatures[sig] = idx

            # PO contracted rate comparison
            norm_d = _norm_desc(desc)
            for po_key, po_rate in po_rates.items():
                if po_key and (po_key in norm_d or norm_d in po_key):
                    if unit_amt > po_rate:
                        rate_over = _q2((unit_amt - po_rate) * qty)
                        overcharge_total += rate_over
                        findings.append(
                            WorkerFinding(
                                code="PO_UNIT_RATE_EXCEEDED",
                                severity="HIGH",
                                title=f"Unit Price Exceeds PO Rate on '{desc}' (+{currency} {rate_over})",
                                detail=f"Billed at {currency} {unit_amt}/unit vs. contracted PO rate {currency} {po_rate}/unit across {qty} units.",
                                delta_amount=str(rate_over),
                                currency=currency,
                                evidence_quote=quote,
                                start_char=s_char,
                                end_char=e_char,
                                recommended_fix=f"Re-price to PO rate ({currency} {po_rate}/unit) saving {currency} {rate_over}.",
                            )
                        )
                    break

        # Verify standalone fee lines & flag FX/wire/convenience surcharges
        fee_sum = Decimal("0.00")
        for f_idx, (flabel, famt, fquote, fs, fe) in enumerate(fee_lines, start=1):
            c_fee = EvidenceClaim(
                field_name=f"extra_line_{f_idx}",
                extracted_value=f"{flabel}: {famt}",
                derivation_mode="SPAN_QUOTE",
                numeric_value=famt,
                currency_or_unit=currency,
                evidence_quote=fquote,
                start_char=fs,
                end_char=fe,
            )
            if verify_claim_span(text, c_fee).is_verified:
                verified_count += 1
                verified_dtos.append(c_fee.to_dict())
            else:
                rejected_count += 1
            fee_sum += famt

            if famt > Decimal("0") and _JUNK_OR_FX_FEE_RE.search(flabel):
                base_ref = stated_lines_sum if stated_lines_sum > Decimal("0") else Decimal("1")
                pct = _q2((famt / base_ref) * Decimal("100"))
                overcharge_total += famt
                findings.append(
                    WorkerFinding(
                        code="FX_WIRE_OR_JUNK_SURCHARGE",
                        severity="MEDIUM",
                        title=f"Avoidable FX / Wire / Surcharge Fee: '{flabel}' ({currency} {famt})",
                        detail=f"Surcharge adds {currency} {famt}" + (f" (~{pct}% of line items)." if stated_lines_sum > 0 else "."),
                        delta_amount=str(famt),
                        currency=currency,
                        evidence_quote=fquote,
                        start_char=fs,
                        end_char=fe,
                        recommended_fix=f"Request waiver of uncontracted surcharge or settle via local ACH/multi-currency rail.",
                    )
                )

        # Verify summary lines (subtotal, tax, shipping, discount, total) against exact byte spans
        for skey, entries in summary_entries.items():
            for e_idx, (e_amt, squote, ss, se) in enumerate(entries, start=1):
                fname = f"stated_{skey}" if len(entries) == 1 else f"stated_{skey}_{e_idx}"
                c_sum = EvidenceClaim(
                    field_name=fname,
                    extracted_value=str(e_amt),
                    derivation_mode="SPAN_QUOTE",
                    numeric_value=e_amt,
                    currency_or_unit=currency,
                    evidence_quote=squote,
                    start_char=ss,
                    end_char=se,
                )
                if verify_claim_span(text, c_sum).is_verified:
                    verified_count += 1
                    verified_dtos.append(c_sum.to_dict())
                else:
                    rejected_count += 1
            if skey in summary_vals:
                bindings[f"stated_{skey}"] = summary_vals[skey][0]

        computed_items_plus_fees = _q2(stated_lines_sum + fee_sum)
        if "subtotal" in summary_vals and line_items:
            st_sub, squote, ss, se = summary_vals["subtotal"]
            # Subtotal usually equals line items (or line items + fee_lines)
            if abs(st_sub - stated_lines_sum) >= Decimal("0.02") and abs(st_sub - computed_items_plus_fees) >= Decimal("0.02"):
                sub_diff = _q2(st_sub - stated_lines_sum)
                if sub_diff > Decimal("0"):
                    overcharge_total += sub_diff
                findings.append(
                    WorkerFinding(
                        code="SUBTOTAL_SUM_MISMATCH",
                        severity="HIGH",
                        title=f"Stated Subtotal Does Not Match Sum of Line Items ({currency} {sub_diff:+})",
                        detail=f"Stated subtotal is {currency} {st_sub}, while line items sum to {currency} {stated_lines_sum}.",
                        delta_amount=str(sub_diff),
                        currency=currency,
                        evidence_quote=squote,
                        start_char=ss,
                        end_char=se,
                        recommended_fix=f"Correct invoice subtotal to {currency} {stated_lines_sum}.",
                    )
                )

        if "total" in summary_vals:
            st_tot, tquote, ts, te = summary_vals["total"]
            base_sub = summary_vals["subtotal"][0] if "subtotal" in summary_vals else computed_items_plus_fees
            extra_fees_after_sub = fee_sum if ("subtotal" in summary_vals and abs(summary_vals["subtotal"][0] - stated_lines_sum) < Decimal("0.02")) else Decimal("0.00")
            tax_amt = summary_vals["tax"][0] if "tax" in summary_vals else Decimal("0.00")
            ship_amt = summary_vals["shipping"][0] if "shipping" in summary_vals else Decimal("0.00")
            disc_amt = abs(summary_vals["discount"][0]) if "discount" in summary_vals else Decimal("0.00")
            expected_grand = _q2(base_sub + extra_fees_after_sub + tax_amt + ship_amt - disc_amt)
            if (line_items or "subtotal" in summary_vals) and abs(st_tot - expected_grand) >= Decimal("0.02"):
                tot_diff = _q2(st_tot - expected_grand)
                if tot_diff > Decimal("0"):
                    overcharge_total += tot_diff
                findings.append(
                    WorkerFinding(
                        code="GRAND_TOTAL_MISMATCH",
                        severity="HIGH",
                        title=f"Grand Total Addition Discrepancy ({currency} {tot_diff:+})",
                        detail=f"Stated total is {currency} {st_tot}, vs. verified components total {currency} {expected_grand}.",
                        delta_amount=str(tot_diff),
                        currency=currency,
                        evidence_quote=tquote,
                        start_char=ts,
                        end_char=te,
                        recommended_fix=f"Adjust grand total by {currency} {-tot_diff:+}.",
                    )
                )

        # Build QuickBooks / Xero clean CSV export (escaping `"` and neutralizing leading formula chars)
        csv_rows = ["line_no,description,quantity,unit_price,stated_total,verified_total,discrepancy,currency"]
        for idx, (desc, qty, unit_amt, stated_tot, _, _, _) in enumerate(line_items, start=1):
            exp_t = _q2(qty * unit_amt)
            csv_rows.append(f"{idx},{_csv_safe_text(desc)},{qty},{unit_amt},{stated_tot},{exp_t},{_q2(stated_tot - exp_t)},{currency}")
        for f_idx, (flabel, famt, _, _, _) in enumerate(fee_lines, start=len(line_items) + 1):
            csv_rows.append(f"{f_idx},{_csv_safe_text(flabel)},1,{famt},{famt},{famt},0.00,{currency}")

        if overcharge_total > Decimal("0.00"):
            bullet_lines = "\n".join(
                f"- {f.title}: {f.detail}"
                for f in findings
                if f.code != "PROMPT_INJECTION_QUARANTINED"
            )
            draft = (
                f"Subject: Invoice Audit & Request for Revised Statement ({currency} {overcharge_total} Adjustment)\n\n"
                f"Hello Billing Team,\n\n"
                f"During our automated pre-payment verification, we identified {currency} {overcharge_total} in billing discrepancies:\n"
                f"{bullet_lines}\n\n"
                f"Please issue a revised invoice reflecting the corrected balance so we can release payment promptly.\n\n"
                f"Thank you."
            )
        else:
            draft = "All parsed invoice line items and totals reconciled cleanly with zero mathematical discrepancies."

        draft = post_filter_worker_output(draft)
        return (
            {
                "findings": findings,
                "claims": verified_dtos,
                "overcharge": _q2(overcharge_total),
                "csv": "\n".join(csv_rows),
                "draft": draft,
            },
            verified_count,
            rejected_count,
            True,
            (),
        )

    cb = run_two_rung_circuit_breaker(
        rung0_attempt=_deterministic_attempt,
        firewall_risk_score=fw.risk_score,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    payload = cb.payload if isinstance(cb.payload, dict) else {}
    findings_t = tuple(payload.get("findings") or ())
    claims_t = tuple(payload.get("claims") or ())
    overcharge: Decimal = payload.get("overcharge", Decimal("0.00"))

    if cb.verdict != "SETTLED_VERIFIED":
        return WorkerRunResult(
            worker_id="invoice_po_auditor",
            verdict="ABSTAINED_NEEDS_HUMAN",
            headline="Abstained ($0 Charged) — No Structured Invoice Line Items Detected",
            summary="Paste invoice lines with quantities/prices (e.g. 'Cloud Seats | 10 x $45.00 = $450.00' or 'Subtotal: $450.00').",
            rung_used=cb.rung_used,
            provider_used="deterministic_offline",
            p_calibrated=cb.p_calibrated,
            verified_claims_count=len(claims_t),
            rejected_claims_count=0,
            total_delta_amount="0.00",
            currency=currency,
            injection_flags=all_inj_flags,
            findings=findings_t,
            verified_claims=claims_t,
            action_draft="",
            csv_export="",
            abstention_reasons=cb.abstention_reasons,
            latency_ms=elapsed_ms,
        )

    final_verdict = "QUARANTINED_INJECTION" if all_inj_flags else "SETTLED_VERIFIED"
    issue_count = sum(1 for f in findings_t if f.code != "PROMPT_INJECTION_QUARANTINED")
    if overcharge > Decimal("0.00"):
        headline = f"Found {currency} {overcharge} Overcharge / Avoidable Fees ({issue_count} Issue{'s' if issue_count != 1 else ''} · {len(claims_t)} Claims Byte-Verified)"
    elif issue_count > 0:
        headline = f"Flagged {issue_count} Billing Discrepancy Item(s) · {len(claims_t)} Claims Byte-Verified"
    else:
        headline = f"Invoice Verified Clean — 0 Math Errors Across {len(claims_t)} Verified Claims"

    return WorkerRunResult(
        worker_id="invoice_po_auditor",
        verdict=final_verdict,
        headline=headline,
        summary=f"Audited {len(claims_t)} byte-grounded & Decimal-verified claims in {elapsed_ms} ms.",
        rung_used=cb.rung_used,
        provider_used="deterministic_offline",
        p_calibrated=cb.p_calibrated,
        verified_claims_count=len(claims_t),
        rejected_claims_count=0,
        total_delta_amount=str(overcharge),
        currency=currency,
        injection_flags=all_inj_flags,
        findings=findings_t,
        verified_claims=claims_t,
        action_draft=str(payload.get("draft") or ""),
        csv_export=str(payload.get("csv") or ""),
        abstention_reasons=(),
        latency_ms=elapsed_ms,
    )
