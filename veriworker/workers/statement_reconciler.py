"""Worker 3: `statement_reconciler` — Spreadsheet, Bank-Statement & Payout Reconciler.

Reconciles Expected Ledger / Processor Payouts (Source A) against Bank / Card Statement
rows (Source B — or a single combined two-section paste) using exact `Decimal` math:
  1. Matches exact & fee-adjusted (`gross - fee == net_bank_deposit`) rows
  2. Flags Missing Deposits (`ORPHAN_LEDGER_ITEM` — unpaid or missing payout)
  3. Flags Unmatched / Duplicate Bank Debits (`UNMATCHED_OR_DUPLICATE_BANK_ENTRY`)
  4. Flags Excessive Payment Processor Fee Skims (`PROCESSOR_FEE_SKIM`, `>3.0%`)
"""

from __future__ import annotations

from dataclasses import dataclass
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


@dataclass(frozen=True, slots=True)
class _LedgerRow:
    ref_id: str
    description: str
    gross: Decimal
    fee: Decimal
    net: Decimal
    raw_line: str
    start_char: int
    end_char: int
    derived_net: bool = False


_SECTION_SPLIT_RE = re.compile(r"^[ \t]*---+[ \t]*$|^[ \t]*===[ \t]*.*===[ \t]*$|^[ \t]*BANK STATEMENT[ \t]*:?[ \t]*$", re.I | re.M)
_REF_TOKEN_RE = re.compile(r"\b(?:INV|PO|PAY|TXN|ORD|CH|PY|DEP|CHK)[-_#]?[A-Z0-9]{2,14}\b", re.I)
_HEADER_SKIP_RE = re.compile(r"^[ \t]*(?:date|id|ref|reference|description|memo)[ \t]*[,|\t].*(?:amount|gross|net|debit|credit)\b", re.I)


def _q2(v: Decimal) -> Decimal:
    return v.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _csv_safe_text(val: str) -> str:
    escaped = (val or "").replace('"', '""')
    if escaped and (
        escaped[0] in ("=", "+", "-", "@", "\t", "\r")
        or escaped.lstrip(" ")[0:1] in ("=", "+", "-", "@")
    ):
        escaped = "'" + escaped
    return f'"{escaped}"'


def _unquote_col(s: str) -> str:
    t = s.strip()
    if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
        return t[1:-1].replace('""', '"')
    return t


def _parse_rows(text: str, currency: str, *, fallback_prefix: str = "LROW") -> List[_LedgerRow]:
    rows: List[_LedgerRow] = []
    offset = 0
    for line in text.splitlines(keepends=True):
        start = offset
        offset += len(line)
        stripped = line.strip()
        if not stripped or _HEADER_SKIP_RE.match(stripped) or stripped.startswith("#"):
            continue

        # Split by pipe, tab, semicolon, or comma (preserving numbers like `$1,240.50` or `€2.000,00` when `, ` separates columns)
        if "|" in stripped:
            cols = [_unquote_col(c) for c in stripped.split("|")]
        elif "\t" in stripped:
            cols = [_unquote_col(c) for c in stripped.split("\t")]
        elif ";" in stripped:
            cols = [_unquote_col(c) for c in stripped.split(";")]
        elif "," in stripped:
            if re.search(r",\s+", stripped) and (re.search(r"\d,\d{2}\b", stripped) or re.search(r"\d,\d{3}\b", stripped)):
                cols = [_unquote_col(c) for c in re.split(r',\s+(?=(?:[^"]*"[^"]*")*[^"]*$)', stripped)]
            else:
                cols = [_unquote_col(c) for c in re.split(r',(?=(?:[^"]*"[^"]*")*[^"]*$)', stripped)]
        else:
            cols = [stripped]

        nums: List[Decimal] = []
        text_parts: List[str] = []
        for col in cols:
            parsed = parse_currency_amount(col, default_currency=currency)
            if parsed is not None and any(ch.isdigit() for ch in col):
                # Avoid treating pure 4-digit year or ISO date as money
                if re.fullmatch(r"\d{4}", col.strip()):
                    text_parts.append(col)
                else:
                    nums.append(_q2(parsed.amount))
            else:
                text_parts.append(col)

        if not nums:
            # Fallback: extract trailing money token on free-text or mixed-delimiter ledger line
            m = re.search(r"((?:US\$|R\$|CHF|USD|EUR|GBP|INR|[$€£₹₦₱¥])\s*[-+]?\d[\d.,']*|\([-+]?\$?\d[\d.,']*\)|[-+]?\d+\.\d{2})\s*$", stripped)
            if m:
                p_tail = parse_currency_amount(m.group(1), default_currency=currency)
                if p_tail is not None:
                    nums.append(_q2(p_tail.amount))
                    text_parts = [stripped[: m.start()].strip(" :-|,")]

        if not nums:
            continue

        # Interpret columns: if 3 numbers & gross - fee == net, capture fee!
        derived_net = False
        if len(nums) >= 3 and abs((nums[0] - abs(nums[1])) - nums[2]) <= Decimal("0.02"):
            gross, fee, net = nums[0], abs(nums[1]), nums[2]
        elif len(nums) == 2 and nums[0] > nums[1] >= Decimal("0") and nums[1] < nums[0] * Decimal("0.15"):
            gross, fee, net = nums[0], nums[1], _q2(nums[0] - nums[1])
            derived_net = True
        else:
            gross = nums[-1]
            fee = Decimal("0.00")
            net = gross

        ref_m = _REF_TOKEN_RE.search(stripped)
        ref_id = ref_m.group(0).upper() if ref_m else f"{fallback_prefix}-{len(rows) + 1:02d}"
        desc = " ".join(p for p in text_parts if p).strip() or ref_id
        line_clean = line.rstrip("\r\n")
        rows.append(
            _LedgerRow(
                ref_id=ref_id,
                description=desc[:80],
                gross=gross,
                fee=fee,
                net=net,
                raw_line=line_clean,
                start_char=start,
                end_char=start + len(line_clean),
                derived_net=derived_net,
            )
        )
    return rows


def run_statement_reconciler(req: WorkerRunRequest) -> WorkerRunResult:
    t0 = time.perf_counter()
    fw_a = scan_and_sanitize_input(req.scrubbed_input)
    fw_b = scan_and_sanitize_input(req.secondary_scrubbed_input)
    inj_flags = tuple(dict.fromkeys([*fw_a.injection_flags, *fw_b.injection_flags]))

    raw_a = fw_a.cleaned_text
    raw_b = fw_b.cleaned_text
    if not raw_b.strip():
        parts = _SECTION_SPLIT_RE.split(raw_a, maxsplit=1)
        if len(parts) == 2:
            raw_a, raw_b = parts[0], parts[1]

    currency = detect_dominant_currency(f"{raw_a}\n{raw_b}", fallback=req.currency_hint)

    def _deterministic_attempt() -> Tuple[object, int, int, bool, Tuple[str, ...]]:
        ledger_rows = _parse_rows(raw_a, currency, fallback_prefix="LROW")
        bank_rows = _parse_rows(raw_b, currency, fallback_prefix="BROW") if raw_b.strip() else []

        if not ledger_rows:
            return (
                {"findings": [], "claims": [], "delta": Decimal("0.00"), "csv": "", "draft": ""},
                0,
                0,
                False,
                ("no_reconcilable_ledger_or_csv_rows_detected",),
            )

        findings: List[WorkerFinding] = []
        verified_dtos: List[Dict[str, object]] = []
        verified_count = 0
        rejected_count = 0
        total_discrepancy = Decimal("0.00")

        if inj_flags:
            findings.append(
                WorkerFinding(
                    code="PROMPT_INJECTION_QUARANTINED",
                    severity="CRITICAL",
                    title="Blocked Hidden Prompt-Injection Inside Statement CSV/Text",
                    detail=f"Sanitized untrusted pattern(s): {', '.join(inj_flags)}.",
                    delta_amount="0.00",
                    currency=currency,
                    recommended_fix="Verify statement export came directly from your bank or payment processor.",
                )
            )

        for idx, r in enumerate(ledger_rows, start=1):
            if r.derived_net:
                c_gross = EvidenceClaim(
                    field_name=f"ledger_{idx}_{r.ref_id}_gross",
                    extracted_value=f"{r.ref_id}: {r.gross}",
                    derivation_mode="SPAN_QUOTE",
                    numeric_value=r.gross,
                    currency_or_unit=currency,
                    evidence_quote=r.raw_line,
                    start_char=r.start_char,
                    end_char=r.end_char,
                )
                if verify_claim_span(raw_a, c_gross).is_verified:
                    verified_count += 1
                    verified_dtos.append(c_gross.to_dict())
                else:
                    rejected_count += 1

                row_bindings = {"gross": r.gross, "fee": r.fee}
                c_net = EvidenceClaim(
                    field_name=f"ledger_{idx}_{r.ref_id}",
                    extracted_value=f"{r.ref_id}: {r.net}",
                    derivation_mode="DECIMAL_FORMULA",
                    numeric_value=r.net,
                    currency_or_unit=currency,
                    decimal_formula="gross - fee",
                )
                if verify_claim_span(raw_a, c_net, verified_bindings=row_bindings).is_verified:
                    verified_count += 1
                    verified_dtos.append(c_net.to_dict())
                else:
                    rejected_count += 1
            else:
                c = EvidenceClaim(
                    field_name=f"ledger_{idx}_{r.ref_id}",
                    extracted_value=f"{r.ref_id}: {r.net}",
                    derivation_mode="SPAN_QUOTE",
                    numeric_value=r.net,
                    currency_or_unit=currency,
                    evidence_quote=r.raw_line,
                    start_char=r.start_char,
                    end_char=r.end_char,
                )
                if verify_claim_span(raw_a, c).is_verified:
                    verified_count += 1
                    verified_dtos.append(c.to_dict())
                else:
                    rejected_count += 1

            if r.gross > Decimal("0") and r.fee > Decimal("0"):
                eff_pct = _q2((r.fee / r.gross) * Decimal("100"))
                if eff_pct > Decimal("3.00"):
                    excess = _q2(r.fee - (r.gross * Decimal("0.029")))
                    if excess > Decimal("0"):
                        total_discrepancy += excess
                    findings.append(
                        WorkerFinding(
                            code="PROCESSOR_FEE_SKIM",
                            severity="MEDIUM",
                            title=f"High Processor Fee ({eff_pct}%) on {r.ref_id} ({currency} {r.fee})",
                            detail=f"Gross {currency} {r.gross} netted {currency} {r.net} ({eff_pct}% fee > 3.0% benchmark).",
                            delta_amount=str(r.fee),
                            currency=currency,
                            evidence_quote=r.raw_line,
                            start_char=r.start_char,
                            end_char=r.end_char,
                            recommended_fix="Audit international card / blended gateway tier or switch B2B invoices to ACH.",
                        )
                    )

        for idx, br in enumerate(bank_rows, start=1):
            if br.derived_net:
                cb_gross = EvidenceClaim(
                    field_name=f"bank_{idx}_{br.ref_id}_gross",
                    extracted_value=f"{br.ref_id}: {br.gross}",
                    derivation_mode="SPAN_QUOTE",
                    numeric_value=br.gross,
                    currency_or_unit=currency,
                    evidence_quote=br.raw_line,
                    start_char=br.start_char,
                    end_char=br.end_char,
                )
                if verify_claim_span(raw_b, cb_gross).is_verified:
                    verified_count += 1
                    verified_dtos.append(cb_gross.to_dict())
                else:
                    rejected_count += 1

                bank_bindings = {"gross": br.gross, "fee": br.fee}
                cb_net = EvidenceClaim(
                    field_name=f"bank_{idx}_{br.ref_id}",
                    extracted_value=f"{br.ref_id}: {br.net}",
                    derivation_mode="DECIMAL_FORMULA",
                    numeric_value=br.net,
                    currency_or_unit=currency,
                    decimal_formula="gross - fee",
                )
                if verify_claim_span(raw_b, cb_net, verified_bindings=bank_bindings).is_verified:
                    verified_count += 1
                    verified_dtos.append(cb_net.to_dict())
                else:
                    rejected_count += 1
            else:
                cb_span = EvidenceClaim(
                    field_name=f"bank_{idx}_{br.ref_id}",
                    extracted_value=f"{br.ref_id}: {br.net}",
                    derivation_mode="SPAN_QUOTE",
                    numeric_value=br.net,
                    currency_or_unit=currency,
                    evidence_quote=br.raw_line,
                    start_char=br.start_char,
                    end_char=br.end_char,
                )
                if verify_claim_span(raw_b, cb_span).is_verified:
                    verified_count += 1
                    verified_dtos.append(cb_span.to_dict())
                else:
                    rejected_count += 1

        csv_lines = ["ref_id,source,description,gross,fee,net,reconciliation_status,currency"]

        if bank_rows:
            unmatched_bank = list(range(len(bank_rows)))
            for lr in ledger_rows:
                match_idx: Optional[int] = None
                # 1. Match by explicit reference ID + exact net/gross
                for bi in unmatched_bank:
                    br = bank_rows[bi]
                    if lr.ref_id == br.ref_id and (abs(lr.net - br.net) <= Decimal("0.01") or abs(lr.gross - br.net) <= Decimal("0.01")):
                        match_idx = bi
                        break
                # 2. Match by exact net amount
                if match_idx is None:
                    for bi in unmatched_bank:
                        br = bank_rows[bi]
                        if abs(lr.net - br.net) <= Decimal("0.01"):
                            match_idx = bi
                            break

                if match_idx is not None:
                    unmatched_bank.remove(match_idx)
                    csv_lines.append(f"{lr.ref_id},LEDGER,{_csv_safe_text(lr.description)},{lr.gross},{lr.fee},{lr.net},MATCHED,{currency}")
                else:
                    total_discrepancy += abs(lr.net)
                    csv_lines.append(f"{lr.ref_id},LEDGER,{_csv_safe_text(lr.description)},{lr.gross},{lr.fee},{lr.net},MISSING_IN_BANK,{currency}")
                    findings.append(
                        WorkerFinding(
                            code="MISSING_BANK_DEPOSIT",
                            severity="HIGH",
                            title=f"Missing Bank Deposit / Unsettled Payout: {lr.ref_id} ({currency} {lr.net})",
                            detail=f"Expected {currency} {lr.net} (gross {currency} {lr.gross}) from '{lr.description}' does not appear on bank statement.",
                            delta_amount=str(lr.net),
                            currency=currency,
                            evidence_quote=lr.raw_line,
                            start_char=lr.start_char,
                            end_char=lr.end_char,
                            recommended_fix=f"Trace payout {lr.ref_id} ({currency} {lr.net}) with processor or client AP.",
                        )
                    )

            seen_bank_debits: Dict[Tuple[str, Decimal], str] = {}
            for bi in unmatched_bank:
                br = bank_rows[bi]
                total_discrepancy += abs(br.net)
                sig = (re.sub(r"\W+", "", br.description.lower())[:24], br.net)
                is_dup = sig in seen_bank_debits or any(
                    abs(br.net - bank_rows[other].net) <= Decimal("0.01") and br.ref_id == bank_rows[other].ref_id
                    for other in range(len(bank_rows))
                    if other != bi
                )
                code = "DUPLICATE_OR_UNAUTHORIZED_BANK_ENTRY" if (is_dup or br.net < Decimal("0")) else "UNMATCHED_BANK_ENTRY"
                csv_lines.append(f"{br.ref_id},BANK,{_csv_safe_text(br.description)},{br.gross},{br.fee},{br.net},{code},{currency}")
                findings.append(
                    WorkerFinding(
                        code=code,
                        severity="HIGH" if br.net < Decimal("0") or is_dup else "MEDIUM",
                        title=f"Unmatched Bank Statement Entry: {br.ref_id} ({currency} {br.net})",
                        detail=f"Bank statement line '{br.description}' ({currency} {br.net}) has no matching ledger record.",
                        delta_amount=str(abs(br.net)),
                        currency=currency,
                        evidence_quote=br.raw_line,
                        start_char=br.start_char,
                        end_char=br.end_char,
                        recommended_fix="Verify authorization or dispute duplicate/unrecognized bank debit.",
                    )
                )
                seen_bank_debits[sig] = br.ref_id
        else:
            # Single-statement self-audit (duplicates + exact sum proof)
            seen_single: Dict[Tuple[str, Decimal], int] = {}
            for idx, lr in enumerate(ledger_rows, start=1):
                sig = (re.sub(r"\W+", "", lr.description.lower())[:24], lr.net)
                if sig in seen_single:
                    total_discrepancy += abs(lr.net)
                    csv_lines.append(f"{lr.ref_id},STATEMENT,{_csv_safe_text(lr.description)},{lr.gross},{lr.fee},{lr.net},DUPLICATE_ENTRY,{currency}")
                    findings.append(
                        WorkerFinding(
                            code="DUPLICATE_STATEMENT_ROW",
                            severity="HIGH",
                            title=f"Duplicate Statement Entry on Row #{idx}: {lr.description} ({currency} {lr.net})",
                            detail=f"Matches earlier row #{seen_single[sig]} for exact amount {currency} {lr.net}.",
                            delta_amount=str(abs(lr.net)),
                            currency=currency,
                            evidence_quote=lr.raw_line,
                            start_char=lr.start_char,
                            end_char=lr.end_char,
                            recommended_fix="Confirm whether duplicate charge/payout should be reversed.",
                        )
                    )
                else:
                    seen_single[sig] = idx
                    csv_lines.append(f"{lr.ref_id},STATEMENT,{_csv_safe_text(lr.description)},{lr.gross},{lr.fee},{lr.net},VERIFIED,{currency}")

        ledger_sum = sum((r.net for r in ledger_rows), Decimal("0.00"))
        bank_sum = sum((r.net for r in bank_rows), Decimal("0.00")) if bank_rows else ledger_sum
        net_gap = _q2(ledger_sum - bank_sum)

        bindings = {"ledger_sum": _q2(ledger_sum), "bank_sum": _q2(bank_sum)}
        gap_eval = evaluate_verified_formula("ledger_sum - bank_sum", bindings)
        if gap_eval.ok and gap_eval.value is not None:
            c_gap = EvidenceClaim(
                field_name="reconciliation_net_gap",
                extracted_value=str(gap_eval.value),
                derivation_mode="DECIMAL_FORMULA",
                numeric_value=gap_eval.value,
                currency_or_unit=currency,
                decimal_formula="ledger_sum - bank_sum",
            )
            if verify_claim_span(raw_a, c_gap, verified_bindings=bindings).is_verified:
                verified_count += 1
                verified_dtos.append(c_gap.to_dict())
            else:
                rejected_count += 1
        else:
            rejected_count += 1

        draft = (
            f"Reconciliation Summary ({currency}):\n"
            f"- Expected Ledger Net Total ({len(ledger_rows)} rows): {currency} {_q2(ledger_sum)}\n"
            + (f"- Bank Statement Net Total ({len(bank_rows)} rows): {currency} {_q2(bank_sum)}\n- Net Variance (Ledger - Bank): {currency} {net_gap}\n" if bank_rows else "")
            + f"- Flagged Exceptions Total: {currency} {_q2(total_discrepancy)}"
        )
        return (
            {
                "findings": findings,
                "claims": verified_dtos,
                "delta": _q2(total_discrepancy),
                "csv": "\n".join(csv_lines),
                "draft": post_filter_worker_output(draft),
            },
            verified_count,
            rejected_count,
            True,
            (),
        )

    cb = run_two_rung_circuit_breaker(
        rung0_attempt=_deterministic_attempt,
        firewall_risk_score=max(fw_a.risk_score, fw_b.risk_score),
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    payload = cb.payload if isinstance(cb.payload, dict) else {}
    findings_t = tuple(payload.get("findings") or ())
    claims_t = tuple(payload.get("claims") or ())
    delta: Decimal = payload.get("delta", Decimal("0.00"))

    if cb.verdict != "SETTLED_VERIFIED":
        return WorkerRunResult(
            worker_id="statement_reconciler",
            verdict="ABSTAINED_NEEDS_HUMAN",
            headline="Abstained ($0 Charged) — No Reconcilable CSV or Statement Rows Found",
            summary="Paste CSV, pipe-separated, or line-by-line ledger rows (plus optional Bank Statement in Secondary Input or after '---').",
            rung_used=cb.rung_used,
            provider_used="deterministic_offline",
            p_calibrated=cb.p_calibrated,
            verified_claims_count=len(claims_t),
            rejected_claims_count=0,
            total_delta_amount="0.00",
            currency=currency,
            injection_flags=inj_flags,
            findings=findings_t,
            verified_claims=claims_t,
            action_draft="",
            csv_export="",
            abstention_reasons=cb.abstention_reasons,
            latency_ms=elapsed_ms,
        )

    verdict = "QUARANTINED_INJECTION" if inj_flags else "SETTLED_VERIFIED"
    exc_count = sum(1 for f in findings_t if f.code != "PROMPT_INJECTION_QUARANTINED")
    headline = (
        f"Reconciliation Found {currency} {delta} in Exceptions ({exc_count} Item{'s' if exc_count != 1 else ''} · {len(claims_t)} Claims Verified)"
        if exc_count > 0
        else f"Reconciled to the Exact Cent — 0 Exceptions Across {len(claims_t)} Verified Claims"
    )
    return WorkerRunResult(
        worker_id="statement_reconciler",
        verdict=verdict,
        headline=headline,
        summary=f"Exact Decimal statement reconciliation completed in {elapsed_ms} ms.",
        rung_used=cb.rung_used,
        provider_used="deterministic_offline",
        p_calibrated=cb.p_calibrated,
        verified_claims_count=len(claims_t),
        rejected_claims_count=0,
        total_delta_amount=str(delta),
        currency=currency,
        injection_flags=inj_flags,
        findings=findings_t,
        verified_claims=claims_t,
        action_draft=str(payload.get("draft") or ""),
        csv_export=str(payload.get("csv") or ""),
        abstention_reasons=(),
        latency_ms=elapsed_ms,
    )
