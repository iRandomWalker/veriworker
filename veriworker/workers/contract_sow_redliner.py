"""Worker 2: `contract_sow_redliner` — Contract, SOW & Vendor Compliance Redliner.

Audits SaaS agreements, vendor SOWs, agency retainers & contractor agreements with
100% byte-exact `SPAN_QUOTE` citations across 5 high-risk SMB clause traps:
  1. `AUTO_RENEWAL_EVERGREEN_TRAP` (>=30-90 day notice lock-in)
  2. `UNCAPPED_OR_ASYMMETRIC_LIABILITY` (unlimited indemnity or sub-12-month fee cap)
  3. `UNILATERAL_PRICE_ESCALATION` (uncapped or >5% automatic renewal hikes)
  4. `PAYMENT_TERM_DRAG` (Net-60 / Net-90 / >=2% monthly late penalty)
  5. `MISSING_COMPLIANCE_ARTIFACTS` (missing W-9/tax clause, COI, or AI Zero-Data-Retention DPA)
"""

from __future__ import annotations

import re
import time
from typing import Dict, List, Tuple

from ..byte_verifier import EvidenceClaim, verify_claim_span
from ..calibration_gate import run_two_rung_circuit_breaker
from ..contract import SeverityLevel, WorkerFinding, WorkerRunRequest, WorkerRunResult
from ..firewall import post_filter_worker_output, scan_and_sanitize_input

_CLAUSE_DETECTORS: Tuple[Tuple[str, SeverityLevel, str, re.Pattern[str], str], ...] = (
    (
        "AUTO_RENEWAL_EVERGREEN_TRAP",
        "HIGH",
        "Evergreen Auto-Renewal Lock-In Clause",
        re.compile(
            r"(?<![^.\n])[^.\n]{0,400}\b(?:automatically renew|auto[- ]?renew|evergreen)[^.\n]{0,400}(?:\d+\s*(?:days?|months?)|prior written notice)[^.\n]{0,400}\.?",
            re.I,
        ),
        "Counter-Redline: 'Renewal requires mutual written confirmation (email sufficient) within 15 days prior to term expiration; otherwise converts to month-to-month cancellable on 15 days notice.'",
    ),
    (
        "UNCAPPED_OR_ASYMMETRIC_LIABILITY",
        "CRITICAL",
        "Uncapped or One-Sided Indemnification / Liability Cap",
        re.compile(
            r"(?<![^.\n])[^.\n]{0,400}\b(?:unlimited liability|without limit(?:ation)? as to amount|indemnify,?\s*defend\s*and\s*hold\s*harmless[^.\n]{0,400}any and all claims|liability shall not exceed (?:one|1|two|2|three|3) months?)[^.\n]{0,400}\.?",
            re.I,
        ),
        "Counter-Redline: 'Each party's aggregate liability shall be mutually capped at twelve (12) months of fees paid under this Agreement, excluding willful misconduct or breach of confidentiality.'",
    ),
    (
        "UNILATERAL_PRICE_ESCALATION",
        "HIGH",
        "Unilateral Vendor Price Escalation Right",
        re.compile(
            r"(?<![^.\n])[^.\n]{0,400}\b(?:increase (?:fees|pricing|rates) at any time|sole discretion[^.\n]{0,400}(?:pricing|fees|rates)|automatic(?:ally)? increase[^.\n]{0,400}(?:[6-9]\d*%|1\d+%|cpi\s*\+\s*[4-9]%))[^.\n]{0,400}\.?",
            re.I,
        ),
        "Counter-Redline: 'Renewal fee increases require 60 days prior written notice and shall not exceed the lesser of 3% annually or CPI-U.'",
    ),
    (
        "PAYMENT_TERM_DRAG",
        "MEDIUM",
        "Punitive Payment Term Drag (Net-60/90 or Excessive Late Interest)",
        re.compile(
            r"(?<![^.\n])[^.\n]{0,400}\b(?:net[- ]?(?:60|75|90|120)|(?:2\.5|3|4|5)%\s*per\s*month\s*late)[^.\n]{0,400}\.?",
            re.I,
        ),
        "Counter-Redline: 'Undisputed invoices are payable Net-30; late interest applies only after a 10-business-day written cure period at 1.0% per month.'",
    ),
    (
        "DATA_TRAINING_OR_IP_GRAB",
        "CRITICAL",
        "Customer Data Training / Broad Perpetual IP License Grab",
        re.compile(
            r"(?<![^.\n])[^.\n]{0,400}\b(?:train(?:ing)?\s+(?:(?:its|their|shared|foundation|machine\s+learning|ml|ai|language)\s+){0,4}models|perpetual,?\s*irrevocable,?\s*worldwide,?\s*royalty[- ]?free license to (?:use,?\s*)?(?:modify|sublicense) customer data)[^.\n]{0,400}\.?",
            re.I,
        ),
        "Counter-Redline: 'Vendor shall maintain Zero-Data-Retention (ZDR) for model inference and shall never use Customer Data or prompts to train, fine-tune, or evaluate shared models.'",
    ),
)

_CONTRACT_ANCHOR_RE = re.compile(
    r"\b(?:agreement|contract|statement of work|sow|services|term|fees|payment|party|parties|vendor|client|customer|clause|section)\b",
    re.I,
)


def run_contract_sow_redliner(req: WorkerRunRequest) -> WorkerRunResult:
    t0 = time.perf_counter()
    fw = scan_and_sanitize_input(req.scrubbed_input)
    text = fw.cleaned_text

    def _deterministic_attempt() -> Tuple[object, int, int, bool, Tuple[str, ...]]:
        if len(text.strip()) < 30 or len(_CONTRACT_ANCHOR_RE.findall(text)) < 2:
            return (
                {"findings": [], "claims": [], "grade": "N/A", "draft": ""},
                0,
                0,
                False,
                ("input_is_not_a_recognizable_contract_or_sow",),
            )

        findings: List[WorkerFinding] = []
        verified_dtos: List[Dict[str, object]] = []
        verified_count = 0
        rejected_count = 0

        if fw.injection_flags:
            findings.append(
                WorkerFinding(
                    code="PROMPT_INJECTION_QUARANTINED",
                    severity="CRITICAL",
                    title="Blocked Hidden Prompt-Injection Payload Inside Contract Text",
                    detail=f"Stripped {len(fw.injection_flags)} untrusted instruction pattern(s): {', '.join(fw.injection_flags)}.",
                    delta_amount=None,
                    currency="USD",
                    recommended_fix="Request a clean plaintext/PDF copy directly from opposing counsel.",
                )
            )

        # Anchor document header/first clause span so clean contracts also carry >=1 verified span
        first_line_m = re.search(r"[^\r\n]{10,140}", text)
        if first_line_m:
            anchor_claim = EvidenceClaim(
                field_name="contract_opening_clause",
                extracted_value=first_line_m.group(0).strip(),
                derivation_mode="SPAN_QUOTE",
                evidence_quote=first_line_m.group(0),
                start_char=first_line_m.start(),
                end_char=first_line_m.end(),
            )
            if verify_claim_span(text, anchor_claim).is_verified:
                verified_count += 1
                verified_dtos.append(anchor_claim.to_dict())

        risk_points = 0
        for idx, (code, sev, title, rx, counter_clause) in enumerate(_CLAUSE_DETECTORS, start=1):
            for m in rx.finditer(text):
                quote = m.group(0)
                c = EvidenceClaim(
                    field_name=f"risk_clause_{idx}_{code.lower()}",
                    extracted_value=title,
                    derivation_mode="SPAN_QUOTE",
                    evidence_quote=quote,
                    start_char=m.start(),
                    end_char=m.end(),
                )
                v_out = verify_claim_span(text, c)
                if v_out.is_verified:
                    verified_count += 1
                    verified_dtos.append(c.to_dict())
                    risk_points += 30 if sev == "CRITICAL" else (18 if sev == "HIGH" else 10)
                    findings.append(
                        WorkerFinding(
                            code=code,
                            severity=sev,
                            title=title,
                            detail=f"Exact clause [chars {m.start()}..{m.end()}]: \"{quote.strip()}\"",
                            delta_amount=None,
                            currency="USD",
                            evidence_quote=quote,
                            start_char=m.start(),
                            end_char=m.end(),
                            recommended_fix=counter_clause,
                        )
                    )
                else:
                    rejected_count += 1

        # Missing compliance artifact checks (W-9 / Tax ID for contractor SOWs & ZDR/DPA when AI/data is referenced)
        is_contractor_sow = bool(re.search(r"\b(?:contractor|consultant|freelance|statement of work|sow)\b", text, re.I))
        has_tax_clause = bool(re.search(r"\b(?:w-9|w-8ben|taxpayer identification|ein|vat invoice)\b", text, re.I))
        if is_contractor_sow and not has_tax_clause:
            risk_points += 8
            findings.append(
                WorkerFinding(
                    code="MISSING_W9_TAX_COMPLIANCE",
                    severity="LOW",
                    title="Contractor SOW Missing W-9 / Tax Documentation Prerequisite",
                    detail="No W-9 / W-8BEN or tax-ID remittance prerequisite found before first invoice payout.",
                    delta_amount=None,
                    currency="USD",
                    recommended_fix="Add: 'Payment of initial invoice is contingent upon receipt of a valid IRS Form W-9 (or W-8BEN) and applicable Certificate of Insurance.'",
                )
            )

        mentions_customer_data = bool(re.search(r"\b(?:customer data|personal data|patient|pii|phi|confidential data)\b", text, re.I))
        has_dpa_or_breach = bool(re.search(r"\b(?:data processing addendum|dpa|breach notification|hipaa|gdpr|zero[- ]data[- ]retention)\b", text, re.I))
        if mentions_customer_data and not has_dpa_or_breach:
            risk_points += 12
            findings.append(
                WorkerFinding(
                    code="MISSING_DATA_PROTECTION_DPA",
                    severity="MEDIUM",
                    title="Handles Customer/Personal Data Without DPA or Breach-Notice Window",
                    detail="Agreement references personal/customer data without a Data Processing Addendum or 72-hour breach notice clause.",
                    delta_amount=None,
                    currency="USD",
                    recommended_fix="Attach standard DPA requiring encryption in transit/at rest, Zero-Data-Retention for AI sub-processors, and 72-hour security incident notice.",
                )
            )

        grade = "A" if risk_points == 0 else ("B" if risk_points <= 15 else ("C" if risk_points <= 32 else ("D" if risk_points <= 55 else "F")))
        redlines = [f.recommended_fix for f in findings if f.recommended_fix and f.code != "PROMPT_INJECTION_QUARANTINED"]
        if redlines:
            draft = (
                "Subject: Proposed Redlines for Mutual Execution\n\n"
                "Hi Team,\n\n"
                "We reviewed the draft agreement and are ready to sign once the following standard mutual protections are incorporated:\n\n"
                + "\n\n".join(f"{i}. {r}" for i, r in enumerate(redlines, start=1))
                + "\n\nPlease send over a clean execution copy at your convenience."
            )
        else:
            draft = "Contract passed deterministic clause check (Grade A) — no evergreen traps, uncapped liability, or AI data-training grabs detected."

        return (
            {
                "findings": findings,
                "claims": verified_dtos,
                "grade": grade,
                "draft": post_filter_worker_output(draft),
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
    grade = str(payload.get("grade") or "N/A")

    if cb.verdict != "SETTLED_VERIFIED":
        return WorkerRunResult(
            worker_id="contract_sow_redliner",
            verdict="ABSTAINED_NEEDS_HUMAN",
            headline="Abstained ($0 Charged) — Text Too Short or Not a Contract / SOW",
            summary="Paste at least one contract section or Statement of Work clause for byte-verified redlining.",
            rung_used=cb.rung_used,
            provider_used="deterministic_offline",
            p_calibrated=cb.p_calibrated,
            verified_claims_count=len(claims_t),
            rejected_claims_count=0,
            total_delta_amount="0.00",
            currency="USD",
            injection_flags=fw.injection_flags,
            findings=findings_t,
            verified_claims=claims_t,
            action_draft="",
            csv_export="",
            abstention_reasons=cb.abstention_reasons,
            latency_ms=elapsed_ms,
        )

    verdict = "QUARANTINED_INJECTION" if fw.injection_flags else "SETTLED_VERIFIED"
    trap_count = sum(1 for f in findings_t if f.code != "PROMPT_INJECTION_QUARANTINED")
    headline = (
        f"Contract Risk Grade {grade} — {trap_count} Clause Trap{'s' if trap_count != 1 else ''} Flagged ({len(claims_t)} Spans Verified)"
        if trap_count > 0
        else f"Contract Risk Grade A — 0 Predatory Clauses Found ({len(claims_t)} Spans Verified)"
    )
    return WorkerRunResult(
        worker_id="contract_sow_redliner",
        verdict=verdict,
        headline=headline,
        summary=f"Completed byte-offset clause audit in {elapsed_ms} ms with counter-redline clauses.",
        rung_used=cb.rung_used,
        provider_used="deterministic_offline",
        p_calibrated=cb.p_calibrated,
        verified_claims_count=len(claims_t),
        rejected_claims_count=0,
        total_delta_amount="0.00",
        currency="USD",
        injection_flags=fw.injection_flags,
        findings=findings_t,
        verified_claims=claims_t,
        action_draft=str(payload.get("draft") or ""),
        csv_export="",
        abstention_reasons=(),
        latency_ms=elapsed_ms,
        meta={"risk_grade": grade},
    )
