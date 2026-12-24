"""Core Open-Source Verified Workers Registry & Single-Omnibox Auto-Intent Detector."""

from __future__ import annotations

import re
from typing import Dict

from ..contract import WorkerId, WorkerRunRequest, WorkerRunResult
from ..token_vault import scrub_residual_pii
from .contract_sow_redliner import run_contract_sow_redliner
from .invoice_po_auditor import run_invoice_po_auditor
from .statement_reconciler import run_statement_reconciler

WORKER_CATALOG: Dict[str, Dict[str, str]] = {
    "invoice_po_auditor": {
        "id": "invoice_po_auditor",
        "title": "Audit Bill / Invoice",
        "pill": "Audit Bill",
        "description": "Line-item Decimal math, duplicate charges, PO rate drift, and hidden wire/FX/card fee audit.",
    },
    "contract_sow_redliner": {
        "id": "contract_sow_redliner",
        "title": "Check Contract / SOW",
        "pill": "Check Contract",
        "description": "Evergreen auto-renewal traps, uncapped liability, unilateral price hikes, Net-60/90 drag & missing W-9/DPA.",
    },
    "statement_reconciler": {
        "id": "statement_reconciler",
        "title": "Reconcile Ledger / CSV",
        "pill": "Reconcile CSV",
        "description": "Exact cent reconciliation between expected payouts/invoices and bank/card statements.",
    },
}

_CONTRACT_CUES = re.compile(
    r"\b(?:indemnif|liability|auto[- ]?renew|evergreen|governing law|termination|confidentiality|sow|statement of work|hereby agrees)\b",
    re.I,
)
_RECON_CUES = re.compile(
    r"\b(?:bank statement|payout|ledger|opening balance|closing balance|stripe_fee|processor_fee)\b",
    re.I,
)


def detect_worker_intent(primary_text: str, secondary_text: str = "") -> WorkerId:
    """Auto-route a single-omnibox drop to the right Verified Worker when `auto` is selected."""
    combined = f"{primary_text}\n{secondary_text}"
    if secondary_text.strip() and ("," in primary_text or "\t" in primary_text or _RECON_CUES.search(combined)):
        if not re.search(r"\bpurchase order\b|\bpo rate\b", secondary_text, re.I):
            return "statement_reconciler"
    if _CONTRACT_CUES.search(primary_text) and not re.search(r"\bsubtotal\b|\bqty\b", primary_text, re.I):
        return "contract_sow_redliner"
    if _RECON_CUES.search(primary_text) and ("," in primary_text or "|" in primary_text):
        return "statement_reconciler"
    return "invoice_po_auditor"


def execute_worker(req: WorkerRunRequest) -> WorkerRunResult:
    """Defense-in-depth PII scrub + dispatch to the requested Verified Worker."""
    safe_req = WorkerRunRequest(
        worker_id=req.worker_id,
        scrubbed_input=scrub_residual_pii(req.scrubbed_input),
        secondary_scrubbed_input=scrub_residual_pii(req.secondary_scrubbed_input),
        currency_hint=req.currency_hint,
        provider_mode=req.provider_mode,
    )
    wid = safe_req.worker_id
    if wid == "auto":
        wid = detect_worker_intent(safe_req.scrubbed_input, safe_req.secondary_scrubbed_input)
        safe_req = WorkerRunRequest(
            worker_id=wid,
            scrubbed_input=safe_req.scrubbed_input,
            secondary_scrubbed_input=safe_req.secondary_scrubbed_input,
            currency_hint=safe_req.currency_hint,
            provider_mode=safe_req.provider_mode,
        )

    if wid == "invoice_po_auditor":
        return run_invoice_po_auditor(safe_req)
    if wid == "contract_sow_redliner":
        return run_contract_sow_redliner(safe_req)
    if wid == "statement_reconciler":
        return run_statement_reconciler(safe_req)
    raise ValueError(f"Unsupported OSS worker_id: {wid!r}")
