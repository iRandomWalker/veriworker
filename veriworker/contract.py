"""Shared wire-contract dataclasses & plugin protocols for VeriWorker OSS.

Enables clean one-way extensibility (`veriworker` OSS -> downstream custom/cloud runners)
without introducing any commercial, billing, or telemetry dependencies in OSS.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Literal, Optional, Protocol, Tuple

WorkerId = Literal["invoice_po_auditor", "contract_sow_redliner", "statement_reconciler"]
RunVerdict = Literal["SETTLED_VERIFIED", "QUARANTINED_INJECTION", "ABSTAINED_NEEDS_HUMAN"]
DerivationMode = Literal["SPAN_QUOTE", "DECIMAL_FORMULA"]
SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


@dataclass(frozen=True, slots=True)
class WorkerFinding:
    code: str
    severity: SeverityLevel
    title: str
    detail: str
    delta_amount: Optional[str] = None
    currency: str = "USD"
    evidence_quote: str = ""
    start_char: int = -1
    end_char: int = -1
    recommended_fix: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class WorkerRunRequest:
    worker_id: str
    scrubbed_input: str
    secondary_scrubbed_input: str = ""
    currency_hint: str = "AUTO"
    provider_mode: str = "deterministic_offline"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class WorkerRunResult:
    worker_id: str
    verdict: RunVerdict
    headline: str
    summary: str
    rung_used: int
    provider_used: str
    p_calibrated: float
    verified_claims_count: int
    rejected_claims_count: int
    total_delta_amount: str
    currency: str
    injection_flags: Tuple[str, ...]
    findings: Tuple[WorkerFinding, ...]
    verified_claims: Tuple[Dict[str, Any], ...]
    action_draft: str
    csv_export: str = ""
    abstention_reasons: Tuple[str, ...] = ()
    latency_ms: float = 0.0
    zero_raw_pii_verified: bool = True
    meta: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["injection_flags"] = list(self.injection_flags)
        d["findings"] = [f.to_dict() for f in self.findings]
        d["verified_claims"] = list(self.verified_claims)
        d["abstention_reasons"] = list(self.abstention_reasons)
        return d


class LLMProviderProtocol(Protocol):
    """Pluggable provider protocol (Ollama, single-user BYOK, or custom adapter)."""

    name: str

    def complete_json(self, system_prompt: str, user_prompt: str) -> Dict[str, Any]:
        ...
