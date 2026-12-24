"""VeriWorker Open-Source Core (`github.com/iRandomWalker/veriworker`).

100% pure Python 3.11+ standard library (0 third-party pip dependencies).
"""

from __future__ import annotations

__version__ = "0.1.0"

from .byte_verifier import EvidenceClaim, SpanVerificationOutcome, verify_claim_span
from .calibration_gate import (
    CalibrationMetrics,
    CircuitBreakerDecision,
    GateEvent,
    GateTelemetry,
    IsotonicCalibrator,
    PlattCalibrator,
    chow_optimal_abstention_threshold,
    compute_calibration_metrics,
    run_two_rung_circuit_breaker,
    summarize_approval_gate,
)
from .contract import WorkerRunRequest, WorkerRunResult, WorkerFinding
from .firewall import (
    ActionPolicyDecision,
    FirewallScanResult,
    WorkerActionPolicy,
    enforce_action_policy,
    post_filter_worker_output,
    scan_and_sanitize_input,
)
from .locale_num import ParsedCurrencyNumber, parse_currency_amount, extract_locale_numbers
from .math_sandbox import FormulaEvaluationResult, evaluate_verified_formula
from .token_vault import TokenVaultResult, detokenize_from_vault, scrub_residual_pii, tokenize_to_vault

__all__ = [
    "__version__",
    "ActionPolicyDecision",
    "CalibrationMetrics",
    "CircuitBreakerDecision",
    "EvidenceClaim",
    "FirewallScanResult",
    "FormulaEvaluationResult",
    "GateEvent",
    "GateTelemetry",
    "IsotonicCalibrator",
    "ParsedCurrencyNumber",
    "PlattCalibrator",
    "SpanVerificationOutcome",
    "TokenVaultResult",
    "WorkerActionPolicy",
    "WorkerFinding",
    "WorkerRunRequest",
    "WorkerRunResult",
    "chow_optimal_abstention_threshold",
    "compute_calibration_metrics",
    "detokenize_from_vault",
    "enforce_action_policy",
    "evaluate_verified_formula",
    "extract_locale_numbers",
    "parse_currency_amount",
    "post_filter_worker_output",
    "run_two_rung_circuit_breaker",
    "scan_and_sanitize_input",
    "scrub_residual_pii",
    "summarize_approval_gate",
    "tokenize_to_vault",
    "verify_claim_span",
]
