"""VeriWorker Open-Source Core (`github.com/iRandomWalker/veriworker`).

Zero external `pip` dependencies: pure Python 3.11–3.15+ stdlib with optional
GIL-free Rust + PyO3 (`abi3-py311`) native acceleration (`veriworker._core_rs`).
"""

from __future__ import annotations

__version__ = "0.2.0"

from .byte_verifier import EvidenceClaim, SpanVerificationOutcome, verify_claim_span, verify_claims_batch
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
from .contract import WorkerFinding, WorkerRunRequest, WorkerRunResult
from .firewall import (
    ActionPolicyDecision,
    FirewallScanResult,
    WorkerActionPolicy,
    enforce_action_policy,
    post_filter_worker_output,
    scan_and_sanitize_input,
)
from .locale_num import ParsedCurrencyNumber, detect_dominant_currency, extract_locale_numbers, parse_currency_amount
from .math_sandbox import FormulaEvaluationResult, evaluate_verified_formula
from .rust_accel import HAS_RUST_CORE, RUST_CORE_VERSION
from .token_vault import TokenVaultResult, detokenize_from_vault, scrub_residual_pii, tokenize_to_vault

__all__ = [
    "__version__",
    "HAS_RUST_CORE",
    "RUST_CORE_VERSION",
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
    "detect_dominant_currency",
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
    "verify_claims_batch",
]
