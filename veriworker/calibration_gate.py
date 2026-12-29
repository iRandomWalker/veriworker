"""Platt & PAVA Isotonic Calibration, Chow Optimal Abstention & Hard 2-Rung Circuit Breaker.

Dual-engine execution: GIL-free Rust O(N) PAVA & Newton-Raphson Platt solver (`veriworker._core_rs`)
with 100%-compatible pure-Python stdlib fallback.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Callable, List, Optional, Sequence, Tuple

from .rust_accel import _RUST_MOD

MAX_LLM_CALLS_PER_TASK = 2


def _sigmoid(z: float) -> float:
    if z >= 0.0:
        ez = math.exp(-z)
        return 1.0 / (1.0 + ez)
    ez = math.exp(z)
    return ez / (1.0 + ez)


def _logit(p: float) -> float:
    p_clip = min(1.0 - 1e-12, max(1e-12, p))
    return math.log(p_clip / (1.0 - p_clip))


@dataclass(frozen=True, slots=True)
class CalibrationMetrics:
    ece: float
    mce: float
    brier: float
    bins: Tuple[Tuple[float, float, float, int], ...]


@dataclass(frozen=True, slots=True)
class GateEvent:
    decision: str  # 'approved' | 'edited' | 'rejected'
    decision_seconds: float
    policy_valid_after_edit: bool = True


@dataclass(frozen=True, slots=True)
class GateTelemetry:
    total_reviews: int
    approval_rate: float
    edit_rate: float
    rejection_rate: float
    mean_decision_seconds: float
    rubber_stamp_theatre_detected: bool
    policy_violation_edits_blocked: int


@dataclass(frozen=True, slots=True)
class CircuitBreakerDecision:
    verdict: str  # 'SETTLED_VERIFIED' | 'ABSTAINED_NEEDS_HUMAN'
    rung_used: int
    llm_calls_made: int
    p_calibrated: float
    quota_charged: int
    payload: object
    abstention_reasons: Tuple[str, ...] = ()


def compute_calibration_metrics_python(
    probs: Sequence[float],
    labels: Sequence[bool],
    n_bins: int = 10,
) -> CalibrationMetrics:
    """Pure-Python stdlib reference ECE, MCE, and Brier score computation."""
    n = len(probs)
    if n == 0 or len(labels) != n or n_bins <= 0:
        raise ValueError("probs and labels must be non-empty and equal length")

    brier = sum((p - (1.0 if y else 0.0)) ** 2 for p, y in zip(probs, labels)) / n
    ece = 0.0
    mce = 0.0
    bin_rows: List[Tuple[float, float, float, int]] = []

    for b in range(n_bins):
        low = b / n_bins
        high = (b + 1) / n_bins
        idxs = [
            i
            for i, p in enumerate(probs)
            if (low <= p < high) or (b == n_bins - 1 and low <= p <= high)
        ]
        if not idxs:
            continue
        mean_conf = sum(probs[i] for i in idxs) / len(idxs)
        emp_acc = sum(1.0 if labels[i] else 0.0 for i in idxs) / len(idxs)
        gap = abs(mean_conf - emp_acc)
        ece += (len(idxs) / n) * gap
        mce = max(mce, gap)
        bin_rows.append((round(low, 2), round(mean_conf, 4), round(emp_acc, 4), len(idxs)))

    return CalibrationMetrics(
        ece=round(ece, 5),
        mce=round(mce, 5),
        brier=round(brier, 5),
        bins=tuple(bin_rows),
    )


def compute_calibration_metrics(
    probs: Sequence[float],
    labels: Sequence[bool],
    n_bins: int = 10,
    *,
    use_rust: bool = True,
) -> CalibrationMetrics:
    """Compute Expected Calibration Error (ECE), Maximum Calibration Error (MCE), and Brier score."""
    if use_rust and _RUST_MOD is not None:
        ece, mce, brier, bins = _RUST_MOD.compute_calibration_metrics_rs(
            [float(p) for p in probs],
            [bool(y) for y in labels],
            int(n_bins),
        )
        return CalibrationMetrics(
            ece=float(ece),
            mce=float(mce),
            brier=float(brier),
            bins=tuple((float(lo), float(mc), float(ea), int(cnt)) for lo, mc, ea, cnt in bins),
        )
    return compute_calibration_metrics_python(probs, labels, n_bins=n_bins)


class PlattCalibrator:
    """Post-hoc Platt Scaling `p_cal = sigmoid(a * logit(s) + b)` with Bayesian target smoothing."""

    def __init__(self, a: float = 1.15, b: float = 0.08) -> None:
        self.a: float = a
        self.b: float = b

    def fit_python(self, raw_scores: Sequence[float], labels: Sequence[bool], max_iter: int = 80) -> "PlattCalibrator":
        n = len(raw_scores)
        if n == 0 or len(labels) != n:
            raise ValueError("raw_scores and labels must match and be non-empty")

        xs = [_logit(s) for s in raw_scores]
        n_pos = sum(1 for y in labels if y)
        n_neg = n - n_pos
        t_pos = (n_pos + 1.0) / (n_pos + 2.0)
        t_neg = 1.0 / (n_neg + 2.0)
        ts = [t_pos if y else t_neg for y in labels]

        a, b = 0.0, 0.0
        reg = 1e-4

        def _loss(ca: float, cb: float) -> float:
            total = 0.5 * reg * (ca * ca + cb * cb)
            for x, t in zip(xs, ts):
                z = ca * x + cb
                total += max(z, 0.0) - z * t + math.log1p(math.exp(-abs(z)))
            return total

        cur_loss = _loss(a, b)
        for _ in range(max_iter):
            g_a = reg * a
            g_b = reg * b
            h_aa = reg
            h_ab = 0.0
            h_bb = reg

            for x, t in zip(xs, ts):
                p = _sigmoid(a * x + b)
                diff = p - t
                w = p * (1.0 - p)
                g_a += diff * x
                g_b += diff
                h_aa += w * x * x
                h_ab += w * x
                h_bb += w

            det = h_aa * h_bb - h_ab * h_ab
            if det <= 1e-15:
                break
            da = (h_bb * g_a - h_ab * g_b) / det
            db = (-h_ab * g_a + h_aa * g_b) / det

            step = 1.0
            while step >= 1e-4:
                na = a - step * da
                nb = b - step * db
                n_loss = _loss(na, nb)
                if n_loss <= cur_loss + 1e-12:
                    a, b, cur_loss = na, nb, n_loss
                    break
                step *= 0.5
            if step * (abs(da) + abs(db)) < 1e-7:
                break

        self.a = a
        self.b = b
        return self

    def fit(
        self,
        raw_scores: Sequence[float],
        labels: Sequence[bool],
        max_iter: int = 80,
        *,
        use_rust: bool = True,
    ) -> "PlattCalibrator":
        if use_rust and _RUST_MOD is not None:
            a, b = _RUST_MOD.fit_platt_newton_rs(
                [float(s) for s in raw_scores],
                [bool(y) for y in labels],
                int(max_iter),
            )
            self.a = float(a)
            self.b = float(b)
            return self
        return self.fit_python(raw_scores, labels, max_iter=max_iter)

    def predict(self, raw_score: float) -> float:
        return round(_sigmoid(self.a * _logit(raw_score) + self.b), 4)


class IsotonicCalibrator:
    """Exact O(N) Pool-Adjacent-Violators Algorithm (PAVA) monotone probability calibrator."""

    def __init__(
        self,
        thresholds: Optional[Sequence[float]] = None,
        values: Optional[Sequence[float]] = None,
    ) -> None:
        self._thresholds: List[float] = list(thresholds) if thresholds else [0.35, 0.55, 0.72, 0.85, 0.94, 1.0]
        self._values: List[float] = list(values) if values else [0.22, 0.51, 0.74, 0.88, 0.95, 0.985]

    def fit_python(self, raw_scores: Sequence[float], labels: Sequence[bool]) -> "IsotonicCalibrator":
        if not raw_scores or len(raw_scores) != len(labels):
            raise ValueError("raw_scores and labels must match and be non-empty")

        paired = sorted(zip(raw_scores, (1.0 if y else 0.0 for y in labels)), key=lambda z: z[0])
        blocks: List[List[float]] = []
        for x, y in paired:
            blocks.append([x, x, y, 1.0])
            while len(blocks) >= 2:
                mean_prev = blocks[-2][2] / blocks[-2][3]
                mean_curr = blocks[-1][2] / blocks[-1][3]
                if mean_prev > mean_curr:
                    curr = blocks.pop()
                    blocks[-1][1] = curr[1]
                    blocks[-1][2] += curr[2]
                    blocks[-1][3] += curr[3]
                else:
                    break

        self._thresholds = [blk[1] for blk in blocks]
        self._values = [min(0.995, max(0.005, blk[2] / blk[3])) for blk in blocks]
        return self

    def fit(
        self,
        raw_scores: Sequence[float],
        labels: Sequence[bool],
        *,
        use_rust: bool = True,
    ) -> "IsotonicCalibrator":
        if use_rust and _RUST_MOD is not None:
            thresholds, values = _RUST_MOD.fit_isotonic_pava_rs(
                [float(s) for s in raw_scores],
                [bool(y) for y in labels],
            )
            self._thresholds = [float(t) for t in thresholds]
            self._values = [float(v) for v in values]
            return self
        return self.fit_python(raw_scores, labels)

    def predict(self, raw_score: float) -> float:
        clamped = min(1.0, max(0.0, raw_score))
        if not self._thresholds:
            return round(clamped, 4)
        for thresh, val in zip(self._thresholds, self._values):
            if clamped <= thresh:
                return round(val, 4)
        return round(self._values[-1], 4)


def chow_optimal_abstention_threshold(
    cost_false_positive: float = 1.0,
    cost_false_negative: float = 1.0,
    cost_abstain: float = 0.14,
) -> Tuple[float, float]:
    """Chow's Bayes-optimal reject option returning `(lower_reject_thresh, upper_settle_thresh)`."""
    if cost_abstain <= 0 or cost_false_positive <= 0 or cost_false_negative <= 0:
        raise ValueError("All Chow decision costs must be strictly positive")
    upper = max(0.5, 1.0 - (cost_abstain / cost_false_positive))
    lower = min(0.5, cost_abstain / cost_false_negative)
    return round(lower, 4), round(upper, 4)


def summarize_approval_gate(events: Sequence[GateEvent], min_sample_for_theatre: int = 10) -> GateTelemetry:
    """Detect rubber-stamp approval theatre (`>=95%` approvals with `<=2%` edits over `>=10` reviews)."""
    n = len(events)
    if n == 0:
        return GateTelemetry(0, 0.0, 0.0, 0.0, 0.0, False, 0)

    approvals = sum(1 for e in events if e.decision == "approved")
    edits = sum(1 for e in events if e.decision == "edited")
    rejects = sum(1 for e in events if e.decision == "rejected")
    blocked = sum(1 for e in events if not e.policy_valid_after_edit)
    mean_sec = sum(e.decision_seconds for e in events) / n

    app_rate = approvals / n
    edit_rate = edits / n
    rej_rate = rejects / n
    theatre = (n >= min_sample_for_theatre) and (app_rate >= 0.95) and (edit_rate <= 0.02)

    return GateTelemetry(
        total_reviews=n,
        approval_rate=round(app_rate, 4),
        edit_rate=round(edit_rate, 4),
        rejection_rate=round(rej_rate, 4),
        mean_decision_seconds=round(mean_sec, 2),
        rubber_stamp_theatre_detected=theatre,
        policy_violation_edits_blocked=blocked,
    )


def compute_composite_confidence(
    *,
    verified_claims: int,
    rejected_claims: int,
    schema_complete: bool,
    firewall_risk_score: float = 0.0,
    calibrator: Optional[IsotonicCalibrator] = None,
) -> float:
    """Map deterministic claim-verification ratio & schema health to calibrated probability `p_cal`."""
    total = verified_claims + rejected_claims
    if not schema_complete or total == 0 or rejected_claims > 0:
        raw = 0.25 if total == 0 else max(0.10, (verified_claims / total) * 0.65)
    else:
        coverage_bonus = min(0.12, 0.03 * verified_claims)
        raw = min(0.99, 0.87 + coverage_bonus - 0.15 * firewall_risk_score)
    cal = calibrator or IsotonicCalibrator()
    return cal.predict(raw)


RungAttemptFn = Callable[[], Tuple[object, int, int, bool, Tuple[str, ...]]]


def run_two_rung_circuit_breaker(
    *,
    rung0_attempt: Optional[RungAttemptFn] = None,
    rung1_llm_attempt: Optional[RungAttemptFn] = None,
    rung2_llm_attempt: Optional[RungAttemptFn] = None,
    upper_settle_threshold: float = 0.86,
    firewall_risk_score: float = 0.0,
    calibrator: Optional[IsotonicCalibrator] = None,
) -> CircuitBreakerDecision:
    """Execute Rung 0 (deterministic) -> Rung 1 -> Rung 2 (`<= 2` LLM calls max, `$0` quota on abstention)."""
    llm_calls = 0
    last_payload: object = None
    last_reasons: Tuple[str, ...] = ("no_rung_succeeded",)
    last_p = 0.0

    if rung0_attempt is not None:
        payload, ver, rej, schema_ok, reasons = rung0_attempt()
        p_cal = compute_composite_confidence(
            verified_claims=ver,
            rejected_claims=rej,
            schema_complete=schema_ok,
            firewall_risk_score=firewall_risk_score,
            calibrator=calibrator,
        )
        last_payload, last_reasons, last_p = payload, reasons, p_cal
        if schema_ok and ver > 0 and rej == 0 and p_cal >= upper_settle_threshold:
            return CircuitBreakerDecision(
                verdict="SETTLED_VERIFIED",
                rung_used=0,
                llm_calls_made=0,
                p_calibrated=p_cal,
                quota_charged=1,
                payload=payload,
                abstention_reasons=(),
            )

    for rung_idx, fn in ((1, rung1_llm_attempt), (2, rung2_llm_attempt)):
        if fn is None or llm_calls >= MAX_LLM_CALLS_PER_TASK:
            continue
        llm_calls += 1
        payload, ver, rej, schema_ok, reasons = fn()
        p_cal = compute_composite_confidence(
            verified_claims=ver,
            rejected_claims=rej,
            schema_complete=schema_ok,
            firewall_risk_score=firewall_risk_score,
            calibrator=calibrator,
        )
        last_payload, last_reasons, last_p = payload, reasons, p_cal
        if schema_ok and ver > 0 and rej == 0 and p_cal >= upper_settle_threshold:
            return CircuitBreakerDecision(
                verdict="SETTLED_VERIFIED",
                rung_used=rung_idx,
                llm_calls_made=llm_calls,
                p_calibrated=p_cal,
                quota_charged=1,
                payload=payload,
                abstention_reasons=(),
            )

    return CircuitBreakerDecision(
        verdict="ABSTAINED_NEEDS_HUMAN",
        rung_used=min(2, llm_calls),
        llm_calls_made=llm_calls,
        p_calibrated=last_p,
        quota_charged=0,
        payload=last_payload,
        abstention_reasons=last_reasons or ("insufficient_verified_claims_below_chow_threshold",),
    )
