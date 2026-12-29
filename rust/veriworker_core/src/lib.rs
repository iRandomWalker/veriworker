//! `veriworker._core_rs` — GIL-Free Rust + PyO3 (`abi3-py311`) Native Accelerator for VeriWorker.
//!
//! Compiles to a single Python Stable Limited ABI (`abi3`) binary wheel compatible with
//! Python 3.11, 3.12, 3.13, 3.14, and 3.15+, releasing the Python GIL (`py.detach`) during
//! heavy CPU text scanning, fixed-point financial parsing, span grounding, and calibration.

pub mod calibration;
pub mod decimal_locale;
pub mod firewall;
pub mod vault;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyDict;

#[pyfunction]
fn rust_core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Tokenize raw PII/PHI text in GIL-free Rust DFA, returning `(scrubbed_text, forward_dict, reverse_dict, counts_dict)`.
#[pyfunction]
fn tokenize_to_vault_rs<'py>(
    py: Python<'py>,
    raw_text: &str,
) -> PyResult<(
    String,
    Bound<'py, PyDict>,
    Bound<'py, PyDict>,
    Bound<'py, PyDict>,
)> {
    let out = py.detach(|| vault::tokenize_to_vault_native(raw_text));

    let fwd = PyDict::new(py);
    for (k, v) in out.forward_pairs {
        fwd.set_item(k, v)?;
    }
    let rev = PyDict::new(py);
    for (k, v) in out.reverse_pairs {
        rev.set_item(k, v)?;
    }
    let cnt = PyDict::new(py);
    for (k, v) in out.counts_pairs {
        cnt.set_item(k, v)?;
    }
    Ok((out.scrubbed_text, fwd, rev, cnt))
}

/// Single-pass O(N) Aho-Corasick LeftmostLongest PII re-hydration in GIL-free Rust.
#[pyfunction]
fn detokenize_from_vault_rs(
    py: Python<'_>,
    scrubbed_text: &str,
    reverse_map: &Bound<'_, PyDict>,
) -> PyResult<String> {
    if scrubbed_text.is_empty() || reverse_map.is_empty() {
        return Ok(scrubbed_text.to_string());
    }
    let mut tokens = Vec::with_capacity(reverse_map.len());
    let mut replacements = Vec::with_capacity(reverse_map.len());
    for (k, v) in reverse_map.iter() {
        tokens.push(k.extract::<String>()?);
        replacements.push(v.extract::<String>()?);
    }
    Ok(py.detach(|| vault::detokenize_from_vault_native(scrubbed_text, &tokens, &replacements)))
}

/// Strip indirect prompt-injection payloads & embedded API keys in GIL-free Rust DFA.
#[pyfunction]
fn scan_and_sanitize_input_rs(
    py: Python<'_>,
    raw_text: &str,
) -> (String, Vec<String>, Vec<String>, f64) {
    let res = py.detach(|| firewall::scan_and_sanitize_input_native(raw_text));
    (
        res.cleaned_text,
        res.injection_flags,
        res.quarantined_snippets,
        res.risk_score,
    )
}

/// Block secret/canary/system-prompt leaks (including Base64) & unauthorized commitments in GIL-free Rust.
#[pyfunction]
#[pyo3(signature = (output_text, system_prompt="", canaries=Vec::new()))]
fn post_filter_worker_output_rs(
    py: Python<'_>,
    output_text: &str,
    system_prompt: &str,
    canaries: Vec<String>,
) -> String {
    py.detach(|| firewall::post_filter_worker_output_native(output_text, system_prompt, &canaries))
}

/// Parse a single multi-locale currency string into `(normalized_decimal_str, currency_iso, raw_token)`.
#[pyfunction]
#[pyo3(signature = (raw, default_currency="USD"))]
fn parse_currency_amount_rs(
    py: Python<'_>,
    raw: &str,
    default_currency: &str,
) -> Option<(String, String, String)> {
    py.detach(|| decimal_locale::parse_currency_amount_native(raw, default_currency))
}

/// Detect dominant ISO-4217 currency code in GIL-free Rust.
#[pyfunction]
#[pyo3(signature = (text, fallback="USD"))]
fn detect_dominant_currency_rs(py: Python<'_>, text: &str, fallback: &str) -> String {
    py.detach(|| decimal_locale::detect_dominant_currency_native(text, fallback))
}

/// Extract all localized currency/numeric spans into `Vec<(normalized_decimal_str, currency_iso, start_char, end_char)>`.
#[pyfunction]
#[pyo3(signature = (text, default_currency="USD"))]
fn extract_locale_numbers_rs(
    py: Python<'_>,
    text: &str,
    default_currency: &str,
) -> Vec<(String, String, usize, usize)> {
    py.detach(|| decimal_locale::extract_locale_numbers_native(text, default_currency))
}

#[pyfunction]
#[pyo3(signature = (evidence_quote, numeric_target_str, currency_or_unit="USD", tolerance_str="0.01"))]
fn verify_quote_numeric_rs(
    py: Python<'_>,
    evidence_quote: &str,
    numeric_target_str: &str,
    currency_or_unit: &str,
    tolerance_str: &str,
) -> (bool, &'static str, Option<String>) {
    py.detach(|| {
        decimal_locale::verify_quote_numeric_native(
            evidence_quote,
            numeric_target_str,
            currency_or_unit,
            tolerance_str,
        )
    })
}

/// Batch GIL-free claim span verifier: transfers `source_text` once and verifies N claims in O(1) slice lookups.
#[pyfunction]
#[pyo3(signature = (source_text, claims, tolerance_str="0.01", min_quote_chars=2))]
fn verify_claims_batch_rs(
    py: Python<'_>,
    source_text: &str,
    claims: Vec<(isize, isize, String, Option<String>, String)>,
    tolerance_str: &str,
    min_quote_chars: usize,
) -> Vec<(bool, &'static str, Option<String>)> {
    py.detach(|| {
        decimal_locale::verify_claims_batch_native(
            source_text,
            &claims,
            tolerance_str,
            min_quote_chars,
        )
    })
}

/// Fast fail-closed character-offset & `i128` fixed-point claim grounding verifier in GIL-free Rust.
#[pyfunction]
#[pyo3(signature = (source_text, start_char, end_char, evidence_quote, numeric_target_str=None, currency_or_unit="USD", tolerance_str="0.01", min_quote_chars=2))]
#[allow(clippy::too_many_arguments)]
fn verify_span_quote_rs(
    py: Python<'_>,
    source_text: &str,
    start_char: isize,
    end_char: isize,
    evidence_quote: &str,
    numeric_target_str: Option<&str>,
    currency_or_unit: &str,
    tolerance_str: &str,
    min_quote_chars: usize,
) -> (bool, &'static str, Option<String>) {
    py.detach(|| {
        decimal_locale::verify_span_quote_native(
            source_text,
            start_char,
            end_char,
            evidence_quote,
            numeric_target_str,
            currency_or_unit,
            tolerance_str,
            min_quote_chars,
        )
    })
}

/// Compute `(ece, mce, brier, bins)` in GIL-free Rust.
#[pyfunction]
#[pyo3(signature = (probs, labels, n_bins=10))]
fn compute_calibration_metrics_rs(
    py: Python<'_>,
    probs: Vec<f64>,
    labels: Vec<bool>,
    n_bins: usize,
) -> PyResult<(f64, f64, f64, Vec<(f64, f64, f64, usize)>)> {
    py.detach(|| calibration::compute_calibration_metrics_native(&probs, &labels, n_bins))
        .map_err(PyValueError::new_err)
}

/// Fit exact O(N) Pool-Adjacent-Violators (PAVA) isotonic calibrator in GIL-free Rust.
#[pyfunction]
fn fit_isotonic_pava_rs(
    py: Python<'_>,
    raw_scores: Vec<f64>,
    labels: Vec<bool>,
) -> PyResult<(Vec<f64>, Vec<f64>)> {
    py.detach(|| calibration::fit_isotonic_pava_native(&raw_scores, &labels))
        .map_err(PyValueError::new_err)
}

/// Fit damped Newton-Raphson Platt Scaling calibrator in GIL-free Rust.
#[pyfunction]
#[pyo3(signature = (raw_scores, labels, max_iter=80))]
fn fit_platt_newton_rs(
    py: Python<'_>,
    raw_scores: Vec<f64>,
    labels: Vec<bool>,
    max_iter: usize,
) -> PyResult<(f64, f64)> {
    py.detach(|| calibration::fit_platt_newton_native(&raw_scores, &labels, max_iter))
        .map_err(PyValueError::new_err)
}

#[pymodule]
fn _core_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(rust_core_version, m)?)?;
    m.add_function(wrap_pyfunction!(tokenize_to_vault_rs, m)?)?;
    m.add_function(wrap_pyfunction!(detokenize_from_vault_rs, m)?)?;
    m.add_function(wrap_pyfunction!(scan_and_sanitize_input_rs, m)?)?;
    m.add_function(wrap_pyfunction!(post_filter_worker_output_rs, m)?)?;
    m.add_function(wrap_pyfunction!(parse_currency_amount_rs, m)?)?;
    m.add_function(wrap_pyfunction!(detect_dominant_currency_rs, m)?)?;
    m.add_function(wrap_pyfunction!(extract_locale_numbers_rs, m)?)?;
    m.add_function(wrap_pyfunction!(verify_quote_numeric_rs, m)?)?;
    m.add_function(wrap_pyfunction!(verify_claims_batch_rs, m)?)?;
    m.add_function(wrap_pyfunction!(verify_span_quote_rs, m)?)?;
    m.add_function(wrap_pyfunction!(compute_calibration_metrics_rs, m)?)?;
    m.add_function(wrap_pyfunction!(fit_isotonic_pava_rs, m)?)?;
    m.add_function(wrap_pyfunction!(fit_platt_newton_rs, m)?)?;
    Ok(())
}
