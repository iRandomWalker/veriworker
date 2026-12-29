//! Multi-Locale Currency Parser, `i128` Fixed-Point Base-10 Normalizer & Span Verifier in GIL-free Rust.
//!
//! Guarantees 100% numeric & Unicode-character-offset parity with `veriworker/locale_num.py`
//! and `veriworker/byte_verifier.py`.

use regex::{Regex, RegexBuilder};
use std::collections::HashMap;
use std::sync::OnceLock;

struct LocaleEngine {
    currency_prefix_re: Regex,
    span_num_re: Regex,
    iso_word_res: Vec<(&'static str, Regex)>,
}

static LOCALE_ENGINE: OnceLock<LocaleEngine> = OnceLock::new();

fn build_locale_engine() -> LocaleEngine {
    let currency_prefix_re = RegexBuilder::new(
        r"^\s*(\()?\s*([-+])?\s*(US\$|CA\$|AU\$|MX\$|R\$|A\$|S\$|C\$|CHF|USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|KES|MXN|CAD|AUD|SGD|KRW|[$€£₹₦₱¥₩])?\s*([-+])?\s*([0-9][0-9.,' \u{00A0}]*[0-9]|[0-9]+)\s*(USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|CHF|KES|MXN|CAD|AUD|SGD|KRW|[$€£₹₦₱¥₩])?\s*(\))?\s*$",
    )
    .build()
    .expect("valid currency_prefix_re");

    // Without lookbehind: use pure ASCII `[0-9]` digits for SIMD DFA speed
    let span_num_re = RegexBuilder::new(
        r"(?:[-+][ \t]*)?(?:(?:US\$|CA\$|AU\$|MX\$|R\$|A\$|S\$|C\$|CHF|USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|KES|MXN|CAD|AUD|SGD|KRW|[$€£₹₦₱¥₩])[ \t]*)?[-+]?(?:[0-9]{1,3}(?:,[0-9]{2})*,[0-9]{3}(?:\.[0-9]+)?|[0-9]{1,3}(?:[.,' \u{00A0}][0-9]{3})+(?:[.,][0-9]+)?|[0-9]+(?:[.,][0-9]+)?)(?:[ \t]*(?:USD|EUR|GBP|INR|BRL|NGN|PHP|JPY|CHF|KES|MXN|CAD|AUD|SGD|KRW|[$€£₹₦₱¥₩]))?",
    )
    .build()
    .expect("valid span_num_re");

    let isos = [
        "CHF", "EUR", "GBP", "INR", "BRL", "NGN", "PHP", "JPY", "CAD", "AUD", "SGD", "MXN",
        "KES", "KRW", "USD",
    ];
    let iso_word_res = isos
        .into_iter()
        .map(|code| {
            let rx = RegexBuilder::new(&format!(r"\b{}\b", code))
                .unicode(false)
                .build()
                .expect("valid iso regex");
            (code, rx)
        })
        .collect();

    LocaleEngine {
        currency_prefix_re,
        span_num_re,
        iso_word_res,
    }
}

#[inline]
fn get_locale_engine() -> &'static LocaleEngine {
    LOCALE_ENGINE.get_or_init(build_locale_engine)
}

fn symbol_to_currency<'a>(sym: &str, default_currency: &'a str) -> &'a str {
    match sym {
        "$" | "US$" | "USD" => "USD",
        "CA$" | "C$" | "CAD" => "CAD",
        "A$" | "AU$" | "AUD" => "AUD",
        "S$" | "SGD" => "SGD",
        "MX$" | "MXN" => "MXN",
        "€" | "EUR" => "EUR",
        "£" | "GBP" => "GBP",
        "₹" | "INR" => "INR",
        "R$" | "BRL" => "BRL",
        "₦" | "NGN" => "NGN",
        "₱" | "PHP" => "PHP",
        "¥" | "JPY" => "JPY",
        "₩" | "KRW" => "KRW",
        "CHF" => "CHF",
        "KES" => "KES",
        _ => {
            if default_currency == "AUTO" {
                "USD"
            } else {
                default_currency
            }
        }
    }
}

pub fn normalize_numeric_body_str(raw_digits: &str) -> Option<String> {
    let mut cleaned = String::with_capacity(raw_digits.len());
    for ch in raw_digits.chars() {
        if ch == '\u{00A0}' || ch == '\'' || ch == ' ' {
            continue;
        }
        cleaned.push(ch);
    }
    if cleaned.is_empty() {
        return None;
    }

    let has_dot = cleaned.contains('.');
    let has_comma = cleaned.contains(',');

    let normalized = if has_dot && has_comma {
        let last_dot = cleaned.rfind('.').unwrap_or(0);
        let last_comma = cleaned.rfind(',').unwrap_or(0);
        if last_comma > last_dot {
            cleaned.replace('.', "").replace(',', ".")
        } else {
            cleaned.replace(',', "")
        }
    } else if has_comma && !has_dot {
        let parts: Vec<&str> = cleaned.split(',').collect();
        if parts.len() == 2 && parts[0] == "0" {
            format!("0.{}", parts[1])
        } else if parts.len() == 2 && parts[1].len() != 3 {
            cleaned.replace(',', ".")
        } else {
            cleaned.replace(',', "")
        }
    } else if has_dot && !has_comma {
        let parts: Vec<&str> = cleaned.split('.').collect();
        if parts.len() > 2 {
            cleaned.replace('.', "")
        } else {
            cleaned
        }
    } else {
        cleaned
    };

    // Validate normalized decimal string (`^\d+(\.\d+)?$`)
    let mut saw_dot = false;
    let mut digit_count = 0usize;
    for b in normalized.bytes() {
        if b.is_ascii_digit() {
            digit_count += 1;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
        } else {
            return None;
        }
    }
    if digit_count == 0 {
        return None;
    }
    Some(normalized)
}

/// Exact `10^-6` fixed-point `i128` parser for fast arithmetic & tolerance comparison.
pub fn parse_decimal_micros_i128(dec_str: &str) -> Option<i128> {
    let trimmed = dec_str.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (neg, unsigned) = if let Some(rest) = trimmed.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        (false, rest)
    } else {
        (false, trimmed)
    };
    if unsigned.is_empty() {
        return None;
    }
    let (int_part, frac_part) = match unsigned.split_once('.') {
        Some((i, f)) => (i, f),
        None => (unsigned, ""),
    };
    if int_part.is_empty() && frac_part.is_empty() {
        return None;
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }

    let int_val: i128 = if int_part.is_empty() {
        0
    } else {
        int_part.parse::<i128>().ok()?
    };

    let mut frac_micros: i128 = 0;
    let frac_bytes = frac_part.as_bytes();
    for i in 0..6 {
        frac_micros *= 10;
        if i < frac_bytes.len() {
            frac_micros += (frac_bytes[i] - b'0') as i128;
        }
    }
    if frac_bytes.len() > 6 && (frac_bytes[6] - b'0') >= 5 {
        frac_micros += 1;
    }

    let total = int_val.checked_mul(1_000_000)?.checked_add(frac_micros)?;
    Some(if neg && total != 0 { -total } else { total })
}

/// Returns `(normalized_decimal_str, currency_iso, trimmed_raw_token)`.
pub fn parse_currency_amount_native(
    raw: &str,
    default_currency: &str,
) -> Option<(String, String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let eng = get_locale_engine();
    let caps = eng.currency_prefix_re.captures(trimmed)?;

    let open_paren = caps.get(1).is_some();
    let sign_ch = caps.get(2).map(|m| m.as_str());
    let pre_sym = caps.get(3).map(|m| m.as_str());
    let inner_sign_ch = caps.get(4).map(|m| m.as_str());
    let body = caps.get(5)?.as_str();
    let post_sym = caps.get(6).map(|m| m.as_str());
    let close_paren = caps.get(7).is_some();

    if open_paren != close_paren {
        return None;
    }
    if sign_ch.is_some() && inner_sign_ch.is_some() {
        return None;
    }

    let norm = normalize_numeric_body_str(body)?;
    let eff_sign = sign_ch.or(inner_sign_ch);
    let is_neg = eff_sign == Some("-") || (open_paren && close_paren);

    let all_zero = norm.bytes().all(|b| b == b'0' || b == b'.');
    let signed_norm = if is_neg && !all_zero {
        format!("-{}", norm)
    } else {
        norm
    };

    let sym = pre_sym.or(post_sym).unwrap_or("").trim();
    let currency = symbol_to_currency(sym, default_currency).to_string();
    Some((signed_norm, currency, trimmed.to_string()))
}

pub fn detect_dominant_currency_native(text: &str, fallback: &str) -> String {
    let fb = if fallback == "AUTO" { "USD" } else { fallback };
    if text.is_empty() {
        return fb.to_string();
    }
    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    let mut working = text.to_string();

    let prefixed_rules: [(&str, &'static str); 7] = [
        ("US$", "USD"),
        ("CA$", "CAD"),
        ("AU$", "AUD"),
        ("A$", "AUD"),
        ("S$", "SGD"),
        ("MX$", "MXN"),
        ("R$", "BRL"),
    ];
    for (pat, iso) in prefixed_rules {
        let mut next = String::with_capacity(working.len());
        let bytes = working.as_bytes();
        let pbytes = pat.as_bytes();
        let mut i = 0usize;
        let mut hits = 0usize;
        while i < bytes.len() {
            if i + pbytes.len() <= bytes.len()
                && &bytes[i..i + pbytes.len()] == pbytes
                && (i == 0 || !bytes[i - 1].is_ascii_alphabetic())
            {
                hits += 1;
                next.push(' ');
                i += pbytes.len();
            } else {
                let ch = working[i..].chars().next().unwrap();
                next.push(ch);
                i += ch.len_utf8();
            }
        }
        if hits > 0 {
            *counts.entry(iso).or_insert(0) += hits;
            working = next;
        }
    }

    for (sym, iso) in [
        ("€", "EUR"),
        ("£", "GBP"),
        ("₹", "INR"),
        ("₦", "NGN"),
        ("₱", "PHP"),
        ("¥", "JPY"),
        ("₩", "KRW"),
        ("$", "USD"),
    ] {
        let hits = working.matches(sym).count();
        if hits > 0 {
            *counts.entry(iso).or_insert(0) += hits;
        }
    }

    let eng = get_locale_engine();
    for (iso, rx) in &eng.iso_word_res {
        let hits = rx.find_iter(&working).count();
        if hits > 0 {
            *counts.entry(iso).or_insert(0) += hits;
        }
    }

    if counts.is_empty() {
        return fb.to_string();
    }

    // Preserve deterministic tie-breaking matching insertion order priority
    let priority = [
        "USD", "CAD", "AUD", "SGD", "MXN", "BRL", "EUR", "GBP", "INR", "NGN", "PHP", "JPY", "KRW",
        "CHF", "KES",
    ];
    let mut best_iso = fb;
    let mut best_count = 0usize;
    for iso in priority {
        if let Some(&c) = counts.get(iso) {
            if c > best_count {
                best_count = c;
                best_iso = iso;
            }
        }
    }
    best_iso.to_string()
}

/// Maps UTF-8 byte indices to Unicode scalar character indices in a single O(N) pass when non-ASCII.
fn build_byte_to_char_map(text: &str) -> Vec<usize> {
    let mut map = vec![0usize; text.len() + 1];
    let mut char_idx = 0usize;
    for (b_idx, _) in text.char_indices() {
        map[b_idx] = char_idx;
        char_idx += 1;
    }
    map[text.len()] = char_idx;
    map
}

/// Returns `Vec<(normalized_decimal_str, currency_iso, start_char, end_char)>`.
pub fn extract_locale_numbers_native(
    text: &str,
    default_currency: &str,
) -> Vec<(String, String, usize, usize)> {
    if text.is_empty() {
        return Vec::new();
    }
    let eng = get_locale_engine();
    let is_ascii = text.is_ascii();
    let b2c = if is_ascii {
        Vec::new()
    } else {
        build_byte_to_char_map(text)
    };
    let bytes = text.as_bytes();
    let mut out = Vec::new();

    for m in eng.span_num_re.find_iter(text) {
        let mut b_start = m.start();
        let mut b_end = m.end();
        let first_b = bytes[b_start];

        // Enforce Python `_SPAN_NUM_RE` `(?<![\w\d])[-+]\s*(?:CURRENCY)` boundary:
        // when match begins with `+`/`-` followed by a currency symbol (not directly a digit)
        // and is preceded by `[A-Za-z0-9_]`, strip the leading sign + spaces before the currency symbol.
        if (first_b == b'-' || first_b == b'+') && b_start > 0 {
            let mut probe = b_start + 1;
            while probe < b_end && bytes[probe].is_ascii_whitespace() {
                probe += 1;
            }
            let followed_by_digit = probe < b_end && bytes[probe].is_ascii_digit();
            if !followed_by_digit {
                let prev_ch = text[..b_start].chars().next_back().unwrap_or(' ');
                if prev_ch.is_alphanumeric() || prev_ch == '_' {
                    b_start = probe;
                    if b_start >= b_end {
                        continue;
                    }
                }
            }
        }

        // Skip placeholders like `[PERSON_01]` or `[DATE_01]`
        let before_start = text[..b_start]
            .char_indices()
            .rev()
            .nth(7)
            .map(|(i, _)| i)
            .unwrap_or(0);
        let after_end = text[b_end..]
            .char_indices()
            .nth(2)
            .map(|(i, _)| b_end + i)
            .unwrap_or(text.len());
        if text[before_start..b_start].contains('[') && text[b_end..after_end].contains(']') {
            continue;
        }

        let mut candidate_owned: Option<String> = None;
        if b_start > 0 && b_end < bytes.len() && bytes[b_start - 1] == b'(' && bytes[b_end] == b')'
        {
            b_start -= 1;
            b_end += 1;
            candidate_owned = Some(text[b_start..b_end].to_string());
        }
        let tok_ref = candidate_owned
            .as_deref()
            .unwrap_or(&text[b_start..b_end]);

        if let Some((dec_s, cur, _)) = parse_currency_amount_native(tok_ref, default_currency) {
            let c_start = if is_ascii { b_start } else { b2c[b_start] };
            let c_end = if is_ascii { b_end } else { b2c[b_end] };
            out.push((dec_s, cur, c_start, c_end));
        }
    }
    out
}

/// Fast quote-level `i128` fixed-point numeric grounding check (used after O(1) Python slice match).
pub fn verify_quote_numeric_native(
    evidence_quote: &str,
    numeric_target_str: &str,
    currency_or_unit: &str,
    tolerance_str: &str,
) -> (bool, &'static str, Option<String>) {
    let Some(target_micros) = parse_decimal_micros_i128(numeric_target_str) else {
        return (
            false,
            "REJECTED_UNGROUNDED",
            Some("non_finite_numeric_target".to_string()),
        );
    };
    let tol_micros = parse_decimal_micros_i128(tolerance_str)
        .unwrap_or(10_000)
        .abs();
    let extracted = extract_locale_numbers_native(evidence_quote, currency_or_unit);
    let mut found_vals = Vec::with_capacity(extracted.len());
    for (val_s, _, _, _) in extracted {
        if let Some(v_micros) = parse_decimal_micros_i128(&val_s) {
            if (v_micros - target_micros).abs() <= tol_micros {
                return (true, "VERIFIED", None);
            }
        }
        found_vals.push(val_s);
    }
    let formatted_list = found_vals
        .iter()
        .map(|s| format!("'{}'", s))
        .collect::<Vec<_>>()
        .join(", ");
    (
        false,
        "REJECTED_UNGROUNDED",
        Some(format!(
            "numeric_value_not_in_quote:claimed={}:found=[{}]",
            numeric_target_str, formatted_list
        )),
    )
}

/// Batch GIL-free claim span verifier: builds Unicode char-to-byte index ONCE for the entire document
/// and verifies thousands of `(start_char, end_char, quote, numeric_target_opt, currency)` claims in one call.
pub fn verify_claims_batch_native(
    source_text: &str,
    claims: &[(isize, isize, String, Option<String>, String)],
    tolerance_str: &str,
    min_quote_chars: usize,
) -> Vec<(bool, &'static str, Option<String>)> {
    if source_text.is_empty() {
        return claims
            .iter()
            .map(|_| {
                (
                    false,
                    "REJECTED_UNGROUNDED",
                    Some("empty_source_text".to_string()),
                )
            })
            .collect();
    }

    let is_ascii = source_text.is_ascii();
    // Build `char_to_byte` once in O(N) for non-ASCII documents so every claim slice is O(1)!
    let char_to_byte: Vec<usize> = if is_ascii {
        Vec::new()
    } else {
        let mut c2b: Vec<usize> = source_text.char_indices().map(|(b, _)| b).collect();
        c2b.push(source_text.len());
        c2b
    };
    let char_len = if is_ascii {
        source_text.len()
    } else {
        char_to_byte.len() - 1
    };

    let mut results = Vec::with_capacity(claims.len());
    for (start_char, end_char, quote, num_opt, currency) in claims {
        if *start_char < 0 || *end_char <= *start_char || (*end_char as usize) > char_len {
            results.push((
                false,
                "REJECTED_UNGROUNDED",
                Some(format!(
                    "out_of_bounds_offsets:{}:{}:len={}",
                    start_char, end_char, char_len
                )),
            ));
            continue;
        }
        if quote.is_empty() || quote.trim().chars().count() < min_quote_chars {
            results.push((
                false,
                "REJECTED_UNGROUNDED",
                Some("quote_too_short".to_string()),
            ));
            continue;
        }
        let u_start = *start_char as usize;
        let u_end = *end_char as usize;
        let actual_slice = if is_ascii {
            &source_text[u_start..u_end]
        } else {
            &source_text[char_to_byte[u_start]..char_to_byte[u_end]]
        };
        if actual_slice != quote.as_str() {
            results.push((
                false,
                "REJECTED_UNGROUNDED",
                Some("slice_mismatch_against_source_text".to_string()),
            ));
            continue;
        }
        if let Some(ref target_s) = num_opt {
            results.push(verify_quote_numeric_native(
                quote,
                target_s,
                currency,
                tolerance_str,
            ));
        } else {
            results.push((true, "VERIFIED", None));
        }
    }
    results
}

/// Fast fail-closed character-offset + numeric grounding verifier in native Rust.
/// Returns `(is_verified, status_str, optional_rejection_reason)`.
pub fn verify_span_quote_native(
    source_text: &str,
    start_char: isize,
    end_char: isize,
    evidence_quote: &str,
    numeric_target_str: Option<&str>,
    currency_or_unit: &str,
    tolerance_str: &str,
    min_quote_chars: usize,
) -> (bool, &'static str, Option<String>) {
    if source_text.is_empty() {
        return (
            false,
            "REJECTED_UNGROUNDED",
            Some("empty_source_text".to_string()),
        );
    }

    let char_len = if source_text.is_ascii() {
        source_text.len()
    } else {
        source_text.chars().count()
    };

    if start_char < 0 || end_char <= start_char || (end_char as usize) > char_len {
        return (
            false,
            "REJECTED_UNGROUNDED",
            Some(format!(
                "out_of_bounds_offsets:{}:{}:len={}",
                start_char, end_char, char_len
            )),
        );
    }

    if evidence_quote.is_empty() || evidence_quote.trim().chars().count() < min_quote_chars {
        return (
            false,
            "REJECTED_UNGROUNDED",
            Some("quote_too_short".to_string()),
        );
    }

    let u_start = start_char as usize;
    let u_end = end_char as usize;
    let slice_matches = if source_text.is_ascii() {
        &source_text[u_start..u_end] == evidence_quote
    } else {
        let b_start = source_text
            .char_indices()
            .nth(u_start)
            .map(|(i, _)| i)
            .unwrap_or(source_text.len());
        let b_end = if u_end == char_len {
            source_text.len()
        } else {
            source_text
                .char_indices()
                .nth(u_end)
                .map(|(i, _)| i)
                .unwrap_or(source_text.len())
        };
        &source_text[b_start..b_end] == evidence_quote
    };

    if !slice_matches {
        return (
            false,
            "REJECTED_UNGROUNDED",
            Some("slice_mismatch_against_source_text".to_string()),
        );
    }

    if let Some(target_s) = numeric_target_str {
        let Some(target_micros) = parse_decimal_micros_i128(target_s) else {
            return (
                false,
                "REJECTED_UNGROUNDED",
                Some("non_finite_numeric_target".to_string()),
            );
        };
        let tol_micros = parse_decimal_micros_i128(tolerance_str)
            .unwrap_or(10_000)
            .abs();
        let extracted = extract_locale_numbers_native(evidence_quote, currency_or_unit);
        let mut found_vals = Vec::with_capacity(extracted.len());
        let mut matched = false;
        for (val_s, _, _, _) in extracted {
            if let Some(v_micros) = parse_decimal_micros_i128(&val_s) {
                if (v_micros - target_micros).abs() <= tol_micros {
                    matched = true;
                    break;
                }
            }
            found_vals.push(val_s);
        }
        if !matched {
            let formatted_list = found_vals
                .iter()
                .map(|s| format!("'{}'", s))
                .collect::<Vec<_>>()
                .join(", ");
            return (
                false,
                "REJECTED_UNGROUNDED",
                Some(format!(
                    "numeric_value_not_in_quote:claimed={}:found=[{}]",
                    target_s, formatted_list
                )),
            );
        }
    }

    (true, "VERIFIED", None)
}
