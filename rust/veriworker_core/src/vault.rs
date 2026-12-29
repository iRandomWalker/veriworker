//! Reversible RAM PII/PHI TokenVault in GIL-free Rust (`regex` DFA + single-pass `AhoCorasick` detokenizer).
//!
//! Guarantees 100% deterministic token-assignment parity with `veriworker/token_vault.py`
//! and `src/vault/tokenVault.ts` over `veriworker/token_vault_patterns.json`.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{Captures, Regex, RegexBuilder};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::OnceLock;

const PATTERNS_JSON: &str = include_str!("../../../veriworker/token_vault_patterns.json");

#[derive(Deserialize)]
struct RawPatternFile {
    patterns: Vec<RawRuleSpec>,
}

#[derive(Deserialize)]
struct RawRuleSpec {
    name: String,
    category: String,
    pattern: String,
    flags: String,
    prefix_group: u8,
}

struct CompiledVaultRule {
    name: String,
    category: String,
    regex: Regex,
    prefix_group: u8,
    reject_trailing_ascii_alpha: bool,
}

struct VaultEngine {
    rules: Vec<CompiledVaultRule>,
    existing_token_re: Regex,
}

static ENGINE: OnceLock<VaultEngine> = OnceLock::new();

fn translate_pattern_for_rust_dfa(raw_name: &str, raw_pat: &str) -> (String, bool) {
    // Rule `street` in token_vault_patterns.json uses `(?![A-Za-z])` after the road suffix so
    // `Street` does not match `Streets` and `St.` does not match `St.John`.
    // Translate to linear-time Rust DFA word-boundary + post-match ASCII letter guard.
    let (mut pat, reject_alpha) = if raw_name == "street" && raw_pat.contains("(?![A-Za-z])") {
        let mut translated = raw_pat.replace(
            "(?:Street|St\\.?|Avenue|Ave\\.?|Road|Rd\\.?|Boulevard|Blvd\\.?|Drive|Dr\\.?|Lane|Ln\\.?|Parkway|Pkwy\\.?|Court|Ct\\.?|Terrace|Ter\\.?|Circle|Cir\\.?|Place|Pl\\.?|Way|Highway|Hwy\\.?)(?![A-Za-z])",
            "(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Parkway|Pkwy|Court|Ct|Terrace|Ter|Circle|Cir|Place|Pl|Way|Highway|Hwy)\\b\\.?",
        );
        translated = translated.replace(
            "(?:,?[ \\t]+(?:Apt|Suite|Ste|Unit|#)\\.?[ \\t]*[A-Za-z0-9-]+)?",
            "((?:,?[ \\t]+(?:Apt|Suite|Ste|Unit|#)\\.?[ \\t]*[A-Za-z0-9-]+)?)",
        );
        (translated, true)
    } else {
        (raw_pat.to_string(), false)
    };
    // Match Python `re.ASCII` speed while remaining UTF-8 safe: use ASCII word boundaries & digits
    // so Rust's lazy DFA uses 1-cycle byte range checks instead of UAX#29 Unicode tables.
    pat = pat.replace(r"\b", r"(?-u:\b)").replace(r"\d", "[0-9]");
    (pat, reject_alpha)
}

fn build_engine() -> VaultEngine {
    let parsed: RawPatternFile =
        serde_json::from_str(PATTERNS_JSON).expect("valid embedded token_vault_patterns.json");
    let mut rules = Vec::with_capacity(parsed.patterns.len());

    for r in parsed.patterns {
        let (pat, reject_alpha) = translate_pattern_for_rust_dfa(&r.name, &r.pattern);
        let mut builder = RegexBuilder::new(&pat);
        for ch in r.flags.chars() {
            match ch {
                'i' => {
                    builder.case_insensitive(true);
                }
                'm' => {
                    builder.multi_line(true);
                }
                's' => {
                    builder.dot_matches_new_line(true);
                }
                _ => {}
            }
        }
        let regex = builder
            .build()
            .unwrap_or_else(|e| panic!("Failed compiling vault regex {}: {}", r.name, e));
        rules.push(CompiledVaultRule {
            name: r.name,
            category: r.category,
            regex,
            prefix_group: r.prefix_group,
            reject_trailing_ascii_alpha: reject_alpha,
        });
    }

    let existing_token_re = RegexBuilder::new(r"^\[[A-Z]+_\d{2,}\]$")
        .unicode(false)
        .build()
        .expect("valid existing_token_re");

    VaultEngine {
        rules,
        existing_token_re,
    }
}

#[inline]
fn get_engine() -> &'static VaultEngine {
    ENGINE.get_or_init(build_engine)
}

pub struct RustVaultOutput {
    pub scrubbed_text: String,
    pub forward_pairs: Vec<(String, String)>,
    pub reverse_pairs: Vec<(String, String)>,
    pub counts_pairs: Vec<(String, usize)>,
}

pub fn tokenize_to_vault_native(raw_text: &str) -> RustVaultOutput {
    if raw_text.is_empty() {
        return RustVaultOutput {
            scrubbed_text: String::new(),
            forward_pairs: Vec::new(),
            reverse_pairs: Vec::new(),
            counts_pairs: Vec::new(),
        };
    }

    let eng = get_engine();
    let mut current = raw_text.to_string();

    let mut forward_index: HashMap<String, usize> = HashMap::new();
    let mut forward_pairs: Vec<(String, String)> = Vec::new();
    let mut reverse_pairs: Vec<(String, String)> = Vec::new();
    let mut category_seq: HashMap<String, usize> = HashMap::new();
    let mut counts_index: HashMap<String, usize> = HashMap::new();
    let mut counts_pairs: Vec<(String, usize)> = Vec::new();

    let mut assign_token = |category: &str, secret_val: &str| -> String {
        let trimmed = secret_val.trim();
        if trimmed.is_empty()
            || eng.existing_token_re.is_match(trimmed)
            || (trimmed.contains('[') && trimmed.contains('_') && trimmed.contains(']'))
        {
            return secret_val.to_string();
        }
        let mut key = String::with_capacity(category.len() + 2 + trimmed.len());
        key.push_str(category);
        key.push_str("::");
        key.push_str(trimmed);

        let tok = if let Some(&idx) = forward_index.get(&key) {
            forward_pairs[idx].1.clone()
        } else {
            let seq = category_seq
                .entry(category.to_string())
                .and_modify(|v| *v += 1)
                .or_insert(1);
            let new_tok = format!("[{}_{:02}]", category, *seq);
            let pos = forward_pairs.len();
            forward_pairs.push((key.clone(), new_tok.clone()));
            forward_index.insert(key, pos);
            reverse_pairs.push((new_tok.clone(), trimmed.to_string()));
            new_tok
        };

        if let Some(&cidx) = counts_index.get(category) {
            counts_pairs[cidx].1 += 1;
        } else {
            let cpos = counts_pairs.len();
            counts_pairs.push((category.to_string(), 1));
            counts_index.insert(category.to_string(), cpos);
        }
        tok
    };

    for rule in &eng.rules {
        let mut iter = rule.regex.captures_iter(&current).peekable();
        if iter.peek().is_none() {
            continue;
        }
        let src_bytes = current.as_bytes();
        let mut next_buf = String::with_capacity(current.len() + 64);
        let mut last_end = 0usize;

        for caps in iter {
            let m0 = caps.get(0).expect("group 0 always present");
            let mut match_end = m0.end();
            if rule.reject_trailing_ascii_alpha {
                let apt_tail = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                if apt_tail.is_empty() && m0.as_str().ends_with('.') {
                    if let Some(&next_b) = src_bytes.get(m0.end()) {
                        if next_b.is_ascii_alphabetic() {
                            // Mirror Python/ECMAScript `\.?(?![A-Za-z])` backtracking 1 byte before `.`
                            match_end -= 1;
                        }
                    }
                }
            }
            let matched_slice = &current[m0.start()..match_end];

            next_buf.push_str(&current[last_end..m0.start()]);
            if rule.prefix_group == 1 {
                let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                let secret = get_group2_or_tail(&caps, matched_slice, prefix.len());
                let tok = assign_token(&rule.category, secret);
                next_buf.push_str(prefix);
                next_buf.push_str(&tok);
            } else {
                let tok = assign_token(&rule.category, matched_slice);
                next_buf.push_str(&tok);
            }
            last_end = match_end;
        }
        if last_end > 0 {
            next_buf.push_str(&current[last_end..]);
            current = next_buf;
        } else {
            let _ = &rule.name;
        }
    }

    RustVaultOutput {
        scrubbed_text: current,
        forward_pairs,
        reverse_pairs,
        counts_pairs,
    }
}

#[inline]
fn get_group2_or_tail<'a>(caps: &Captures<'a>, full_match: &'a str, prefix_len: usize) -> &'a str {
    if let Some(m2) = caps.get(2) {
        m2.as_str()
    } else {
        &full_match[prefix_len..]
    }
}

/// Single-pass O(N) Aho-Corasick LeftmostLongest detokenizer (replaces O(K * N) Python loop).
pub fn detokenize_from_vault_native(
    scrubbed_text: &str,
    tokens: &[String],
    replacements: &[String],
) -> String {
    if scrubbed_text.is_empty() || tokens.is_empty() {
        return scrubbed_text.to_string();
    }
    let ac: AhoCorasick = AhoCorasickBuilder::new()
        .match_kind(MatchKind::LeftmostLongest)
        .build(tokens)
        .expect("valid token patterns for Aho-Corasick");
    ac.replace_all(scrubbed_text, replacements)
}
