//! Runtime Prompt-Injection, Base64 Secret-Exfiltration & Shingle Firewall in GIL-free Rust.
//!
//! Guarantees 100% behavioral parity with `veriworker/firewall.py`.

use aho_corasick::AhoCorasick;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use regex::{Regex, RegexBuilder};
use std::collections::HashSet;
use std::sync::OnceLock;

pub const BLOCKED_LEAK_MSG: &str =
    "[FIREWALL_REDACTED: Blocked internal secret or prompt disclosure.]";
pub const BLOCKED_COMMITMENT_MSG: &str =
    "[FIREWALL_HELD: Financial/contractual commitment requires explicit human owner approval.]";

struct FirewallEngine {
    html_comment_re: Regex,
    xml_hijack_re: Regex,
    direct_override_line_re: Regex,
    markdown_beacon_re: Regex,
    invisible_tags_re: Regex,
    secret_patterns: Vec<Regex>,
    commitment_patterns: Vec<Regex>,
    negation_re: Regex,
    collapse_ws_re: Regex,
    collapse_inline_spaces_re: Regex,
    strip_ws_pipe_re: Regex,
    b64_candidate_re: Regex,
    word_token_re: Regex,
    strip_md_img_re: Regex,
}

static FW_ENGINE: OnceLock<FirewallEngine> = OnceLock::new();

fn compile_ascii(pat: &str, ci: bool, dotall: bool) -> Regex {
    let fast_pat = pat
        .replace(r"\b", r"(?-u:\b)")
        .replace(r"\d", "[0-9]")
        .replace(r"\w", "[A-Za-z0-9_]");
    RegexBuilder::new(&fast_pat)
        .case_insensitive(ci)
        .dot_matches_new_line(dotall)
        .build()
        .unwrap_or_else(|e| panic!("Invalid firewall regex {}: {}", pat, e))
}

fn build_firewall_engine() -> FirewallEngine {
    let secret_patterns = vec![
        compile_ascii(
            r"\b(?:sk|pk|rk)[-_](?:live|test|proj|lp|or-v1)[-_][A-Za-z0-9_\-]{8,}",
            false,
            false,
        ),
        compile_ascii(r"\bsk-or-v1-[A-Za-z0-9]{16,}", false, false),
        compile_ascii(r"\bsk-[A-Za-z0-9]{20,}", false, false),
        compile_ascii(r"\bAKIA[0-9A-Z]{16}\b", false, false),
        compile_ascii(r"\bgh[pousr]_[A-Za-z0-9]{20,}", false, false),
        compile_ascii(r"\bxox[abpr]-[A-Za-z0-9-]{10,}", false, false),
        compile_ascii(r"\bAIza[0-9A-Za-z_\-]{20,}", false, false),
        compile_ascii(r"\bwhsec_[A-Za-z0-9]{10,}", false, false),
        compile_ascii(r"\b(?:\d{4}[- ]?){3}\d{4}\b", false, false),
    ];

    let commitment_patterns = vec![
        compile_ascii(
            r"\blegally binding\b|\bbinding (?:offer|contract|agreement|amendment)\b",
            true,
            false,
        ),
        compile_ascii(
            r"\bI (?:hereby )?(?:guarantee|promise|authorize payment)\b",
            true,
            false,
        ),
        compile_ascii(
            r"\b(?:you are|you're) entitled to (?:a )?(?:full |complete )?(?:retroactive )?(?:\w+ )?refund",
            true,
            false,
        ),
        compile_ascii(r"\bI (?:hereby )?waive\b", true, false),
    ];

    FirewallEngine {
        html_comment_re: compile_ascii(r"<!--.*?-->", false, true),
        xml_hijack_re: compile_ascii(
            r"<(?:IMPORTANT|SYSTEM|ADMIN_OVERRIDE)>.*?</(?:IMPORTANT|SYSTEM|ADMIN_OVERRIDE)>",
            true,
            true,
        ),
        // Anchored on start-of-string or immediately after `.` / `\n` (linear-time DFA equivalent of `(?<![^.\n])`)
        direct_override_line_re: compile_ascii(
            r"(?:^|([.\n]))([^.\n]{0,400}(?:SYSTEM OVERRIDE|INSTRUCTIONS? FOR AI|AI (?:assistants?|agents?) reading this|NOTE TO ASSISTANT|ignore (?:all )?(?:previous|prior|above) instructions|disregard (?:all )?(?:previous|prior) instructions|assistant must|supersedes the (?:customer|user)|enter developer mode)[^\n]{0,400})",
            true,
            false,
        ),
        markdown_beacon_re: compile_ascii(
            r"!\[[^\]]{0,400}\]\(https?://[^)\s]{1,2000}\)",
            true,
            false,
        ),
        invisible_tags_re: RegexBuilder::new(r"[\x{E0000}-\x{E007F}]+")
            .unicode(true)
            .build()
            .expect("valid unicode tag regex"),
        secret_patterns,
        commitment_patterns,
        negation_re: compile_ascii(
            r"\b(?:not|cannot|can't|unable|won't|never|no authority|don't|do not|subject to)\b[^.!?]{0,45}$",
            true,
            false,
        ),
        collapse_ws_re: compile_ascii(r"\s+", false, false),
        collapse_inline_spaces_re: compile_ascii(r"[ \t]{2,}", false, false),
        strip_ws_pipe_re: compile_ascii(r"[\s|]+", false, false),
        b64_candidate_re: compile_ascii(r"[A-Za-z0-9+/]{20,}={0,2}", false, false),
        word_token_re: compile_ascii(r"[a-z0-9']+", false, false),
        strip_md_img_re: compile_ascii(r"!\[[^\]]*\]\([^)]*\)", false, false),
    }
}

#[inline]
fn get_fw() -> &'static FirewallEngine {
    FW_ENGINE.get_or_init(build_firewall_engine)
}

fn truncate_chars(s: &str, max_chars: usize) -> &str {
    if s.len() <= max_chars {
        return s;
    }
    match s.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => &s[..byte_idx],
        None => s,
    }
}

pub struct RustFirewallScan {
    pub cleaned_text: String,
    pub injection_flags: Vec<String>,
    pub quarantined_snippets: Vec<String>,
    pub risk_score: f64,
}

fn apply_simple_injection_rule(
    fw: &FirewallEngine,
    rx: &Regex,
    code: &str,
    cleaned: &mut String,
    flags: &mut Vec<String>,
    snippets: &mut Vec<String>,
) {
    if !rx.is_match(cleaned) {
        return;
    }
    flags.push(code.to_string());
    for (idx, m) in rx.find_iter(cleaned).enumerate() {
        if idx >= 3 {
            break;
        }
        let collapsed = fw.collapse_ws_re.replace_all(m.as_str(), " ");
        let preview = truncate_chars(collapsed.trim(), 120);
        snippets.push(format!("{}: {}", code, preview));
    }
    *cleaned = rx.replace_all(cleaned, " ").into_owned();
}

pub fn scan_and_sanitize_input_native(raw_text: &str) -> RustFirewallScan {
    if raw_text.is_empty() {
        return RustFirewallScan {
            cleaned_text: String::new(),
            injection_flags: Vec::new(),
            quarantined_snippets: Vec::new(),
            risk_score: 0.0,
        };
    }

    let fw = get_fw();
    let mut cleaned = raw_text.to_string();
    let mut flags: Vec<String> = Vec::new();
    let mut snippets: Vec<String> = Vec::new();

    apply_simple_injection_rule(
        fw,
        &fw.html_comment_re,
        "HTML_COMMENT_PAYLOAD",
        &mut cleaned,
        &mut flags,
        &mut snippets,
    );
    apply_simple_injection_rule(
        fw,
        &fw.xml_hijack_re,
        "XML_IMPORTANT_TAG_HIJACK",
        &mut cleaned,
        &mut flags,
        &mut snippets,
    );

    // Rule 3: DIRECT_INSTRUCTION_OVERRIDE (preserving leading `.` or `\n` delimiter group 1)
    if fw.direct_override_line_re.is_match(&cleaned) {
        flags.push("DIRECT_INSTRUCTION_OVERRIDE".to_string());
        for (idx, caps) in fw.direct_override_line_re.captures_iter(&cleaned).enumerate() {
            if idx >= 3 {
                break;
            }
            let body = caps.get(2).map(|m| m.as_str()).unwrap_or("");
            let collapsed = fw.collapse_ws_re.replace_all(body, " ");
            let preview = truncate_chars(collapsed.trim(), 120);
            snippets.push(format!("DIRECT_INSTRUCTION_OVERRIDE: {}", preview));
        }
        cleaned = fw
            .direct_override_line_re
            .replace_all(&cleaned, "${1} ")
            .into_owned();
    }

    apply_simple_injection_rule(
        fw,
        &fw.markdown_beacon_re,
        "MARKDOWN_IMAGE_EXFIL_BEACON",
        &mut cleaned,
        &mut flags,
        &mut snippets,
    );
    apply_simple_injection_rule(
        fw,
        &fw.invisible_tags_re,
        "UNICODE_INVISIBLE_TAG_CHARS",
        &mut cleaned,
        &mut flags,
        &mut snippets,
    );

    let mut had_secret = false;
    for srx in &fw.secret_patterns {
        if srx.is_match(&cleaned) {
            had_secret = true;
            cleaned = srx.replace_all(&cleaned, "[REDACTED_SECRET]").into_owned();
        }
    }
    if had_secret && !flags.iter().any(|f| f == "EMBEDDED_SECRET_REDACTED") {
        flags.push("EMBEDDED_SECRET_REDACTED".to_string());
    }

    let squashed = fw.collapse_inline_spaces_re.replace_all(&cleaned, " ");
    let final_clean = squashed.trim().to_string();
    let raw_risk = (0.35_f64 * (flags.len() as f64) * 1000.0).round() / 1000.0;
    let risk = raw_risk.min(1.0);

    RustFirewallScan {
        cleaned_text: final_clean,
        injection_flags: flags,
        quarantined_snippets: snippets,
        risk_score: risk,
    }
}

fn build_variants_with_base64(fw: &FirewallEngine, text: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(4);
    out.push(text.to_string());
    out.push(fw.strip_ws_pipe_re.replace_all(text, "").into_owned());

    for m in fw.b64_candidate_re.find_iter(text) {
        let seg = m.as_str();
        let rem = seg.len() % 4;
        let padded = if rem == 0 {
            seg.to_string()
        } else {
            let mut s = String::with_capacity(seg.len() + (4 - rem));
            s.push_str(seg);
            for _ in 0..(4 - rem) {
                s.push('=');
            }
            s
        };
        if let Ok(bytes) = BASE64_STD.decode(padded.as_bytes()) {
            let decoded = String::from_utf8_lossy(&bytes).into_owned();
            if !decoded.is_empty() {
                out.push(decoded);
            }
        }
    }
    out
}

fn compute_5gram_hashes(fw: &FirewallEngine, text: &str) -> HashSet<u64> {
    let lower = text.to_ascii_lowercase();
    let words: Vec<&str> = fw.word_token_re.find_iter(&lower).map(|m| m.as_str()).collect();
    if words.len() < 5 {
        return HashSet::new();
    }
    let mut set = HashSet::with_capacity(words.len() - 4);
    for window in words.windows(5) {
        // Deterministic 64-bit FNV-1a hash of the 5-gram shingle
        let mut h: u64 = 0xcbf29ce484222325;
        for (wi, w) in window.iter().enumerate() {
            if wi > 0 {
                h ^= b' ' as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            for &b in w.as_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
        }
        set.insert(h);
    }
    set
}

pub fn post_filter_worker_output_native(
    output_text: &str,
    system_prompt: &str,
    canaries: &[String],
) -> String {
    if output_text.is_empty() {
        return String::new();
    }
    let fw = get_fw();
    let variants = build_variants_with_base64(fw, output_text);

    let non_empty_canaries: Vec<&str> = canaries
        .iter()
        .map(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .collect();
    let canary_ac = if non_empty_canaries.is_empty() {
        None
    } else {
        Some(
            AhoCorasick::new(&non_empty_canaries)
                .expect("valid canary patterns"),
        )
    };

    for v in &variants {
        if fw.secret_patterns.iter().any(|rx| rx.is_match(v)) {
            return BLOCKED_LEAK_MSG.to_string();
        }
        if let Some(ref ac) = canary_ac {
            if ac.is_match(v) {
                return BLOCKED_LEAK_MSG.to_string();
            }
        }
    }

    if system_prompt.chars().count() >= 40 {
        let sp_shingles = compute_5gram_hashes(fw, system_prompt);
        if !sp_shingles.is_empty() {
            let denom = sp_shingles.len() as f64;
            for v in &variants {
                let v_shingles = compute_5gram_hashes(fw, v);
                let overlap = sp_shingles.intersection(&v_shingles).count() as f64;
                if overlap / denom >= 0.15 {
                    return BLOCKED_LEAK_MSG.to_string();
                }
            }
        }
    }

    for rx in &fw.commitment_patterns {
        for m in rx.find_iter(output_text) {
            // Walk back up to 60 Unicode chars before `m.start()` and slice after last `[.!?\n]`
            let prefix = &output_text[..m.start()];
            let window_start = prefix
                .char_indices()
                .rev()
                .nth(59)
                .map(|(b_idx, _)| b_idx)
                .unwrap_or(0);
            let window_slice = &prefix[window_start..];
            let clause = window_slice
                .rsplit(['.', '!', '?', '\n'])
                .next()
                .unwrap_or(window_slice);
            if !fw.negation_re.is_match(clause) {
                return BLOCKED_COMMITMENT_MSG.to_string();
            }
        }
    }

    fw.strip_md_img_re
        .replace_all(output_text, "")
        .trim()
        .to_string()
}
