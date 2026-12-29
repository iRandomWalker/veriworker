# VeriWorker (`veriworker` · `@veriworker/core`)

**Open-Source Reversible PII TokenVault, Prompt-Injection Firewall, Character/Byte-Offset & Fixed-Point `Decimal` Verifier, and Calibrated Abstention Engine for AI Workers.**

* **License:** Apache-2.0 (`0` mandatory Python `pip` dependencies · `0` runtime `npm` dependencies)
* **Tri-Layer Stack (`0%` Handwritten JavaScript):**
  * **Rust (`rust/veriworker_core`, `PyO3 0.28` `abi3-py311`):** Optional GIL-free (`py.detach`) native accelerator compatible across **Python 3.11, 3.12, 3.13, 3.14, and 3.15+** from a single Stable Limited ABI binary, delivering up to **`65.8x` faster** single-thread latency and multi-core throughput while preserving an automatic 100%-compatible pure-Python stdlib fallback.
  * **Python (`veriworker/`, `>= 3.11` – `3.15+`):** Deterministic invoice auditor, contract/SOW redliner, payout-vs-bank CSV reconciler, AST-whitelisted `Decimal` math sandbox, Chow optimal abstention gate, localhost HTTP workbench, and zero-dependency MCP server.
  * **Strict TypeScript (`src/`, `tsconfig.json`):** Compile-time branded `ScrubbedText` privacy boundary (`strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true`, `verbatimModuleSyntax: true`), browser-RAM TokenVault, client prompt-injection pre-scanner, and `BigInt`-backed `FixedDecimal` (`10^-6` base-10 scale) & span grounding verifier.
* **Hosted Cloud & Install-Free iOS/Android Mobile PWA:** [VeriWorker.com](https://veriworker.com) · [VeriWorker.app](https://veriworker.app)

---

## Why VeriWorker Exists

Autonomous LLM wrappers fail businesses, engineers, and privacy-conscious users in five predictable ways:
1. **Confident Fake Numbers:** LLMs perform mental arithmetic and silently invent or drop invoice/CSV rows.
2. **Privacy & Compliance Leaks:** Raw client names, SSNs, tax IDs, IBANs, and emails are uploaded to third-party cloud model endpoints.
3. **Runaway Credit Burn:** Failed agent self-correction loops spin indefinitely and bill users for broken outputs.
4. **Indirect Prompt Injection:** Untrusted vendor invoices, contracts, and emails hijack downstream tools or exfiltrate secrets via Base64/Markdown beacons.
5. **Global Locale Blindness:** Naive parsers break on `€1.240,50`, `₹1,25,000.50`, `1 240,50 €`, `CHF 1'240.50`, or accounting negatives `($149.00)`.

**VeriWorker** enforces five deterministic invariants across Rust, Python, and Strict TypeScript:
* **Reversible Client-RAM TokenVault (`rust/.../vault.rs`, `token_vault.py`, `src/vault/tokenVault.ts`):** Deterministically replaces US & global personal identifiers with indexed tokens (`[PERSON_01]`, `[TAXID_01]`, `[IBAN_01]`, `[GOVID_01]`, `[ACCT_01]`) while keeping every currency figure, quantity, and tax percentage intact—and re-hydrates original names locally in a single `O(N)` Aho-Corasick pass. Branded TypeScript `ScrubbedText` makes passing un-scrubbed text to network callers a compile-time error (`tsc --noEmit`).
* **Fail-Closed Span & Fixed-Point `Decimal` Proofs (`rust/.../decimal_locale.rs`, `byte_verifier.py`, `math_sandbox.py`, `src/math/fixedDecimal.ts`):** Every factual claim must either match `source_text[start:end] == quote` (with `i128` / `BigInt` fixed-point tolerance verification) or evaluate cleanly inside an AST-whitelisted `Decimal` expression sandbox (`0` imports, `0` IEEE-754 float drift).
* **Prompt-Injection & Action Firewall (`rust/.../firewall.rs`, `firewall.py`, `src/firewall/scan.ts`):** Neutralizes embedded HTML/XML/override prompt injections in linear DFA time, strips Markdown exfiltration beacons, blocks secret/system-prompt leaks (including Base64 & 5-gram shingle overlap), and gates financial mutations behind HMAC human confirmation.
* **Calibrated Confidence & Hard 2-Rung Circuit Breaker (`rust/.../calibration.rs`, `calibration_gate.py`):** Exact `O(N)` Pool-Adjacent-Violators (PAVA) Isotonic & damped Newton-Raphson Platt calibration + Chow's Bayes-optimal abstention rule (`<= 2` LLM calls max, `0` quota charged on `ABSTAINED_NEEDS_HUMAN`).

---

## Rust + `PyO3` (`abi3-py311`, GIL-Free) Benchmark vs. Pure Python Stdlib

Reproduce locally anytime with `python3 benchmarks/bench_rust_vs_python.py` (measured on Python `3.14.10`, `rustc 1.100.1`, `--release` thin-LTO):

| Workload | Pure Python Stdlib | Rust + PyO3 (`_core_rs`) | Speedup |
|---|---:|---:|---:|
| Reversible PII TokenVault (`tokenize_to_vault`, 200 entities / 100 KB) | `13.43 ms` | `1.67 ms` | **`8.0x`** |
| Aho-Corasick PII Re-hydration (`detokenize_from_vault`, 1,200 tokens) | `40.00 ms` | `0.61 ms` | **`65.8x`** |
| Prompt-Injection & Output Firewall (`scan` + `post_filter`, 100 KB) | `26.05 ms` | `2.07 ms` | **`12.6x`** |
| Multi-Locale Currency Span Extractor (`extract_locale_numbers`, 10,000 amounts) | `51.46 ms` | `13.31 ms` | **`3.9x`** |
| Character-Span & Fixed-Point Batch Verifier (`verify_claims_batch`, 2,000 claims) | `7.87 ms` | `2.76 ms` | **`2.9x`** |
| PAVA Isotonic + Platt Newton + ECE Calibration (`N = 60,000` samples) | `155.42 ms` | `15.15 ms` | **`10.3x`** |
| **Combined End-to-End Verification Pipeline** | **`294.23 ms`** | **`35.57 ms`** | **`8.3x` (+ GIL-free multi-core)** |

> **Zero-Fragility Dual-Engine Design:** Following the Pydantic-v2 / Polars pattern, `veriworker` automatically loads `veriworker._core_rs` (`HAS_RUST_CORE == True`) when built, and seamlessly falls back to the 100%-compatible pure-Python stdlib implementation when running in restricted environments without a compiled binary. Differential parity tests (`tests/test_rust_python_parity.py`) verify bit-for-bit equality across Rust, Python, and Strict TypeScript.

---

## Quickstart

```bash
# 1. (Optional) Build the GIL-free Rust + PyO3 (abi3-py311) native accelerator
python3 scripts/build_rust_core.py

# 2. Compile Strict TypeScript (src/**/*.ts) & verify wire-contract parity
python3 scripts/sync_contract.py

# 3. Run the full 35-test Rust <-> Python <-> Strict TypeScript parity & security suite
python3 -m unittest discover -s tests -v

# 4. Run the Python-vs-Rust performance benchmark table
python3 benchmarks/bench_rust_vs_python.py

# 5. Audit an invoice, redline a contract, or reconcile a payout CSV from the CLI
python3 -m veriworker audit-invoice "Cloud Nodes | 12 x $850.00 = $10,540.00"
python3 -m veriworker redline path/to/vendor_msa.txt
python3 -m veriworker reconcile payouts.csv --secondary bank_statement.csv

# 6. Launch the minimal localhost developer workbench (default http://127.0.0.1:8886)
python3 -m veriworker serve-local --port 8886

# 7. Run as a zero-dependency MCP Server (Claude Desktop, Cursor, Windsurf, Cline, Antigravity)
python3 -m veriworker mcp
```

## Model Context Protocol (MCP) Configuration (`0` Dependencies)

Add `veriworker` to your `claude_desktop_config.json`, Cursor MCP settings, or Antigravity MCP config:

```json
{
  "mcpServers": {
    "veriworker": {
      "command": "python3",
      "args": ["-m", "veriworker", "mcp"]
    }
  }
}
```

Tools exposed locally (`0` cloud calls, `0` raw PII leaked):
* `veriworker_tokenize_pii` — Reversible RAM PII TokenVault (`[PERSON_01]`, `[TAXID_01]`, `[IBAN_01]`)
* `veriworker_audit_invoice` — Exact `Decimal` invoice & Purchase-Order overcharge auditor
* `veriworker_redline_contract` — Character-offset `[start_char..end_char]` contract, lease & SOW trap redliner
* `veriworker_reconcile_statement` — Exact `Decimal` payout ledger vs. bank statement CSV reconciler
