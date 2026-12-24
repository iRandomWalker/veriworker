# VeriWorker (`@veriworker/core`)

**Open-Source Reversible PII TokenVault, Prompt-Injection Firewall, Byte-Offset & `Decimal` Math Verifier, and Calibrated Abstention Engine for AI Back-Office Workers.**

* **License:** Apache-2.0 (`0` mandatory Python `pip` dependencies · `0` runtime `npm` dependencies)
* **Stack:** Python `>= 3.11` standard library + Strict TypeScript (`strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true`)
* **Hosted Cloud & Install-Free iOS/Android Mobile PWA:** [VeriWorker.com](https://veriworker.com) · [VeriWorker.app](https://veriworker.app)

---

## Why VeriWorker Exists

Autonomous LLM wrappers fail main-street businesses and privacy-conscious users in five predictable ways:
1. **Confident Fake Numbers:** LLMs perform mental arithmetic and silently invent or drop invoice/CSV rows.
2. **Privacy & Compliance Leaks:** Raw client names, SSNs, tax IDs, IBANs, and emails are sent to third-party cloud model endpoints.
3. **Runaway Credit Burn:** Failed agent self-correction loops spin indefinitely and charge users for broken outputs.
4. **Indirect Prompt Injection:** Untrusted vendor invoices, contracts, and emails hijack downstream tools.
5. **Global Locale Blindness:** Parsers break on `€1.240,50`, `₹1,25,000.50`, `CHF 1'240.50`, or `($149.00)`.

**VeriWorker** enforces five mathematical invariants in pure Python stdlib and Strict TypeScript:
* **Reversible Client-RAM TokenVault (`token_vault.py` & `src/vault/tokenVault.ts`):** Deterministically replaces US & global personal identifiers with indexed tokens (`[PERSON_01]`, `[TAXID_01]`, `[IBAN_01]`, `[GOVID_01]`, `[ACCT_01]`) while keeping every currency figure, quantity, and tax percentage intact—and re-hydrates original names locally on return. Branded TypeScript `ScrubbedText` makes passing un-scrubbed text to network callers a compile-time error.
* **Fail-Closed Byte-Offset & AST `Decimal` Math Proofs (`byte_verifier.py` & `math_sandbox.py`):** Every factual claim must either match `source_text[start:end] == quote` or evaluate cleanly inside an AST-whitelisted `Decimal` expression sandbox (`0` imports, `0` floats).
* **Prompt-Injection & Action Firewall (`firewall.py` & `src/firewall/scan.ts`):** Neutralizes embedded HTML/XML/override prompt injections, strips exfiltration beacons, blocks secret/prompt leaks (including base64), and gates financial actions behind HMAC human confirmation.
* **Calibrated Confidence & Hard 2-Rung Circuit Breaker (`calibration_gate.py`):** Exact `O(N)` Pool-Adjacent-Violators (PAVA) Isotonic & Platt calibration + Chow's Bayes-optimal abstention rule (`<= 2` LLM calls max, `0` quota charged on `ABSTAINED_NEEDS_HUMAN`).

---

## Quickstart (Zero `pip install` Required)

```bash
# 1. Compile Strict TypeScript & verify wire-contract parity
python3 scripts/sync_contract.py

# 2. Run the full Python + Node TypeScript parity & security test suite
python3 -m unittest discover -s tests -v

# 3. Audit an invoice, redline a contract, or reconcile a payout CSV from the CLI
python3 -m veriworker audit-invoice "Cloud Nodes | 12 x $850.00 = $10,540.00"
python3 -m veriworker redline path/to/vendor_msa.txt
python3 -m veriworker reconcile payouts.csv --secondary bank_statement.csv

# 4. Launch the minimal localhost developer workbench (default http://127.0.0.1:8886)
python3 -m veriworker serve-local --port 8886

# 5. Run as a zero-dependency MCP Server (Claude Desktop, Cursor, Windsurf, Cline, Antigravity)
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
* `veriworker_redline_contract` — Byte-offset `[start_char..end_char]` contract, lease & SOW trap redliner
* `veriworker_reconcile_statement` — Exact `Decimal` payout ledger vs. bank statement CSV reconciler
