"""Tests for Reversible PII TokenVault & 100% Python <-> Strict TypeScript Parity."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import unittest

from veriworker.token_vault import VAULT_SPEC, detokenize_from_vault, tokenize_to_vault

ROOT = Path(__file__).resolve().parent.parent


class TestTokenVaultAndTypeScriptParity(unittest.TestCase):
    def test_reversible_roundtrip_across_us_and_global_identifiers_preserves_money(self) -> None:
        doc = (
            "Bill To: Dr. Elena Vance\n"
            "Email: elena.vance@pacificclinic.org\n"
            "SSN: 412-55-8891 | EIN: 94-3829104 | PAN: ABCDE1234F\n"
            "IBAN: DE89370400440532013000\n"
            "Account #: PAC-88412\n"
            "Phone: +1 (415) 890-4421 | IP: 203.0.113.42\n"
            "Address: 742 Evergreen Terrace, Suite 200\n"
            "Dear Elena Vance, repeat contact elena.vance@pacificclinic.org\n"
            "Line 1: 12 x $850.00 = $10,200.00 | EU Fee: €1.240,50 | India GST: ₹1,25,000.50 (18%)\n"
        )
        vault = tokenize_to_vault(doc)

        # Raw PII must NOT survive in scrubbed_text
        for secret in (
            "Elena Vance",
            "elena.vance@pacificclinic.org",
            "412-55-8891",
            "94-3829104",
            "ABCDE1234F",
            "DE89370400440532013000",
            "PAC-88412",
            "890-4421",
            "203.0.113.42",
            "742 Evergreen Terrace",
        ):
            self.assertNotIn(secret, vault.scrubbed_text)

        # Every financial figure, quantity & percentage MUST remain intact
        for money in ("12 x $850.00 = $10,200.00", "€1.240,50", "₹1,25,000.50", "(18%)"):
            self.assertIn(money, vault.scrubbed_text)

        # Repeated email must map deterministically to the same `[EMAIL_01]` token
        self.assertEqual(vault.scrubbed_text.count("[EMAIL_01]"), 2)

        # Summary telemetry never exposes reverse_map or forward_map
        summary = vault.summary_dict()
        self.assertNotIn("Elena", json.dumps(summary))
        self.assertGreaterEqual(summary["unique_entities"], 8)

        # Exact local re-hydration restores 100% of original document
        restored = detokenize_from_vault(vault.scrubbed_text, vault.reverse_map)
        self.assertEqual(restored, doc)

    def test_compiled_strict_typescript_matches_python_vault_character_for_character(self) -> None:
        samples = [
            "Prepared For: Marcus Chen\nEmail: marcus@oakridgecpa.com\nEIN: 82-9910234\nTotal: $14,820.50",
            "Customer Name: Priya Nair\nIBAN: GB29NWBK60161331926819\nPAN: BNZAA2318J\nNet: ₹2,45,000.00",
            "Hello Sofia Rossi, Account #: ACC-77310, Card 4532-8812-0034-9911, Fee €980,50",
        ]
        node_script = """
import fs from "node:fs";
import { tokenizeToVault, rehydrateTextFromVault } from "./dist/vault/tokenVault.js";
const spec = JSON.parse(fs.readFileSync("./veriworker/token_vault_patterns.json", "utf8"));
const samples = JSON.parse(process.argv[1]);
const out = samples.map((s) => {
  const res = tokenizeToVault(s, spec);
  const restored = rehydrateTextFromVault(res.scrubbedText, res.reverseMap);
  return {
    scrubbedText: res.scrubbedText,
    totalTokenized: res.totalTokenized,
    uniqueEntities: res.uniqueEntities,
    restoredExact: restored === s,
  };
});
console.log(JSON.stringify(out));
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", node_script, json.dumps(samples)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        ts_results = json.loads(proc.stdout)
        self.assertEqual(len(ts_results), len(samples))

        for idx, raw in enumerate(samples):
            py_res = tokenize_to_vault(raw)
            ts_res = ts_results[idx]
            self.assertEqual(ts_res["scrubbedText"], py_res.scrubbed_text)
            self.assertEqual(ts_res["totalTokenized"], py_res.total_redactions)
            self.assertEqual(ts_res["uniqueEntities"], len(py_res.reverse_map))
            self.assertTrue(ts_res["restoredExact"])
            self.assertIsNotNone(VAULT_SPEC)


if __name__ == "__main__":
    unittest.main()
