"""Tests for Compiled Strict TypeScript Browser Bundle (`0` boot network calls, `HTMLCollection` safety & Branded `ScrubbedText`)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class TestFrontendTypeScriptBundle(unittest.TestCase):
    def test_branded_scrubbed_text_blocks_raw_string_at_typescript_compile_time(self) -> None:
        """Verify `tsc --noEmit` rejects passing raw un-scrubbed string to `WorkerRunRequestDTO`."""
        with tempfile.TemporaryDirectory() as td:
            bad_ts = Path(td) / "bad_caller.ts"
            wire_dts = (ROOT / "dist" / "types" / "wire.d.ts").as_posix()
            bad_ts.write_text(
                f'import type {{ WorkerRunRequestDTO }} from "{wire_dts}";\n'
                'const rawPii: string = "SSN 123-45-6789";\n'
                'export const badReq: WorkerRunRequestDTO = { worker_id: "invoice_po_auditor", scrubbed_input: rawPii };\n',
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["tsc", "--ignoreConfig", "--noEmit", "--strict", "--target", "ES2022", "--module", "ES2022", "--moduleResolution", "bundler", str(bad_ts)],
                cwd=td,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, "Raw un-scrubbed string should fail TypeScript compilation!")
            self.assertIn("ScrubbedText", proc.stdout + proc.stderr)

    def test_frontend_bundle_zero_boot_network_htmlcollection_safe_and_rehydrates_pii(self) -> None:
        harness = r"""
import fs from "node:fs";
import vm from "node:vm";

const html = fs.readFileSync("./web/index.html", "utf8");
const appJs = fs.readFileSync("./web/assets/app.js", "utf8");

function extractScriptJson(id) {
  const rx = new RegExp(`<script id="${id}" type="application/json">([\\s\\S]*?)<\\/script>`);
  const m = rx.exec(html);
  return m ? m[1] : "{}";
}

let fetchCalls = [];

class FakeElement {
  constructor(id, tag = "div") {
    this.id = id;
    this.tagName = tag.toUpperCase();
    this.textContent = "";
    this.innerHTML = "";
    this.value = "";
    this.disabled = false;
    this.hidden = false;
    this._attrs = new Map();
    this._listeners = new Map();
    this._classes = new Set();
    // Mirror real browser HTMLCollection: Array-like iterable WITHOUT .forEach!
    const kids = [];
    kids.forEach = undefined;
    this._kids = kids;
    this.children = kids;
    this.classList = {
      toggle: (cls, force) => {
        if (force) this._classes.add(cls);
        else this._classes.delete(cls);
      },
      contains: (cls) => this._classes.has(cls),
    };
  }
  setAttribute(k, v) { this._attrs.set(k, String(v)); if (k === "hidden") this.hidden = true; }
  getAttribute(k) { return this._attrs.has(k) ? this._attrs.get(k) : null; }
  hasAttribute(k) { return k === "hidden" ? this.hidden : this._attrs.has(k); }
  removeAttribute(k) { this._attrs.delete(k); if (k === "hidden") this.hidden = false; }
  addEventListener(ev, fn) {
    const arr = this._listeners.get(ev) || [];
    arr.push(fn);
    this._listeners.set(ev, arr);
  }
  async trigger(ev) {
    for (const fn of (this._listeners.get(ev) || [])) {
      await fn({ preventDefault() {} });
    }
  }
  focus() {}
}

const elements = new Map();
function reg(id, tag = "div") {
  const el = new FakeElement(id, tag);
  elements.set(id, el);
  return el;
}

const patternsScript = reg("token-vault-patterns", "script");
patternsScript.textContent = extractScriptJson("token-vault-patterns");
const demosScript = reg("demo-tasks", "script");
demosScript.textContent = extractScriptJson("demo-tasks");

reg("omnibox-input", "textarea");
const secWrap = reg("secondary-wrap", "div"); secWrap.hidden = true;
reg("secondary-input", "textarea");
reg("toggle-secondary-btn", "button");
reg("run-btn", "button");
const sampleBtn = reg("sample-btn", "button");
const vaultPill = reg("vault-live-pill", "div");
const resSheet = reg("results-sheet", "section"); resSheet.hidden = true;
const headline = reg("result-headline", "h2");
reg("result-meta-ribbon", "div");
reg("findings-list", "ul");
const draftBox = reg("action-draft-box", "pre");
reg("scrubbed-payload-preview", "pre");
reg("claims-proof-body", "tbody");
reg("copy-draft-btn", "button");
reg("download-csv-btn", "button");

const pills = reg("task-pills", "nav");
for (const wid of ["invoice_po_auditor", "contract_sow_redliner", "statement_reconciler"]) {
  const btn = new FakeElement("", "button");
  btn.setAttribute("data-worker", wid);
  Array.prototype.push.call(pills._kids, btn);
}

const sandbox = {
  console,
  URL,
  Blob,
  document: {
    readyState: "complete",
    getElementById: (id) => elements.get(id) || null,
    addEventListener: () => {},
  },
  navigator: { clipboard: { writeText: async () => {} } },
  fetch: async (url, opts) => {
    fetchCalls.push({ url, body: opts && opts.body ? JSON.parse(opts.body) : null });
    return {
      ok: true,
      status: 200,
      json: async () => ({
        worker_id: "invoice_po_auditor",
        verdict: "SETTLED_VERIFIED",
        headline: "Audited for [PERSON_01] ([EMAIL_01]) — $2,330.00 Overcharge",
        summary: "ok",
        rung_used: 0,
        provider_used: "deterministic_offline",
        p_calibrated: 0.985,
        verified_claims_count: 6,
        rejected_claims_count: 0,
        total_delta_amount: "2330.00",
        currency: "USD",
        injection_flags: [],
        findings: [],
        verified_claims: [],
        action_draft: "Dear [PERSON_01], send credit request from [EMAIL_01].",
        csv_export: "1,Nodes,12,850,10540,10200,340,USD",
        abstention_reasons: [],
        latency_ms: 1.2,
        zero_raw_pii_verified: true,
      }),
    };
  },
};

vm.runInNewContext(appJs, sandbox);
const bootNetworkCalls = fetchCalls.length;

// Click 1-Tap Sample (exercises HTMLCollection-safe pill update + TokenVault + local re-hydration)
await sampleBtn.trigger("click");
await new Promise((r) => setTimeout(r, 20));

console.log(JSON.stringify({
  bootNetworkCalls,
  postSampleCalls: fetchCalls.length,
  sentBody: fetchCalls[0] ? fetchCalls[0].body : null,
  hydratedHeadline: headline.textContent,
  hydratedDraft: draftBox.textContent,
  vaultPillText: vaultPill.textContent,
}));
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", harness],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        # 1. Zero passive origin calls on landing page boot
        self.assertEqual(out["bootNetworkCalls"], 0)
        self.assertEqual(out["postSampleCalls"], 1)
        # 2. Sent payload MUST be scrubbed (never contains raw PII 'Elena Vance')
        sent_str = json.dumps(out["sentBody"])
        self.assertNotIn("Elena Vance", sent_str)
        self.assertNotIn("elena.vance@pacificclinic.org", sent_str)
        self.assertIn("[PERSON_01]", sent_str)
        # 3. Local browser UI MUST re-hydrate '[PERSON_01]' -> 'Dr. Elena Vance' / 'Elena Vance'
        self.assertIn("Elena Vance", out["hydratedHeadline"])
        self.assertIn("elena.vance@pacificclinic.org", out["hydratedDraft"])


if __name__ == "__main__":
    unittest.main()
