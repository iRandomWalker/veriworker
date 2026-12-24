"""Tests for Zero-Supply-Chain Bloat, OSS Boundary Cleanliness, Mobile UX, CLI & Local HTTP E2E."""

from __future__ import annotations

import ast
import http.client
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import sysconfig
import threading
import unittest
from unittest import mock

from veriworker.__main__ import main as cli_main
from veriworker.local_server import VeriWorkerLocalHTTPServer

ROOT = Path(__file__).resolve().parent.parent


class TestOssCleanlinessCliAndHttp(unittest.TestCase):
    def test_zero_external_python_dependencies_via_ast_import_audit(self) -> None:
        stdlib_names = set(sys.stdlib_module_names)
        if hasattr(sysconfig, "get_paths"):
            _ = sysconfig.get_paths()

        for py_file in sorted((ROOT / "veriworker").rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertTrue(
                            top in stdlib_names or top == "veriworker",
                            f"Non-stdlib import {top!r} in {py_file}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    self.assertTrue(
                        top in stdlib_names or top == "veriworker",
                        f"Non-stdlib from-import {top!r} in {py_file}",
                    )

    def test_strict_oss_commercial_boundary_cleanliness(self) -> None:
        forbidden_markers = (
            "veriworker_cloud",
            "STRIPE_SECRET_KEY",
            "STRIPE_WEBHOOK_SECRET",
            "partner_clicks",
            "visitor_logs",
            "veribounds.ops@gmail.com",
        )
        checked_dirs = [ROOT / "veriworker", ROOT / "src", ROOT / "web"]
        for folder in checked_dirs:
            for fpath in folder.rglob("*"):
                if not fpath.is_file() or fpath.suffix not in {".py", ".ts", ".js", ".html", ".css", ".json"}:
                    continue
                content = fpath.read_text(encoding="utf-8")
                for marker in forbidden_markers:
                    self.assertNotIn(marker, content, f"Proprietary marker {marker!r} leaked into OSS file {fpath}")

    def test_strict_typescript_contract_sync_and_mobile_ergonomics(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "sync_contract.py"), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

        html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
        css = (ROOT / "web" / "assets" / "app.css").read_text(encoding="utf-8")

        self.assertIn("viewport-fit=cover", html)
        self.assertIn("font-size: 16px", css)
        self.assertIn("min-height: 48px", css)

        # Ensure zero inline executable <script> blocks (only type="application/json" + external src=)
        for m in re.finditer(r"<script\b([^>]*)>(.*?)</script>", html, flags=re.S | re.I):
            attrs, body = m.group(1), m.group(2).strip()
            if "src=" in attrs:
                self.assertEqual(body, "")
            else:
                self.assertIn('type="application/json"', attrs)

    def test_cli_audit_invoice_tokenizes_and_rehydrates_locally(self) -> None:
        buf = io.StringIO()
        raw_inv = "Bill To: Dr. Elena Vance\nEmail: elena@clinic.org\nNodes | 10 x $100.00 = $1,150.00\nTotal Due: $1,150.00"
        with mock.patch("sys.stdout", buf):
            rc = cli_main(["audit-invoice", raw_inv])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["verdict"], "SETTLED_VERIFIED")
        self.assertEqual(parsed["total_delta_amount"], "150.00")

    def test_local_http_server_e2e(self) -> None:
        srv = VeriWorkerLocalHTTPServer(("127.0.0.1", 0))
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
        try:
            conn.request("GET", "/healthz")
            r_h = conn.getresponse()
            h_data = json.loads(r_h.read().decode("utf-8"))
            self.assertEqual(r_h.status, 200)
            self.assertEqual(h_data["edition"], "veriworker-oss")

            conn.request("GET", "/")
            r_idx = conn.getresponse()
            idx_html = r_idx.read().decode("utf-8")
            self.assertEqual(r_idx.status, 200)
            self.assertIn("script-src 'self'", r_idx.getheader("Content-Security-Policy") or "")
            self.assertIn("VeriWorker", idx_html)

            body = json.dumps(
                {
                    "worker_id": "invoice_po_auditor",
                    "scrubbed_input": "Seats | 5 x $50.00 = $300.00\nTotal Due: $300.00",
                }
            ).encode("utf-8")
            conn.request("POST", "/api/run", body=body, headers={"Content-Type": "application/json"})
            r_run = conn.getresponse()
            run_data = json.loads(r_run.read().decode("utf-8"))
            self.assertEqual(r_run.status, 200)
            self.assertEqual(run_data["verdict"], "SETTLED_VERIFIED")
            self.assertEqual(run_data["total_delta_amount"], "50.00")
        finally:
            conn.close()
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=3.0)

    def test_mcp_stdio_server_e2e_ndjson_and_framed(self) -> None:
        from veriworker.mcp_server import serve_mcp_stdio

        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "veriworker_audit_invoice",
                    "arguments": {
                        "invoice_text": "Bill To: Dr. Elena Vance\nSeats | 4 x $25.00 = $130.00\nTotal Due: $130.00"
                    },
                },
            },
        ]
        in_bytes = "\n".join(json.dumps(r) for r in reqs).encode("utf-8") + b"\n"
        out_buf = io.BytesIO()
        rc = serve_mcp_stdio(io.BytesIO(in_bytes), out_buf)
        self.assertEqual(rc, 0)
        lines = [json.loads(ln) for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "veriworker-oss")
        self.assertEqual(len(lines[1]["result"]["tools"]), 4)
        tool_out = json.loads(lines[2]["result"]["content"][0]["text"])
        self.assertEqual(tool_out["verdict"], "SETTLED_VERIFIED")
        self.assertEqual(tool_out["total_delta_amount"], "30.00")


if __name__ == "__main__":
    unittest.main()
