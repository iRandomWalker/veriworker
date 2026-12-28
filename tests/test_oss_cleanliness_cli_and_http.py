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

    def test_cli_read_text_arg_handles_long_inline_text_over_255_bytes_without_oserror(self) -> None:
        from veriworker.__main__ import _read_text_arg

        long_inline_single_line = "Seats | 10 x $50.00 = $600.00 | Note: " + ("A" * 400)
        self.assertEqual(_read_text_arg(long_inline_single_line), long_inline_single_line)

        multiline_long = "Bill To: Alex Smith\n" + ("Padding " * 60) + "\nSeats | 2 x $25.00 = $60.00\nTotal Due: $60.00"
        self.assertEqual(_read_text_arg(multiline_long), multiline_long)

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = cli_main(["tokenize", long_inline_single_line])
        self.assertEqual(rc, 0)
        self.assertIn("scrubbed_text", json.loads(buf.getvalue()))

    def test_local_http_server_rejects_bad_content_length_and_non_dict_json(self) -> None:
        srv = VeriWorkerLocalHTTPServer(("127.0.0.1", 0))
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            # Non-integer Content-Length -> 400
            c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            c1.putrequest("POST", "/api/run")
            c1.putheader("Content-Length", "not-an-int")
            c1.endheaders()
            r1 = c1.getresponse()
            d1 = json.loads(r1.read().decode("utf-8"))
            self.assertEqual(r1.status, 400)
            self.assertEqual(d1["error"], "invalid_content_length")
            c1.close()

            # Negative Content-Length -> 400
            c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            c2.putrequest("POST", "/api/run")
            c2.putheader("Content-Length", "-12")
            c2.endheaders()
            r2 = c2.getresponse()
            d2 = json.loads(r2.read().decode("utf-8"))
            self.assertEqual(r2.status, 400)
            self.assertEqual(d2["error"], "invalid_content_length")
            c2.close()

            # Non-dict JSON payload (array) -> 400
            c3 = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            arr_body = b"[1, 2, 3]"
            c3.request("POST", "/api/run", body=arr_body, headers={"Content-Type": "application/json"})
            r3 = c3.getresponse()
            d3 = json.loads(r3.read().decode("utf-8"))
            self.assertEqual(r3.status, 400)
            self.assertEqual(d3["error"], "json_object_required")
            c3.close()
        finally:
            srv.shutdown()
            srv.server_close()
            thread.join(timeout=3.0)

    def test_mcp_stdio_enforces_4mib_frame_bounds(self) -> None:
        from veriworker.mcp_server import MAX_MCP_MESSAGE_BYTES, _read_next_message, serve_mcp_stdio

        bad_frames = (
            f"Content-Length: {MAX_MCP_MESSAGE_BYTES + 100}\r\n\r\n".encode("ascii")
            + b"Content-Length: -5\r\n\r\n"
            + b'{"jsonrpc":"2.0","id":9,"method":"ping"}\n'
        )
        out_buf = io.BytesIO()
        rc = serve_mcp_stdio(io.BytesIO(bad_frames), out_buf)
        self.assertEqual(rc, 0)
        reader = io.BytesIO(out_buf.getvalue())
        m1, mode1 = _read_next_message(reader)
        m2, mode2 = _read_next_message(reader)
        m3, mode3 = _read_next_message(reader)
        self.assertEqual((mode1, mode2, mode3), ("framed", "framed", "ndjson"))
        assert m1 is not None and m2 is not None and m3 is not None
        self.assertEqual(m1["error"]["code"], -32700)
        self.assertEqual(m2["error"]["code"], -32700)
        self.assertEqual(m3["id"], 9)

        # Truncated EOF frame emits framed -32700 parse error (never executes partial JSON) and exits 0
        trunc_in = io.BytesIO(b'Content-Length: 120\r\n\r\n{"jsonrpc":"2.0","id":1,"method":"ping"}')
        trunc_out = io.BytesIO()
        self.assertEqual(serve_mcp_stdio(trunc_in, trunc_out), 0)
        mt, mt_mode = _read_next_message(io.BytesIO(trunc_out.getvalue()))
        self.assertEqual(mt_mode, "framed")
        assert mt is not None
        self.assertEqual(mt["error"]["code"], -32700)

        # BrokenPipeError on stdout exits cleanly with return code 0
        class BrokenOut(io.BytesIO):
            def write(self, b):  # type: ignore[override]
                raise BrokenPipeError("pipe closed")

        self.assertEqual(
            serve_mcp_stdio(io.BytesIO(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'), BrokenOut()),
            0,
        )

    def test_cli_and_mcp_joint_tokenization_and_json_safe_detokenization(self) -> None:
        from veriworker.mcp_server import handle_mcp_request

        # Vaulted PII with quotes/backslashes + distinct entities across primary and secondary documents
        inv_p = 'Bill To: Dr. Elena Vance\nAddress: 742 Evergreen Terrace, Apt "B\\2"\nCloud Nodes | 10 x $100.00 = $1,000.00\nTotal Due: $1,000.00'
        po_s = "Prepared For: Marcus Chen\nCloud Nodes: $80.00"

        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = cli_main(["audit-invoice", inv_p, "--secondary", po_s])
        self.assertEqual(rc, 0)
        cli_parsed = json.loads(buf.getvalue())
        self.assertEqual(cli_parsed["verdict"], "SETTLED_VERIFIED")
        self.assertEqual(cli_parsed["total_delta_amount"], "200.00")

        mcp_resp = handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 77,
                "method": "tools/call",
                "params": {
                    "name": "veriworker_reconcile_statement",
                    "arguments": {
                        "ledger_text": 'Customer Name: Alice "A\\1" Smith | PAY-100, $500.00',
                        "bank_statement_text": "Customer Name: Bob Jones | PAY-200, $300.00",
                    },
                },
            }
        )
        assert mcp_resp is not None
        mcp_json = json.loads(mcp_resp["result"]["content"][0]["text"])
        details_blob = json.dumps(mcp_json["findings"])
        self.assertIn('Alice \\"A\\\\1\\" Smith', details_blob)
        self.assertIn("Bob Jones", details_blob)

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
