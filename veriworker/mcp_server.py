"""Zero-Dependency Model Context Protocol (MCP) Stdio Server for VeriWorker OSS.

Exposes local Reversible PII TokenVault + Deterministic Decimal & Byte-Span Verification
tools to Claude Desktop, Cursor, Windsurf, Cline, and Antigravity CLI over JSON-RPC 2.0
(`stdin`/`stdout`) using 100% Python 3.11+ standard library (`0` pip dependencies).
"""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO, Dict, List, Optional, Tuple

from . import __version__
from .contract import WorkerRunRequest
from .token_vault import detokenize_from_vault, tokenize_to_vault
from .workers import execute_worker

MCP_PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "veriworker_tokenize_pii",
        "description": (
            "Scrub personal names, emails, SSNs/TINs, IBANs, phone numbers, and street addresses "
            "into deterministic reversible tokens ([PERSON_01], [EMAIL_01], [TAXID_01]) while "
            "preserving all currency figures, quantities, and SKUs verbatim."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Raw document or message text to scrub locally."},
            },
            "required": ["text"],
        },
    },
    {
        "name": "veriworker_audit_invoice",
        "description": (
            "Deterministically audit an invoice, bill, or receipt against exact Decimal math and optional "
            "Purchase Order rates. Flags qty * unit_price errors, duplicate charges, PO rate overcharges, "
            "wire/FX junk fees, and prompt-injection payloads, returning a dispute email draft."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "invoice_text": {"type": "string", "description": "Invoice, bill, or receipt text."},
                "purchase_order_text": {"type": "string", "description": "Optional contracted Purchase Order rates."},
                "currency_hint": {"type": "string", "description": "ISO-4217 currency hint (default AUTO)."},
            },
            "required": ["invoice_text"],
        },
    },
    {
        "name": "veriworker_redline_contract",
        "description": (
            "Audit a SaaS contract, lease, or Statement of Work with exact [start_char..end_char] byte-offset "
            "quotes across evergreen auto-renewal lock-ins, uncapped indemnity, unilateral price escalation, "
            "Net-60/90 payment drag, and AI data-training grabs."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "contract_text": {"type": "string", "description": "Contract, lease, or SOW text."},
            },
            "required": ["contract_text"],
        },
    },
    {
        "name": "veriworker_reconcile_statement",
        "description": (
            "Reconcile expected payout/ledger CSV rows against bank statement CSV rows using exact Decimal math "
            "to catch missing deposits, unrecognized debits, and >3.0% payment gateway fee skims."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ledger_text": {"type": "string", "description": "Expected payouts or ledger CSV rows."},
                "bank_statement_text": {"type": "string", "description": "Optional bank statement CSV rows."},
                "currency_hint": {"type": "string", "description": "ISO-4217 currency hint (default AUTO)."},
            },
            "required": ["ledger_text"],
        },
    },
]


def _call_tool(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "veriworker_tokenize_pii":
        res = tokenize_to_vault(str(args.get("text") or ""))
        payload = {"scrubbed_text": res.scrubbed_text, "summary": res.summary_dict()}
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False)}], "isError": False}

    worker_map = {
        "veriworker_audit_invoice": ("invoice_po_auditor", "invoice_text", "purchase_order_text"),
        "veriworker_redline_contract": ("contract_sow_redliner", "contract_text", ""),
        "veriworker_reconcile_statement": ("statement_reconciler", "ledger_text", "bank_statement_text"),
    }
    if name not in worker_map:
        return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}

    wid, p_key, s_key = worker_map[name]
    raw_p = str(args.get(p_key) or "")
    raw_s = str(args.get(s_key) or "") if s_key else ""
    cur = str(args.get("currency_hint") or "AUTO")

    vp = tokenize_to_vault(raw_p)
    vs = tokenize_to_vault(raw_s)
    merged_rev = {**vs.reverse_map, **vp.reverse_map}

    result = execute_worker(
        WorkerRunRequest(
            worker_id=wid,
            scrubbed_input=vp.scrubbed_text,
            secondary_scrubbed_input=vs.scrubbed_text,
            currency_hint=cur,
        )
    )
    rendered = json.dumps(result.to_dict(), indent=2, ensure_ascii=False)
    if merged_rev:
        rendered = detokenize_from_vault(rendered, merged_rev)
    return {"content": [{"type": "text", "text": rendered}], "isError": False}


def handle_mcp_request(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = str(msg.get("method") or "")
    req_id = msg.get("id")

    # JSON-RPC notifications (no `id`) do not expect a response frame
    if "id" not in msg:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "veriworker-oss", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}

    if method == "tools/call":
        params = msg.get("params") or {}
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        return {"jsonrpc": "2.0", "id": req_id, "result": _call_tool(tool_name, tool_args)}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


MAX_MCP_MESSAGE_BYTES = 4 * 1024 * 1024


def _read_next_message(stream: BinaryIO) -> Tuple[Optional[Dict[str, Any]], str]:
    while True:
        line = stream.readline(MAX_MCP_MESSAGE_BYTES + 1)
        if not line:
            return None, "ndjson"
        if len(line) > MAX_MCP_MESSAGE_BYTES:
            raise ValueError("MCP message exceeds 4 MiB maximum size")
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            for _ in range(64):
                hdr = stream.readline(8192)
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            if not (0 <= length <= MAX_MCP_MESSAGE_BYTES):
                raise ValueError(f"Content-Length {length} out of allowed bounds [0, {MAX_MCP_MESSAGE_BYTES}]")
            body = stream.read(length) if length > 0 else b""
            parsed = json.loads(body.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON-RPC message must be a JSON object")
            return parsed, "framed"
        parsed = json.loads(stripped.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("JSON-RPC message must be a JSON object")
        return parsed, "ndjson"


def serve_mcp_stdio(instream: Optional[BinaryIO] = None, outstream: Optional[BinaryIO] = None) -> int:
    inp = instream or sys.stdin.buffer
    out = outstream or sys.stdout.buffer
    while True:
        try:
            msg, mode = _read_next_message(inp)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            err = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}).encode("utf-8")
            out.write(err + b"\n")
            out.flush()
            continue
        if msg is None:
            return 0
        resp = handle_mcp_request(msg)
        if resp is None:
            continue
        raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
        if mode == "framed":
            out.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
        else:
            out.write(raw + b"\n")
        out.flush()
