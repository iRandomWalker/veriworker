"""Zero-Dependency Model Context Protocol (MCP) Stdio Server for VeriWorker OSS.

Exposes local Reversible PII TokenVault + Deterministic Decimal & Byte-Span Verification
tools to Claude Desktop, Cursor, Windsurf, Cline, and Antigravity CLI over JSON-RPC 2.0
(`stdin`/`stdout`) using 100% Python 3.11+ standard library (`0` pip dependencies).
"""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO, Dict, List, Mapping, Optional, Tuple

from . import __version__
from .contract import WorkerRunRequest
from .token_vault import detokenize_from_vault, tokenize_to_vault
from .workers import execute_worker

MCP_PROTOCOL_VERSION = "2024-11-05"
_DOC_SEP = "\n\x00__VW_DOC_SEP__\x00\n"


def _tokenize_document_pair(raw_primary: str, raw_secondary: str) -> Tuple[str, str, Dict[str, str]]:
    if raw_secondary:
        combined = tokenize_to_vault(f"{raw_primary}{_DOC_SEP}{raw_secondary}")
        if _DOC_SEP in combined.scrubbed_text:
            scrubbed_p, scrubbed_s = combined.scrubbed_text.split(_DOC_SEP, 1)
        else:
            scrubbed_p, scrubbed_s = combined.scrubbed_text, ""
        return scrubbed_p, scrubbed_s, dict(combined.reverse_map)
    vp = tokenize_to_vault(raw_primary)
    return vp.scrubbed_text, "", dict(vp.reverse_map)


def _detokenize_structure(obj: Any, reverse_map: Mapping[str, str]) -> Any:
    if not reverse_map:
        return obj
    if isinstance(obj, str):
        return detokenize_from_vault(obj, reverse_map)
    if isinstance(obj, list):
        return [_detokenize_structure(item, reverse_map) for item in obj]
    if isinstance(obj, tuple):
        return [_detokenize_structure(item, reverse_map) for item in obj]
    if isinstance(obj, dict):
        return {
            (_detokenize_structure(k, reverse_map) if isinstance(k, str) else k): _detokenize_structure(v, reverse_map)
            for k, v in obj.items()
        }
    return obj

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

    scrubbed_p, scrubbed_s, merged_rev = _tokenize_document_pair(raw_p, raw_s)

    result = execute_worker(
        WorkerRunRequest(
            worker_id=wid,
            scrubbed_input=scrubbed_p,
            secondary_scrubbed_input=scrubbed_s,
            currency_hint=cur,
        )
    )
    payload_obj = result.to_dict()
    if merged_rev:
        payload_obj = _detokenize_structure(payload_obj, merged_rev)
    rendered = json.dumps(payload_obj, indent=2, ensure_ascii=False)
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


class _MCPParseError(ValueError):
    def __init__(self, message: str, mode: str = "ndjson") -> None:
        super().__init__(message)
        self.mode = mode


def _write_mcp_frame(out: BinaryIO, raw: bytes, mode: str) -> None:
    if mode == "framed":
        out.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
    else:
        out.write(raw + b"\n")
    out.flush()


def _read_next_message(stream: BinaryIO) -> Tuple[Optional[Dict[str, Any]], str]:
    while True:
        line = stream.readline(MAX_MCP_MESSAGE_BYTES + 1)
        if not line:
            return None, "ndjson"
        if len(line) > MAX_MCP_MESSAGE_BYTES:
            guessed_mode = "framed" if line.lstrip().lower().startswith(b"content-length:") else "ndjson"
            raise _MCPParseError("MCP message exceeds 4 MiB maximum size", mode=guessed_mode)
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            raw_len_val = stripped.split(b":", 1)[1].strip()
            saw_blank = False
            for _ in range(64):
                hdr = stream.readline(8192)
                if not hdr:
                    raise _MCPParseError("Truncated EOF inside MCP header block", mode="framed")
                if hdr in (b"\r\n", b"\n"):
                    saw_blank = True
                    break
            if not saw_blank:
                raise _MCPParseError("MCP header block exceeded 64 lines", mode="framed")
            try:
                length = int(raw_len_val)
            except ValueError as exc:
                raise _MCPParseError(f"Invalid Content-Length header: {exc}", mode="framed") from exc
            if not (0 <= length <= MAX_MCP_MESSAGE_BYTES):
                raise _MCPParseError(
                    f"Content-Length {length} out of allowed bounds [0, {MAX_MCP_MESSAGE_BYTES}]",
                    mode="framed",
                )
            chunks: List[bytes] = []
            remaining = length
            while remaining > 0:
                chunk = stream.read(remaining)
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            body = b"".join(chunks)
            if len(body) < length:
                raise _MCPParseError(
                    f"Truncated EOF reading MCP frame body ({len(body)}/{length} bytes)",
                    mode="framed",
                )
            try:
                parsed = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise _MCPParseError(str(exc), mode="framed") from exc
            if not isinstance(parsed, dict):
                raise _MCPParseError("JSON-RPC message must be a JSON object", mode="framed")
            return parsed, "framed"
        try:
            parsed = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _MCPParseError(str(exc), mode="ndjson") from exc
        if not isinstance(parsed, dict):
            raise _MCPParseError("JSON-RPC message must be a JSON object", mode="ndjson")
        return parsed, "ndjson"


def serve_mcp_stdio(instream: Optional[BinaryIO] = None, outstream: Optional[BinaryIO] = None) -> int:
    inp = instream or sys.stdin.buffer
    out = outstream or sys.stdout.buffer
    while True:
        try:
            msg, mode = _read_next_message(inp)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            err_mode = exc.mode if isinstance(exc, _MCPParseError) else "ndjson"
            err = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}).encode("utf-8")
            try:
                _write_mcp_frame(out, err, err_mode)
            except BrokenPipeError:
                return 0
            continue
        if msg is None:
            return 0
        resp = handle_mcp_request(msg)
        if resp is None:
            continue
        raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
        try:
            _write_mcp_frame(out, raw, mode)
        except BrokenPipeError:
            return 0
