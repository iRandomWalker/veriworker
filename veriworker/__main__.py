"""CLI Entrypoint for VeriWorker Open-Source Core (`python3 -m veriworker`)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .contract import WorkerRunRequest
from .local_server import VeriWorkerLocalHTTPServer
from .mcp_server import serve_mcp_stdio
from .token_vault import detokenize_from_vault, tokenize_to_vault
from .workers import execute_worker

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


def _read_text_arg(text_or_path: str) -> str:
    if text_or_path == "-":
        return sys.stdin.read()
    if "\n" in text_or_path or "\r" in text_or_path or "\x00" in text_or_path:
        return text_or_path
    raw_bytes = text_or_path.encode("utf-8", errors="ignore")
    if len(raw_bytes) > 4096 or any(
        len(part.encode("utf-8", errors="ignore")) > 255
        for part in text_or_path.replace("\\", "/").split("/")
    ):
        return text_or_path
    try:
        p = Path(text_or_path)
        if p.is_file():
            return p.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return text_or_path
    return text_or_path


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="veriworker",
        description="VeriWorker OSS — Reversible PII TokenVault, Firewall & Deterministic AI Verifier",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    for cmd_name, wid in (
        ("audit-invoice", "invoice_po_auditor"),
        ("redline", "contract_sow_redliner"),
        ("reconcile", "statement_reconciler"),
    ):
        p = sub.add_parser(cmd_name, help=f"Run {wid} with local PII TokenVault re-hydration")
        p.add_argument("input", help="File path, inline text, or '-' for stdin")
        p.add_argument("--secondary", default="", help="Optional PO or Bank Statement file/text")
        p.add_argument("--currency", default="AUTO", help="ISO-4217 currency hint (default AUTO)")
        p.add_argument("--no-rehydrate", action="store_true", help="Keep output de-identified")

    p_tok = sub.add_parser("tokenize", help="Preview Reversible PII TokenVault output")
    p_tok.add_argument("input", help="File path, inline text, or '-' for stdin")

    p_srv = sub.add_parser("serve-local", help="Run local developer workbench UI")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8886)

    sub.add_parser("mcp", help="Run zero-dependency Model Context Protocol (MCP) stdio server")

    args = parser.parse_args(argv)

    if args.cmd == "mcp":
        return serve_mcp_stdio()

    if args.cmd == "tokenize":
        raw = _read_text_arg(args.input)
        res = tokenize_to_vault(raw)
        print(
            json.dumps(
                {"scrubbed_text": res.scrubbed_text, "summary": res.summary_dict()},
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    if args.cmd == "serve-local":
        srv = VeriWorkerLocalHTTPServer((args.host, args.port))
        print(f"VeriWorker OSS Workbench listening on http://{args.host}:{args.port}")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0

    cmd_to_worker = {
        "audit-invoice": "invoice_po_auditor",
        "redline": "contract_sow_redliner",
        "reconcile": "statement_reconciler",
    }
    raw_primary = _read_text_arg(args.input)
    raw_secondary = _read_text_arg(args.secondary) if args.secondary else ""

    scrubbed_p, scrubbed_s, merged_reverse = _tokenize_document_pair(raw_primary, raw_secondary)

    result = execute_worker(
        WorkerRunRequest(
            worker_id=cmd_to_worker[args.cmd],
            scrubbed_input=scrubbed_p,
            secondary_scrubbed_input=scrubbed_s,
            currency_hint=args.currency,
        )
    )
    payload_obj = result.to_dict()
    if not args.no_rehydrate and merged_reverse:
        payload_obj = _detokenize_structure(payload_obj, merged_reverse)
    out_json = json.dumps(payload_obj, indent=2, ensure_ascii=False)
    print(out_json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
