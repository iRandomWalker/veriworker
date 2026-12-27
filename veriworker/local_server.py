"""Minimal Localhost Developer Workbench Server for VeriWorker OSS (`0` telemetry, `0` billing)."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from typing import Any, Dict, Tuple

from . import __version__
from .contract import WorkerRunRequest
from .token_vault import VAULT_SPEC, tokenize_to_vault
from .workers import WORKER_CATALOG, execute_worker

REPO_ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = REPO_ROOT / "web"
DEMOS_PATH = Path(__file__).with_name("demo_tasks.json")


def load_demos() -> list[dict[str, Any]]:
    with DEMOS_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


class VeriWorkerLocalHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address: Tuple[str, int], web_dir: Path = WEB_DIR) -> None:
        super().__init__(server_address, VeriWorkerLocalHandler)
        self.web_dir = web_dir


class VeriWorkerLocalHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 15

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, data: Dict[str, Any]) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, raw, "application/json; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/healthz", "/api/health"):
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "edition": "veriworker-oss",
                    "version": __version__,
                    "workers": list(WORKER_CATALOG.keys()),
                },
            )
            return

        if path == "/api/config":
            self._send_json(
                HTTPStatus.OK,
                {
                    "edition": "veriworker-oss",
                    "version": __version__,
                    "workers": list(WORKER_CATALOG.values()),
                    "demos": load_demos(),
                    "vault_pattern_count": len(VAULT_SPEC["patterns"]),
                },
            )
            return

        web_dir: Path = getattr(self.server, "web_dir", WEB_DIR)
        rel = "index.html" if path in ("/", "/index.html") else path.lstrip("/")
        candidate = (web_dir / rel).resolve()
        try:
            candidate.relative_to(web_dir.resolve())
        except ValueError:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "path": path})
            return
        if not candidate.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "path": path})
            return

        ctype = "text/plain; charset=utf-8"
        if candidate.suffix == ".html":
            ctype = "text/html; charset=utf-8"
        elif candidate.suffix == ".css":
            ctype = "text/css; charset=utf-8"
        elif candidate.suffix == ".js":
            ctype = "application/javascript; charset=utf-8"
        elif candidate.suffix == ".svg":
            ctype = "image/svg+xml"
        self._send_bytes(HTTPStatus.OK, candidate.read_bytes(), ctype)

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        raw_cl = (self.headers.get("Content-Length") or "0").strip()
        try:
            length = int(raw_cl) if raw_cl else 0
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
            return
        if length < 0:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
            return
        if length > 512 * 1024:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "payload_too_large"})
            return
        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
            return
        if not isinstance(payload, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "json_object_required"})
            return

        if path == "/api/tokenize-preview":
            vault_res = tokenize_to_vault(str(payload.get("text") or ""))
            self._send_json(
                HTTPStatus.OK,
                {
                    "scrubbed_text": vault_res.scrubbed_text,
                    "summary": vault_res.summary_dict(),
                },
            )
            return

        if path == "/api/run":
            worker_id = str(payload.get("worker_id") or "auto").strip()
            scrubbed_in = str(payload.get("scrubbed_input") or "")
            sec_in = str(payload.get("secondary_scrubbed_input") or "")
            currency_hint = str(payload.get("currency_hint") or "AUTO")
            try:
                res = execute_worker(
                    WorkerRunRequest(
                        worker_id=worker_id,
                        scrubbed_input=scrubbed_in,
                        secondary_scrubbed_input=sec_in,
                        currency_hint=currency_hint,
                    )
                )
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_worker", "message": str(exc)})
                return
            self._send_json(HTTPStatus.OK, res.to_dict())
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "path": path})
