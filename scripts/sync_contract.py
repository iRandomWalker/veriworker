#!/usr/bin/env python3
"""Compile Strict TypeScript (`tsc`) + Bundle `web/assets/app.js` + Sync JSON Specs & SHA-256 Asset Hashes.

Zero third-party Python or npm runtime dependencies required:
  1. Runs `tsc` (`strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true`)
     compiling `src/**/*.ts` -> `dist/**/*.js` + `.d.ts`.
  2. Bundles `dist/{vault,firewall,cli_ui}` into a single zero-dependency ES2022 browser file
     `web/assets/app.js`.
  3. Syncs `veriworker/token_vault_patterns.json`, `veriworker/demo_tasks.json`, and `?v=<sha256[:10]>`
     hashes into `web/index.html` (or verifies exact sync when `--check` is passed).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "schemas" / "wire-contract.json"
PATTERNS_PATH = ROOT / "veriworker" / "token_vault_patterns.json"
DEMOS_PATH = ROOT / "veriworker" / "demo_tasks.json"
HTML_PATH = ROOT / "web" / "index.html"
CSS_PATH = ROOT / "web" / "assets" / "app.css"
APP_JS_PATH = ROOT / "web" / "assets" / "app.js"
DIST_DIR = ROOT / "dist"


def _strip_local_imports_exports(js_code: str) -> str:
    lines = []
    for line in js_code.splitlines():
        if re.match(r"^\s*import\s+.*from\s+['\"]\..*['\"];?\s*$", line):
            continue
        if re.match(r"^\s*export\s*\{[^}]*\}(\s*from\s*['\"][^'\"]+['\"])?;?\s*$", line):
            continue
        line = re.sub(r"^\s*export\s+(async\s+function|function|const|let|class)\b", r"\1", line)
        lines.append(line)
    return "\n".join(lines).strip()


def build_typescript_and_bundle(check_only: bool = False) -> str:
    cmd = ["tsc", "--noEmit"] if check_only else ["tsc"]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(f"TypeScript strict compilation failed:\n{proc.stdout}\n{proc.stderr}\n")
        raise SystemExit(proc.returncode)

    if check_only and APP_JS_PATH.is_file():
        # Still run full tsc into dist to compare deterministic bundle
        proc2 = subprocess.run(["tsc"], cwd=str(ROOT), capture_output=True, text=True)
        if proc2.returncode != 0:
            sys.stderr.write(proc2.stdout + proc2.stderr)
            raise SystemExit(proc2.returncode)

    ordered_modules = [
        DIST_DIR / "vault" / "tokenVault.js",
        DIST_DIR / "firewall" / "scan.js",
        DIST_DIR / "cli_ui" / "app.js",
    ]
    chunks = ["// Auto-generated from Strict TypeScript (`src/*.ts`) — DO NOT EDIT MANUALLY", "(function () {"]
    for mod_path in ordered_modules:
        chunks.append(f"  // --- {mod_path.relative_to(DIST_DIR)} ---")
        chunks.append(_strip_local_imports_exports(mod_path.read_text(encoding="utf-8")))
    chunks.append("})();\n")
    return "\n\n".join(chunks)


def render_synced_html(css_bytes: bytes, js_bytes: bytes) -> str:
    css_hash = hashlib.sha256(css_bytes).hexdigest()[:10]
    js_hash = hashlib.sha256(js_bytes).hexdigest()[:10]

    patterns_compact = json.dumps(json.loads(PATTERNS_PATH.read_text(encoding="utf-8")), separators=(",", ":"))
    demos_compact = json.dumps(json.loads(DEMOS_PATH.read_text(encoding="utf-8")), separators=(",", ":"))

    html = HTML_PATH.read_text(encoding="utf-8")
    html = re.sub(
        r'(<script id="token-vault-patterns" type="application/json">).*?(</script>)',
        lambda m: f"{m.group(1)}{patterns_compact}{m.group(2)}",
        html,
        flags=re.S,
    )
    html = re.sub(
        r'(<script id="demo-tasks" type="application/json">).*?(</script>)',
        lambda m: f"{m.group(1)}{demos_compact}{m.group(2)}",
        html,
        flags=re.S,
    )
    html = re.sub(r'/assets/app\.css\?v=[0-9a-f]{10}', f"/assets/app.css?v={css_hash}", html)
    html = re.sub(r'/assets/app\.js\?v=[0-9a-f]{10}', f"/assets/app.js?v={js_hash}", html)
    return html


def verify_wire_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    patterns = json.loads(PATTERNS_PATH.read_text(encoding="utf-8"))
    allowed_cats = set(schema["token_categories"])
    for rule in patterns["patterns"]:
        if rule["category"] not in allowed_cats:
            raise AssertionError(f"Pattern {rule['name']} uses undeclared category {rule['category']}")


def main() -> int:
    check_only = "--check" in sys.argv[1:]
    verify_wire_contract()
    bundled_js = build_typescript_and_bundle(check_only=check_only)
    js_bytes = bundled_js.encode("utf-8")
    css_bytes = CSS_PATH.read_bytes()

    if check_only:
        if not APP_JS_PATH.is_file() or APP_JS_PATH.read_bytes() != js_bytes:
            sys.stderr.write("ERROR: web/assets/app.js is out of sync with src/*.ts. Run scripts/sync_contract.py.\n")
            return 1
        expected_html = render_synced_html(css_bytes, js_bytes)
        if HTML_PATH.read_text(encoding="utf-8") != expected_html:
            sys.stderr.write("ERROR: web/index.html is out of sync. Run scripts/sync_contract.py.\n")
            return 1
        print("Contract, TypeScript strict check, and SHA-256 web asset hashes verified OK.")
        return 0

    APP_JS_PATH.write_bytes(js_bytes)
    synced_html = render_synced_html(css_bytes, js_bytes)
    HTML_PATH.write_text(synced_html, encoding="utf-8")
    print(f"Compiled Strict TypeScript -> {APP_JS_PATH.relative_to(ROOT)} ({len(js_bytes)} bytes) & synced index.html.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
