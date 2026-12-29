"""Optional GIL-free Rust + PyO3 (`abi3-py311`) native accelerator loader (`veriworker._core_rs`).

Follows the Pydantic-v2 / Polars dual-engine architecture:
  - Uses compiled Rust `_core_rs` (`abi3` binary compatible across Python 3.11–3.15+) automatically when present.
  - Falls back seamlessly to 100%-compatible pure-Python stdlib implementations when `_core_rs` is absent.
"""

from __future__ import annotations

from typing import Any, Optional

_RUST_MOD: Optional[Any] = None
HAS_RUST_CORE: bool = False
RUST_CORE_VERSION: str = ""

try:
    from veriworker import _core_rs as _loaded_core_rs  # type: ignore[attr-defined]

    _RUST_MOD = _loaded_core_rs
    HAS_RUST_CORE = True
    RUST_CORE_VERSION = str(_loaded_core_rs.rust_core_version())
except ImportError:
    _RUST_MOD = None
    HAS_RUST_CORE = False
    RUST_CORE_VERSION = ""
