#!/usr/bin/env python3
"""Build & install the GIL-free Rust + PyO3 (`abi3-py311`) native accelerator (`veriworker._core_rs`).

Zero external Python build tools (`maturin` / `setuptools-rust`) required:
  1. Invokes `cargo build --release --manifest-path rust/veriworker_core/Cargo.toml`
     (automatically falls back to `--offline` if the local Cargo registry cache is warm).
  2. Copies the compiled `cdylib` (`lib_core_rs.so` / `.dylib` / `_core_rs.dll`) into
     `veriworker/_core_rs.abi3.so` (or platform-native Python extension suffix).
"""

from __future__ import annotations

import importlib.machinery
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "rust" / "veriworker_core" / "Cargo.toml"
TARGET_RELEASE_DIR = ROOT / "rust" / "veriworker_core" / "target" / "release"
PKG_DIR = ROOT / "veriworker"


def _preferred_extension_filename() -> str:
    suffixes = list(importlib.machinery.EXTENSION_SUFFIXES)
    for suf in suffixes:
        if "abi3" in suf:
            return f"_core_rs{suf}"
    return f"_core_rs{suffixes[0] if suffixes else '.so'}"


def _locate_built_cdylib() -> Path:
    candidates = [
        TARGET_RELEASE_DIR / "lib_core_rs.so",
        TARGET_RELEASE_DIR / "lib_core_rs.dylib",
        TARGET_RELEASE_DIR / "_core_rs.dll",
        TARGET_RELEASE_DIR / "lib_core_rs.dll",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"Compiled cdylib not found in {TARGET_RELEASE_DIR}")


def build_and_install_rust_core() -> Path:
    if shutil.which("cargo") is None:
        raise RuntimeError("`cargo` not found on PATH; install Rust >= 1.83 to build _core_rs.")

    env = dict(os.environ)
    # PyO3 abi3 cdylib on macOS requires dynamic_lookup linker flags; Linux resolves symbols at dlopen.
    if sys.platform == "darwin" and "RUSTFLAGS" not in env:
        env["RUSTFLAGS"] = "-C link-arg=-undefined -C link-arg=dynamic_lookup"

    cmd = ["cargo", "build", "--release", "--manifest-path", str(MANIFEST_PATH)]
    proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        proc_off = subprocess.run([*cmd, "--offline"], cwd=str(ROOT), env=env, capture_output=True, text=True)
        if proc_off.returncode != 0:
            sys.stderr.write(proc.stderr + "\n" + proc_off.stderr + "\n")
            raise SystemExit(proc_off.returncode)

    built = _locate_built_cdylib()
    dest = PKG_DIR / _preferred_extension_filename()
    # Remove any stale _core_rs*.so artifacts before copying fresh binary
    for old in PKG_DIR.glob("_core_rs*.so"):
        if old != dest:
            old.unlink(missing_ok=True)
    shutil.copy2(built, dest)
    print(f"Built GIL-free Rust PyO3 (abi3) accelerator -> {dest.relative_to(ROOT)} ({dest.stat().st_size:,} bytes)")
    return dest


if __name__ == "__main__":
    build_and_install_rust_core()
