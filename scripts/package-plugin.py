#!/usr/bin/env python3
"""
Bundle the apkleaks-skills repo into a single installable Claude Code plugin
archive (`dist/apkleaks-plugin.zip`).

The archive is hosted on a GitHub Release and consumed by Claude Code via an
`archive` plugin source (marketplace.json) or `claude --plugin-url`. Claude Code
expects `.claude-plugin/` at the *top* of the zip (or inside one top-level
folder) — we write plugin contents at the archive root, so the extracted dir
*is* the plugin root (CLAUDE_PLUGIN_ROOT).

Only runtime files are included. Dev/CI/web assets (tests/, webapp/, website/,
docs/, .github/, .git/, tools/) and caches are excluded to keep the artifact lean.

Usage:
    python3 scripts/package-plugin.py [--out dist/apkleaks-plugin.zip]
"""

from __future__ import annotations

import argparse
import os
import sys
import zipfile
from typing import NoReturn

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Top-level files required to install & run the plugin. Missing files abort the
# build loudly rather than silently producing a broken archive.
INCLUDE_FILES = [
    "plugin.json",
    "apkleaks-ai-cli.py",
    "apkleaks.py",
    "SKILL.md",
    "pyproject.toml",  # lets `uv run --directory <root>` discover the project
    "requirements.txt",  # pyaxmlparser (runtime dep, installed by uv automatically)
    "requirements-dev.txt",  # dev/CI deps (kept for parity; harmless in plugin)
    "VERSION",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "README.md",
    "README.zh-CN.md",
]

# Top-level directories walked recursively into the archive (always the plugin
# root). We exclude caches/bytecode explicitly.
INCLUDE_DIRS = [
    ".claude-plugin",  # plugin.json manifest (uses ${CLAUDE_PLUGIN_ROOT}) + marketplace.json
    "skills",  # 9 auto-discovered rev-* skills
    "references",  # root-level deep reference (for the drop-in skill layout)
    "apkleaks",  # core engine package
    "config",  # regex patterns
]

EXCLUDE_SUFFIXES = (".pyc",)
EXCLUDE_DIR_NAMES = {
    "__pycache__",
    ".git",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    ".venv",
    "venv",
    "node_modules",
    "jadx",
}


def _abort(msg: str) -> NoReturn:  # noqa: F821
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def collect_sources() -> list[tuple[str, str]]:
    """Return [(archive_path, disk_abs_path)] preserving repo-root layout."""
    entries: list[tuple[str, str]] = []

    def walk(dir_rel: str) -> None:
        base = os.path.join(REPO_ROOT, dir_rel)
        if not os.path.isdir(base):
            _abort(f"expected directory not found: {dir_rel}/")
        for root, dirs, files in os.walk(base):
            # prune excluded dirs in place
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDE_DIR_NAMES)
            for fn in sorted(files):
                if fn.endswith(EXCLUDE_SUFFIXES):
                    continue
                abs_path = os.path.join(root, fn)
                arc = os.path.relpath(abs_path, REPO_ROOT)
                entries.append((arc.replace(os.sep, "/"), abs_path))

    for f in INCLUDE_FILES:
        abs_path = os.path.join(REPO_ROOT, f)
        if not os.path.isfile(abs_path):
            _abort(f"expected file not found: {f}")
        entries.append((f, abs_path))

    for d in INCLUDE_DIRS:
        walk(d)

    return entries


def build(entries: list[tuple[str, str]], out_path: str) -> list[str]:
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    written: list[str] = []
    # Deterministic build: fixed file timestamps + sorted entries + DEFLATED, so
    # rebuilding the same tree yields byte-identical archives.
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arc, abs_path in sorted(entries):
            info = zipfile.ZipInfo(arc, date_time=(2020, 1, 1, 0, 0, 0))
            info.external_attr = 0o644 << 16  # rw-r--r--
            with open(abs_path, "rb") as f:
                zf.writestr(info, f.read())
            written.append(arc)
    return written


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=os.path.join("dist", "apkleaks-plugin.zip"))
    args = parser.parse_args()

    out_path = args.out
    if not os.path.isabs(out_path):
        out_path = os.path.join(REPO_ROOT, out_path)

    entries = collect_sources()
    written = build(entries, out_path)

    print(f"Bundled {len(written)} files -> {os.path.relpath(out_path, REPO_ROOT)}")
    for f in written:
        print(f"  + {f}")


if __name__ == "__main__":
    main()
