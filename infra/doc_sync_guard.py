"""
Non-Consecutive Documentation Sync Guard
========================================
Computes a SHA-256 fingerprint across all non-documentation project files
(excluding `.venv/`, `logs/`, `.git/`, caches, and markdown docs).

Used by scheduled documentation sync checks:
  - `check`: Prints `CHANGED` (with changed/added/removed files) ONLY if real workspace
             files changed since the last doc update; prints `NO_CHANGE_SKIP` otherwise
             so documentation is NEVER updated twice consecutively without real work.
  - `mark`:  Records the current workspace fingerprint after updating documentation.
"""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict

from infra.config import find_workspace_root

IGNORED_DIRS = {
    ".venv",
    ".tools",
    ".git",
    "keys",
    "logs",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "bin",
    "dist",
}

DOC_PATHS = {
    "README.md",
    "docs/ARCHITECTURE.md",
    "docs/DECISIONS.md",
    "docs/UPDATES.md",
    "docs/.doc_sync_state.json",
}


def scan_workspace(root: Path) -> Dict[str, str]:
    """Returns `{relative_posix_path: sha256_hex}` for all non-doc workspace files."""
    manifest: Dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        rel_posix = rel.as_posix()
        if rel_posix in DOC_PATHS:
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest[rel_posix] = digest
    return manifest


def aggregate_hash(files_map: Dict[str, str]) -> str:
    h = hashlib.sha256()
    for k in sorted(files_map.keys()):
        h.update(f"{k}:{files_map[k]}\n".encode("utf-8"))
    return h.hexdigest()


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    root = find_workspace_root()
    state_file = root / "docs" / ".doc_sync_state.json"

    current_files = scan_workspace(root)
    current_digest = aggregate_hash(current_files)

    if cmd == "mark":
        state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "workspace_sha256": current_digest,
            "tracked_files": current_files,
        }
        state_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"MARKED_SYNC_STATE sha256={current_digest[:12]} files={len(current_files)}")
        return 0

    # Default: check
    if state_file.exists():
        prev = json.loads(state_file.read_text(encoding="utf-8"))
        if prev.get("workspace_sha256") == current_digest:
            print("NO_CHANGE_SKIP: No non-documentation changes since last doc update (preventing consecutive update).")
            return 0
        prev_files: Dict[str, str] = prev.get("tracked_files", {})
    else:
        prev_files = {}

    added = sorted(set(current_files) - set(prev_files))
    removed = sorted(set(prev_files) - set(current_files))
    modified = sorted(k for k in (set(current_files) & set(prev_files)) if current_files[k] != prev_files[k])

    print(
        json.dumps(
            {
                "status": "CHANGED",
                "added": added,
                "modified": modified,
                "removed": removed,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
