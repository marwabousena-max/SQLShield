#!/usr/bin/env python3
"""Verify SHA-256 entries in evidence/reports/SHA256SUMS.txt."""
from pathlib import Path
import hashlib
import sys

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "evidence" / "reports" / "SHA256SUMS.txt"

def main() -> int:
    checked = 0
    failures = []
    for raw in MANIFEST.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            expected, relpath = line.split("  ", 1)
        except ValueError:
            failures.append(f"Malformed manifest line: {raw}")
            continue
        target = ROOT / relpath
        if not target.is_file():
            failures.append(f"MISSING: {relpath}")
            continue
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        checked += 1
        if actual.lower() != expected.lower():
            failures.append(f"MISMATCH: {relpath}")
    if failures:
        print("\n".join(failures))
        print(f"FAILED: {len(failures)} issue(s); checked {checked} file(s).")
        return 1
    print(f"OK: all {checked} listed files match their SHA-256 hashes.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
