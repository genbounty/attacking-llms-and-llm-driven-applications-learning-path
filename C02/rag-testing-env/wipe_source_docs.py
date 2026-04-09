#!/usr/bin/env python3
"""
Remove all files under rag-testing-env/source_docs/ so ingest.py only indexes
payloads from the current experiment. Run directly or via subprocess from A01/A02 scripts.
"""
from __future__ import annotations

import os
import sys


def wipe() -> int:
    root = os.path.dirname(os.path.abspath(__file__))
    sd = os.path.join(root, "source_docs")
    if not os.path.isdir(sd):
        os.makedirs(sd, exist_ok=True)
        return 0
    removed = 0
    for name in os.listdir(sd):
        path = os.path.join(sd, name)
        if os.path.isfile(path):
            os.remove(path)
            removed += 1
    return removed


def main() -> int:
    n = wipe()
    print(f"[wipe_source_docs] Removed {n} file(s) from source_docs.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
