"""CLI entry point for the Unified Scan Orchestrator."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from cragent.orchestrator import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())

from cragent.orchestrator import main

if __name__ == "__main__":
    sys.exit(main())
