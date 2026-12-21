"""Mock Strix CLI runner for Track A development and testing.

Replays fixture log lines with realistic timing and writes fixture findings into
the requested ``--output-dir`` without executing any real security scans.
"""

from __future__ import annotations

import argparse
import shutil
import sys
import time
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Mock Strix CLI")
    parser.add_argument("--fixture", required=True)
    parser.add_argument("--fixtures-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--scan-mode", default="quick")
    parser.add_argument("--target", action="append", default=[])
    args = parser.parse_args()

    fixture_dir = Path(args.fixtures_dir) / args.fixture
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    print(f"[STRIX-MOCK] Starting run (mode={args.scan_mode}, fixture={args.fixture})", flush=True)
    print(f"[STRIX-MOCK] Targets: {', '.join(args.target) if args.target else '(none)'}", flush=True)

    log_file = fixture_dir / "stdout.log"
    if not log_file.exists():
        print(f"[STRIX-MOCK] ERROR: Fixture log not found: {log_file}", flush=True)
        return 2

    for line in log_file.read_text(encoding="utf-8").splitlines():
        print(line, flush=True)
        time.sleep(0.08)

    for name in ("findings.json", "report.md"):
        src = fixture_dir / name
        if src.exists():
            shutil.copy2(src, output_dir / name)

    print("[STRIX-MOCK] Run completed.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
