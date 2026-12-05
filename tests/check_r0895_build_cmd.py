#!/usr/bin/env python3
"""R0.8.9.5: guard BUILD.CMD against unescaped OS/2 pipe metacharacters."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
build_cmd = root / "os2" / "BUILD.CMD"
text = build_cmd.read_text(encoding="latin-1")

if "|" in text:
    lines = [str(i) for i, line in enumerate(text.splitlines(), 1) if "|" in line]
    print("FAIL: raw pipe metacharacter found in BUILD.CMD at line(s): " + ", ".join(lines))
    sys.exit(1)

required = [
    "ACK, UNI and SET",
    "WMAKE",
    "IF ERRORLEVEL 1 GOTO WMAKE_FAILED",
    "WMAKE >>\"%MT7922_BUILD_LOG%\" 2>&1",
]
missing = [item for item in required if item not in text]
if missing:
    print("FAIL: expected BUILD.CMD tokens missing: " + ", ".join(missing))
    sys.exit(1)

print("PASS: BUILD.CMD contains no raw pipe metacharacter; WMAKE/error handling retained")
