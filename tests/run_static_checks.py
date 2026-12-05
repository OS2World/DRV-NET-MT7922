#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""Run the release's static/runtime Python regressions in one interpreter."""
from pathlib import Path
import os
import runpy
import sys

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
checks = [line.strip() for line in
          (ROOT / "tests/static_checks_r0900.txt").read_text(encoding="utf-8").splitlines()
          if line.strip() and not line.lstrip().startswith("#")]
failed = []
skipped = []
# Open-source tree: checks that need the closed manager sources
# (tools/sfwifim) or the MediaTek firmware binaries are skipped when those
# files are absent (firmware: copy from linux-firmware into firmware/mediatek).
HAS_MANAGER = (ROOT / "tools/sfwifim").is_dir()
HAS_FW = (ROOT / "firmware/mediatek/WIFI_RAM_CODE_MT7922_1.bin").is_file()
def needs_missing(rel):
    text = (ROOT / rel).read_text(encoding="utf-8", errors="replace")
    if not HAS_MANAGER and ("sfwifim" in text or "SFWSETUP" in text or "warpin" in text):
        return "manager sources not in this tree"
    if not HAS_FW and ("firmware/mediatek" in text or "MT7922FWCHK" in text):
        return "firmware binaries not in this tree"
    return None
for rel in checks:
    why = needs_missing(rel)
    if why:
        skipped.append(rel)
        print("SKIPPED %s (%s)" % (rel, why))
        continue
    try:
        runpy.run_path(str(ROOT / rel), run_name="__main__")
    except SystemExit as exc:
        if exc.code not in (None, 0):
            failed.append((rel, exc.code))
    except Exception as exc:
        failed.append((rel, repr(exc)))
print("\nR0.9.1 STATIC SUITE: %d scripts, %d failed, %d skipped" %
      (len(checks), len(failed), len(skipped)))
for item in failed:
    print("STATIC FAIL:", item)
raise SystemExit(1 if failed else 0)
