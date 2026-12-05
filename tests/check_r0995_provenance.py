#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.9.5 licence/provenance guard: third-party notices present, host stubs are own
stand-ins (no 'copied from' kit text), no DRV32 kit files in the tree."""
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
notes = (root / "DRITTANBIETER_HINWEISE_DE.md").read_text(encoding="utf-8")
audit = root / "docs/LIZENZ_UND_RECHTEPRUEFUNG_DE.md"
stubs = {p.name: p.read_text(encoding="latin1") for p in (root / "host_stubs").glob("*.h")}
kit_names = {"Drv32.lib", "Dev32Help.h", "Dev32iorb.h", "Dev32rmcalls.h", "Dev32scsi.h", "AddToFile.cmd", "wat2map.cmd"}
found_kit = [str(p.relative_to(root)) for p in root.rglob("*") if p.name in kit_names]
checks = [
    ("third-party notices: mt76 ISC notice, MediaTek firmware licence, DRV32 conditions, GPL references, trademarks",
     "Permission to use, copy, modify, and/or distribute this software" in notes and "LICENCE.mediatek" in notes and
     "MiniDDK" in notes and "GPL-2.0-only" in notes and "Wi-Fi Alliance" in notes and audit.exists()),
    ("host stubs are own stand-ins: no 'copied from' text, every stub names its origin",
     all("copied from drv32" not in t.lower() and "kit/pci_regs.h" not in t.lower() for t in stubs.values()) and
     all("HOST-TEST STAND-IN ONLY" in stubs[n] for n in ("pci_regs.h", "Dev32ndis.h", "Dev32lib.h", "Dev32rmbase.h"))),
    ("no DRV32 kit files anywhere in the project tree", not found_kit),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
