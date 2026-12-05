#!/usr/bin/env python3
"""R0.7.0 early driver/loader ABI handshake regression."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
hdr = (root / "include/mt7922_ioctl.h").read_text()
drv = (root / "os2/MT7922.c").read_text()
loader = (root / "tools/MT7922FWLOAD.C").read_text()
makefile = (root / "Makefile.host").read_text()

checks = [
    ("ABI query has its own GENIOCTL function 0x42", "MT7922_IOCTL_FUNCTION_ABI_QUERY        0x42u" in hdr),
    ("ABI query packet is fixed at 36 bytes", "sizeof(MT7922_ABI_QUERY_PACKET) == 36" in hdr),
    ("ABI query independently identifies R0.7.0", "MT7922_DRIVER_RELEASE_ID               0x00070000UL" in hdr),
    ("driver answers query with both ABI versions and both packet sizes",
     all(x in drv for x in ["HandleAbiQuery", "MT7922_DRIVER_RELEASE_ID",
                            "MT7922_IOCTL_VERSION", "MT7922_FW_IOCTL_VERSION",
                            "sizeof(MT7922_PCI_DIAG_PACKET)",
                            "sizeof(MT7922_FW_IOCTL_PACKET)"])),
    ("strategy routes ABI function separately before PCI/FW packet-length dispatch",
     drv.index("prp->ioctl.bFunction == MT7922_IOCTL_FUNCTION_ABI_QUERY") <
     drv.index("prp->ioctl.bFunction != MT7922_IOCTL_FUNCTION_PCI_DIAGNOSTIC") <
     drv.index("sizeof(MT7922_FW_IOCTL_PACKET)", drv.index("static void StrategyIoctl"))),
    ("loader reports unsupported ABI query on older driver as likely stale SYS",
     "kennt IOCTL-Funktion 0x42 nicht" in loader and "R0.6.7 oder eine aeltere SYS" in loader),
    ("loader verifies matching SYS before the no-DMA DMA_VERIFY request",
     loader.index("if (!VerifyDriverAbi(hfile))") <
     loader.index("dmaPacket.ulCommand = MT7922_IOCTL_COMMAND_DMA_VERIFY")),
    ("ABI mismatch exits before DMA allocation or hardware start",
     "Abbruch vor DMA_VERIFY" in loader),
    ("host check includes R0.7.0 ABI regression", "tests/check_r070_abi.py" in makefile),
]

failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
raise SystemExit(1 if failed else 0)
