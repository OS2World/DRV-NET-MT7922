#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.5.2: robust receive path, long-term operation, data object relief."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
wpa = (root / "src/mt7922_wpa.c").read_text(encoding="latin1")
ioh = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
dmah = (root / "include/mt7922_dma.h").read_text(encoding="latin1")
mk = (root / "os2/makefile").read_text(encoding="latin1")


def body(src, start, end):
    a = src.index(start)
    return src[a:src.index(end, a)]


drain = body(drv, "static int DmaTxProbeDrainData(ULONG maxEntries)", "static int DmaTxProbePoll")
checks = [
    ("data object relief: scan workspace packet and first raw beacon in the host pages (24 pages)",
     "#define gDualBandChannelPacket (*(MT7922_FW_IOCTL_PACKET *)DmaHostArea(MT7922_HOST_OFF_CHPKT))" in drv and
     "#define gDualBandFirstRaw (DmaHostArea(MT7922_HOST_OFF_FIRSTRAW))" in drv and
     "static MT7922_FW_IOCTL_PACKET gDualBandChannelPacket;" not in drv and "MT7922_DMA_TX_HOST_PAGES 96UL" in dmah),
    ("unusable RX descriptor skipped in the drain loop (G14 R0.9.5.1: receive stall, auth rc -5)",
     "DmaRxBadNote(2UL, tail, ctrl, bufferBus);" in drain and "continue;" in drain),
    ("RX problems counted with details; also MCU rings and the scan wait",
     drv.count("DmaRxBadNote(2UL") >= 4 and "static void DmaRxBadNote(ULONG reason" in drv and "ulRxBadFirst[4]" in ioh),
    ("group key handshake (1/2 -> 2/2) in the WPA module, linked into the driver",
     "int mt7922_wpa_group_rx(" in wpa and "mt7922_wpa.obj" in mk and "@%append MT7922.lrf file mt7922_wpa.obj" in mk),
    ("encrypted EAPOL after the handshake goes to the EAPOL queue (supplicant or driver), not to TCP/IP",
     "if (len >= 18UL && buf[12] == 0x88U && buf[13] == 0x8EU) {" in drv and "++gSta.rekeyEapolRx;" in drv),
    ("driver rekey only with KCK|KEK handed over (sub-op 12); keys wiped at cleanup and DMA stop",
     "MT7922_STA_OP_REKEY_KEYS               12UL" in ioh and "static int RekeyStep(void)" in drv and
     drv.count("memset(DmaHostArea(MT7922_HOST_OFF_REKEY), 0, MT7922_HOST_REKEY_BYTES)") >= 1 and
     "if (rk != 0) memset(rk, 0, MT7922_HOST_REKEY_BYTES);   /* R0.9.5.2 */" in drv),
    ("AP loss: 12 unanswered TX frames in a row -> not associated (the manager or MT7922AUTO reconnects)",
     "MT7922_LINK_LOST_FAILS 12UL" in drv),
    ("FWLOAD hands KCK|KEK to the driver after /CONNECT",
     fwl.count("(void)StaCall(hfile, MT7922_STA_OP_REKEY_KEYS, \"REKEY\");") >= 1),
    ("STATUS result 1316 bytes", "MT7922_STA_RESULT_must_be_1316_bytes" in ioh),
    ("all OS/2 .CMD scripts keep every line below the CMD.EXE limit (SYS1065, max 1000 chars)",
     all(max([len(l) for l in f.read_bytes().split(b"\n")] or [0]) <= 1000
         for f in Path(".").rglob("*") if f.suffix.upper() == ".CMD" and f.is_file()
         and not str(f).startswith(("references", "protected_baseline", "firmware")))),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
