#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.2.1 connect path: operation 13 (Linux station order), WPA2 module in
MT7922FWLOAD, passphrase never logged, build integration."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
mk = (root / "os2/makefile").read_text(encoding="latin1")
ioh = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
con = (root / "src/mt7922_connac.c").read_text(encoding="latin1")


def body(src, start, end):
    a = src.index(start)
    return src[a:src.index(end, a)]


start = body(drv, "static int DmaStaStart(", "static int DmaRunSta(")
conn = body(fwl, "static int RunConnect(", "static int RunScanAndOptionalQ17Test(")
order = ["MT7922_FW_CMD_SNIFFER_ENABLE", "MT7922_FW_CMD_UNI_DEV_INFO", "DmaStaBssInfo(p, 1)",
         "MT7922_CONNAC_STA_STATE_NONE", "MT7922_CONNAC_ROC_REQ_JOIN", "mt7922_connac_build_auth",
         "mt7922_connac_build_assoc_req", "MT7922_CONNAC_STA_STATE_ASSOC, 0", "MT7922_CONNAC_STA_STATE_ASSOC, 1"]
pos = [start.index(x) for x in order]
checks = [
    ("operation 13 with START/EAPOL_RX/EAPOL_TX/SET_KEY/HOLD/STOP",
     "MT7922_FW_IOCTL_OP_STA                 13UL" in ioh and "DmaRunSta(p)" in drv),
    ("START follows the Linux order (sniffer off, uni_add_dev, uni_add_bss, STA_REC NONE, ROC, auth, assoc, STA_REC ASSOC, bmc)",
     pos == sorted(pos)),
    ("every failure path cleans up (ROC abort, STA_REC removal, BSS/DEV off)",
     "gStaResult.ulCleanupRc = (ULONG)DmaStaCleanup(p);" in start and
     "mt7922_connac_build_uni_roc_abort" in drv),
    ("STA_REC uses UNI 0x03 with KEY_V2 (0x11) CCMP (5)",
     "MT7922_FW_CMD_UNI_STA_REC: return MT7922_CONNAC_UNI_STA_REC;" in con and
     "AddTlv(p, &pos, 0x11U, 44U, p, 0)" in con and "t[8] = MT7922_CONNAC_CIPHER_CCMP;" in con),
    ("TX0 slots are returned by TX-free tokens (no fixed 16-frame limit)",
     "DmaTx0TokenFreed(" in drv and "gDmaRuntime.tx0_slot_busy[slot >> 5] |= (1UL << (slot & 31UL));" in drv),
    ("FWLOAD: 4-way handshake via mt7922_wpa_supplicant_rx, PTK TK and GTK installed",
     "mt7922_wpa_supplicant_rx(&sup," in conn and "memcpy(gStaReq.key, sup.ptk + 32, 16);" in conn and
     "MT7922_STA_OP_SET_KEY, \"GTK\"" in conn),
    ("passphrase: read from MT7922WPA.CFG or console, wiped, never passed to printf",
     "MT7922WPA.CFG" in fwl and "memset(pass, 0, sizeof(pass));" in conn and
     "printf(\"%s\", pass" not in fwl and ", pass)" not in conn.replace("sizeof(pass))", "")),
    ("refuses networks without CCMP and without PSK/SAE (R0.9.9.3: PMF and WPA3 supported)",
     "r = ChooseSecurity(&akm, &pmf);" in conn and "if (!b->rsn_present || !b->ccmp_pairwise) return -1;" in fwl),
    ("Open Watcom build links mt7922_wpa.c into MT7922FWLOAD.EXE",
     "MT7922FWLOAD_WPA.obj" in mk and "..\\src\\mt7922_wpa.c" in mk),
    ("/CONNECT is opt-in", "static int gOptConnect = 0;" in fwl),
]
fail = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    fail += 0 if ok else 1
raise SystemExit(1 if fail else 0)
