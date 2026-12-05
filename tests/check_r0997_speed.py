#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.9.7: speed step - coherent DMA, whole-frame lookahead, HT/VHT/WMM by the
driver, Block Ack (A-MPDU receive with reorder, own TX session). All opt-in."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
con = (root / "src/mt7922_connac.c").read_text(encoding="latin1")
agg = (root / "src/mt7922_agg.c").read_text(encoding="latin1")
ioh = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")

def body(text, start, end):
    a = text.index(start)
    return text[a:text.index(end, a + len(start))]

sync = body(drv, "static void DmaSyncForDevice(", "static void DmaSyncForCpu(")
tune = body(drv, "gTuneFlags = rq->ulFlags & (", "} else if (sub == ")
start = body(drv, "/* R0.9.9.7: opt-in speed session */", "gBa.center = req->ulChannel;")
act = body(drv, "static void DmaStaAction(", "/* Data frame from the AP")
svc = body(drv, "static void DmaBaService(void)", "static int DmaStaWait(")
checks = [
    ("revision R0.9.9.7 in driver and FWLOAD",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in drv and "MT7922 Firmware Loader 1.2 GA" in fwl),
    ("/KOHAERENT: WBINVD stays the default, only skipped with gDmaCoherent",
     "if (gDmaCoherent) { ++gSyncSkipped; DevMfence(); return; }" in sync and "DevWbinvd();" in sync),
    ("/KOHAERENT only on the held link, PCIe No-Snoop cleared, off again at link stop",
     "if (!gSta.persistent) { gTuneFlags &= ~MT7922_STA_TUNE_COHERENT; rc = -9; }" in tune and
     "DmaPcieNoSnoopOff(); gDmaCoherent = 1UL;" in tune and
     "gDmaCoherent = 0UL;                  /* R0.9.9.7: WBINVD again outside the held link */" in drv and
     "(ctl & ~0x0800U)" in drv),
    ("/GANZRAHMEN: whole frame as lookahead only with the TUNE bit, buffer = MTPKT_ETH_MAX",
     "static UCHAR gNdisLook[MTPKT_ETH_MAX];" in drv and
     ("if ((gTuneFlags & MT7922_STA_TUNE_FULLLOOK) != 0UL && len <= MTPKT_ETH_MAX)" in drv or
      "if (!useChain && (gTuneFlags & MT7922_STA_TUNE_FULLLOOK) != 0UL && len <= MTPKT_ETH_MAX)" in drv)),   # R0.9.12.0: not for ReceiveChain
    ("speed session only with START flags; an old-style HT element keeps the HT20 path",
     ("if (!gBa.ies) gBa.qos = gBa.ht = gBa.vht = gBa.ba = gBa.batx = 0;" in start or
      "if (!gBa.ies) gBa.qos = gBa.ht = gBa.vht = gBa.ba = gBa.batx = gBa.he = 0;" in start) and
     "if (req->data[i] == 45U) hasHtIe = 1UL;" in start),
    ("AP's ADDBA ignored without /BA (behaviour as before)",
     "if (!gBa.ba) return;" in act and act.index("++gSpeed.ulBaRxReq;") < act.index("if (!gBa.ba) return;")),
    ("Block-Ack work never waits: STA_REC_BA via gQ17NoWait, frames with gDmaNoYield",
     "gQ17NoWait = 1;" in drv and "if (queue == 17UL && gQ17NoWait) { ++gQ17NoWaitCount; return 0; }" in drv and
     "gDmaNoYield = 1;" in body(drv, "static int DmaStaSubmitMgmtNow(", "static void DmaBaService(")),
    ("Block Ack needs QoS; receive window 64 (1.0, 96-slot pool); declined status 37",
     "if (!gBa.qosNeg) gBa.ba = gBa.batx = 0;" in drv and "#define MT7922_BA_RX_WIN          64UL" in drv and
     "#define MT7922_BA_STATUS_DECLINED 37U" in drv and "accept = (gBa.ba && gBa.qosNeg" in svc),
    ("reorder: push, timeout (~100 ms), BAR, DELBA drain; reorder storage in the host area",
     "mtba_push(&gReorder[tid]" in drv and "#define MT7922_REO_TIMEOUT_TICKS  3UL" in drv and
     "static void DmaStaBar(" in drv and "DmaReoDrain(tid);" in svc and
     "#define MT7922_HOST_OFF_REORDER" in drv and "int mtba_advance(" in agg and "int mtba_drain(" in agg),
    ("STA_REC from the AP's Association Response: VHT TLV, WTBL_HT/VHT, PHY type VHT",
     "t = AddTlv(p, &pos, 0x0AU, 16U, p, 0);" in con and "(r->vht ? 0x20U : 0U)" in con and
     "t = AddTlv(p, &pos, 0x02U, 12U, whdr, wtbl + 2);   /* WTBL_HT */" in con and
     "(void)mt7922_connac_parse_peer_caps(hdr + 30, avail - 30UL, &gBa.ap);" in drv),
    ("40/80 MHz only from HT/VHT Operation, never with /BW20, RLM validated",
     "if (!gBa.bw20 && is5g) {" in drv and "int mt7922_connac_set_uni_bss_rlm_width(" in con and
     "mt7922_connac_set_uni_bss_rlm_width(payload, len, (MT7922_FW_U8)gBa.bw," in drv),
    ("TX A-MPDU only in an active session (TXWI_BA), own SN with SN_VALID",
     "if (gBa.txState == 2UL) gTxWiExtraNow |= MT7922_CONNAC_TXWI_BA;" in drv and
     "if ((flags & MT7922_CONNAC_TXWI_BA) != 0UL && hdrlen == 26UL && !multicast) w &= ~0x10000000UL;" in con),
    ("STA op SPEED with a fixed 256-byte result; FWLOAD prints it on held links",
     "#define MT7922_STA_OP_SPEED                    19UL" in ioh and
     "MT7922_SPEED_INFO_must_be_464_bytes" in ioh and "static void FetchSpeed(HFILE hfile)" in fwl and
     'FetchSpeed(hfile); PrintLinkCounters("uebergeben"); PrintSpeed("uebergeben");' in fwl),
    ("FWLOAD options /VHT /WMM /BA /BATX /BW20 /KOHAERENT /GANZRAHMEN /TURBO (opt-in)",
     all('OptionIs(a + 1, "%s")' % o in fwl for o in ("VHT", "WMM", "BA", "BATX", "BW20", "KOHAERENT", "GANZRAHMEN", "TURBO"))),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
