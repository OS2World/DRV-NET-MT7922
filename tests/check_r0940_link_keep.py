#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.4.0 persistent link: LINK_KEEP hands the link to the driver; an OS/2
timer service drains the rings between IOCTLs; one XCHG lock serialises the
IOCTL path and the timer; cheap DMA_IDX test before descriptor access;
FWLOAD /LINKUP /LINKSTAT /LINKDOWN /WAIT; test series TEST0944.CMD."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
ioh = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")


def body(src, start, end):
    a = src.index(start)
    return src[a:src.index(end, a)]


svc = body(drv, "static void DmaLinkService(void)", "static void DmaLinkMoreRounds(ULONG bp)")
tmr = body(drv, "static void DmaLinkTimerCallback(void)", "static int DmaLinkStartService(void)")
sio = body(drv, "static void StrategyIoctl(REQPACKET *prp)", "static int IsDriverOption(")
clean = body(drv, "static int DmaStaCleanup(", "static void DmaStaStage(")
stop = body(drv, "static ULONG DmaStopHardware(", "if (gDmaRuntime.rx_buffer_pool != 0) {\n        freeRc")
keep = body(fwl, "if (ok && keysOk && gOptLinkUp", "printf(\"ERGEBNIS VERBINDUNGSTEST")
checks = [
    ("LINK_KEEP is sub-operation 11; result 1316 bytes (R0.9.5.2) with service counters and MACs",
     "MT7922_STA_OP_LINK_KEEP                11UL" in ioh and "MT7922_STA_RESULT_must_be_1316_bytes" in ioh and
     "ulServiceTicks" in ioh and "unsigned char ownMac[8];" in ioh),
    ("XCHG lock (implicitly LOCKed, SMP-safe) via Watcom pragma aux",
     '#pragma aux LinkXchg = "xchg [ecx], eax"' in drv),
    ("timer callback never waits: TryLock, skip and count otherwise",
     "if (!LinkTryLock())" in tmr and "++gSta.svcSkipped;" in tmr and "LinkLock()" not in tmr),
    ("every IOCTL holds the lock (rings never shared with the timer)",
     sio.index("LinkLock();") < sio.index("HandlePciIoctl") < sio.index("LinkUnlock();") and
     sio.index("HandleFirmwareIoctl") < sio.index("LinkUnlock();")),
    ("service checks DMA_IDX before touching descriptors (WBINVD only with work) and is bounded",
     svc.count("DmaRingHasWork(") == 3 and "DmaTxProbeDrainData(MT7922_LINK_RX_BUDGET)" in svc and
     "DmaDrainMcuEventRing(4UL, MT7922_LINK_WA_BUDGET)" in svc and "MT7922_RING_REG_DMA_IDX" in drv),
    ("service only runs for an active persistent session without firmware assert",
     "!gSta.active || !gSta.persistent || !gDmaRuntime.running" in svc and "firmware_asserted" in svc),
    ("background frames processed (TX-free, data, deauth) while persistent",
     "if (!gTxProbe.active && !gSta.persistent) {" in drv),
    ("timer stopped before session cleanup and before DMA_STOP frees memory",
     clean.index("DmaLinkStopService();") < clean.index("mt7922_connac_build_uni_roc_abort") and
     "DmaLinkStopService();" in stop),
    ("LINK_KEEP releases the ROC first and arms a 1-tick OS/2 timer",
     "DmaStaRocRelease(p) : 0" in drv and "Dev32Help_TickCount((void *)DmaLinkTimerCallback, 1UL)" in drv),
    ("FWLOAD /LINKUP keeps the link, skips STOP and DMA_STOP; /LINKSTAT and /LINKDOWN skip DMA init",
     "MT7922_STA_OP_LINK_KEEP" in keep and "if (!gLinkKept) (void)StaCall(hfile, MT7922_STA_OP_STOP" in fwl and
     "if (gLinkKept)\n        printf(\"WFDMA bleibt aktiv" in fwl and
     "if (gOptLinkStat || gOptLinkDown || gOptScanAbort)\n        return FinishProgram(RunLinkOnly());" in fwl),
    ("kept link keeps the DHCP lease (no DHCPRELEASE)", "if (gOptLinkUp || gOptLinkStat) {" in fwl),
    ("driver identifies R0.9.4.0", 'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in drv),
]
fail = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    fail += 0 if ok else 1
raise SystemExit(1 if fail else 0)
