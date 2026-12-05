#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""1.0 Test 7: (1) the group key worker started by /LINKUP inherits no open files (Test 5 kept the
redirected output file open: FIND/TYPE on it gave SYS0032, the next FWLOAD could not recreate its log);
(2) its idle poll (operation 15) runs without the link lock, so it cannot make the interrupt skip its
service during heavy receive."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")

def body(text, start, end):
    a = text.index(start)
    return text[a:text.index(end, a + len(start))]

start = body(fwl, "static void StartRekeyDaemon(void)\n{", "/* R0.9.4.0: /LINKSTAT and /LINKDOWN")
daemon = body(fwl, "static int RunRekeyDaemon(void)", "/* 1.0 Test 5: start")
ioctl = body(drv, "static void StrategyIoctl(REQPACKET *prp)", "static int IsDriverOption(")
fast = body(ioctl, "idle poll of the group key worker", "DRV32 strategy thunk")
lock_at = ioctl.index("    LinkLock();")
fast_at = ioctl.index("idle poll of the group key worker")
checks = [
    ("handles 0..63 are made non-inheritable around DosExecPgm and restored afterwards",
     "DosQueryFHState" in start and "DosSetFHState" in start and "h < 64UL" in start and
     start.index("DosSetFHState") < start.index("DosExecPgm") < start.rindex("DosSetFHState")),
    ("the worker prints nothing (it has no standard handles)", "printf" not in daemon),
    ("idle poll of operation 15 is answered before the link lock",
     fast_at < lock_at and "MT7922_FW_IOCTL_OP_WORK" in fast and "LinkLock" not in fast),
    ("fast path only when nothing is queued: no EAPOL frame, running, persistent",
     "gSta.eapolCount == 0UL" in fast and
     "gDmaRuntime.running" in fast and "gSta.persistent" in fast),
    ("fast path checks magic, version and packet size, sets clock, result 0 and status OK",
     "q->ulMagic == MT7922_FW_IOCTL_MAGIC" in fast and "q->ulVersion == MT7922_FW_IOCTL_VERSION" in fast and
     "sizeof(MT7922_FW_IOCTL_PACKET)" in fast and
     "q->ulResult = 0UL" in fast and "MT7922_FW_IOCTL_STATUS_OK" in fast),
    ("real work still takes the lock: group key reply, jobs and the end of the worker stay in RekeyWorkOp",
     "if (RekeyStep()) p->ulResult = 3UL;" in drv and "worker ends (after /LINKDOWN)" in drv),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + "1.0 Test 7: " + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
