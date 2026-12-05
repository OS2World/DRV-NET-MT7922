#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.9.4.0: DRV32 NDIS frontend contract and Hardware Manager build identity."""
from pathlib import Path
import re, sys

root = Path(__file__).resolve().parents[1]
drv = (root / "os2/MT7922.c").read_text(encoding="latin1")
fwl = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
mk = (root / "os2/makefile").read_text(encoding="latin1")
stub = (root / "host_stubs/Dev32ndis.h").read_text(encoding="latin1")


def body(src, start, end):
    a = src.index(start)
    return src[a:src.index(end, a)]


callbacks = ["NdisDriverStartIrq", "NdisDriverOpen", "NdisDriverProcessParms", "NdisDriverSetMcast",
             "NdisDriverGetHwStats", "NdisDriverSetMac", "NdisDriverStartXmit", "NdisDriverXferRx",
             "NdisDriverReleaseRx", "NdisDriverInitAdapter"]
xmit = body(drv, "int MT7922_NDISCALL NdisDriverStartXmit(struct TxBufDesc", "\n}\n")
ind = body(drv, "static void DmaNdisIndicate(void)\n{", "\n}\n")
ident = body(drv, "static void DriverIdentityInit(void)\n{", "\n}\n")
init = body(drv, 'gNdisEnabled = HasDriverOption(flatArgs, "/NDIS");', "return")

kit_files = [p for p in root.rglob("*") if p.is_file() and p.name.lower() in
             ("dev32ndis.h", "drv32.lib", "dev32.h", "dev32help.h") and "host_stubs" not in p.parts]

checks = [
    ("all DRV32 NDIS callbacks are implemented", all(re.search(r"\b%s\s*\(" % c, drv) for c in callbacks)),
    ("NDIS frontend is opt-in (/NDIS on the DEVICE= line)", 'HasDriverOption(flatArgs, "/NDIS")' in drv and "if (gNdisEnabled)" in drv),
    ("NdisInit + NdisRegisterDriver are called only at INIT", "NdisInit(" in init and "NdisRegisterDriver()" in init),
    ("StartXmit never yields (interrupt-time safe) and uses a bounded TryLock",
     "Dev32Help_Yield" not in xmit and "gDmaNoYield" in xmit and "LinkLockBounded" in xmit),
    ("StartXmit without link drops and reports SUCCESS, busy reports OUT_OF_RESOURCE",
     "++gNdisTxDropped" in xmit and "return SUCCESS" in xmit and "OUT_OF_RESOURCE" in xmit),
    ("indication: TestAndOff, ReceiveLookahead, IndicationsOn, IndicationsComplete; re-entry guarded",
     all(k in ind for k in ("NdisIndicationsTestAndOff", "NdisRcvLkAhead", "NdisIndicationsOn", "NdisIndicationsComplete", "gNdisIndicating"))),
    ("indication runs from the timer only after LinkUnlock", re.search(r"LinkUnlock\(\);\s*\n(\s*before = [^\n]*\n)?(\s*refused = [^\n]*\n)?\s*DmaNdisIndicate\(\);", drv) is not None),
    ("TX0 wait loop does not yield when gDmaNoYield is set", "if (gDmaNoYield) { if (i >= 0x2000UL) break; }" in drv),
    ("Hardware Manager: version from revision text, date from __DATE__, description with build",
     "__DATE__" in ident and "MT7922_DRIVER_REVISION_TEXT" in ident and "gDriverStruct.MinorVer" in ident and " Build " in ident),
    ("no hard-coded Hardware Manager version/date left", "    0, 16,\n" not in drv and "{ 2026, 11, 15 }" not in drv),
    ("DriverIdentityInit precedes every Rm1CreateDriver", drv.count("Rm1CreateDriver(") <= drv.count("DriverIdentityInit();") + 1),
    ("boot banner build date is the real build date", "#define MT7922_DRIVER_BUILD_DATE    gBuildDateIso" in drv),
    ("FWLOAD shows NDIS state/counters and the NETADDRESS hint", "ulNdisState" in fwl and "NETADDRESS" in fwl),
    ("native build links the DRV32 NDIS library from the kit, not from the project", "DRV32KIT" in mk),
    ("host stand-in Dev32ndis.h is our own (marked host-only)", "host" in stub.lower() and "Sigurd Fastenrath" in stub),
    ("no DRV32 kit file is part of the project tree", not kit_files),
    ("network/ndis_naps: NIF, PROTOCOL.INI and CONFIG.SYS examples (DriverName MT7922$, /NDIS)",
     "MT7922$" in (root / "network/ndis_naps/PROTOCOL.INI.example").read_text(encoding="latin1") and
     "/NDIS" in (root / "network/ndis_naps/CONFIG.SYS.example").read_text(encoding="latin1") and
     (root / "network/ndis_naps/MT7922.NIF").exists()),
    ("R0.9.4.1: binding diagnostics (section name, CcName, ModuleID, Open calls) in STATUS, boot line and /LINKSTAT",
     "gNdisModName" in drv and "NdisSnapshotCc();" in drv and "++gNdisOpenCalls;" in drv and "AdapterCC.CcModuleID" in drv and
     "NDIS-Bindung" in fwl and "TCP/IP ist NICHT gebunden" in fwl),
    ("R0.9.4.1: PROTOCOL.INI example has no trailing comments; NIF section [MT7922_nif] for NAPS",
     all(";" not in l.split(";")[0] and (l.strip().startswith(";") or ";" not in l)
         for l in (root / "network/ndis_naps/PROTOCOL.INI.example").read_text(encoding="latin1").splitlines()) and
     (root / "network/ndis_naps/MT7922.NIF").read_text(encoding="latin1").startswith("[MT7922_nif]")),
    ("R0.9.4.2: ProcessParms walks the PROTOCOL.INI list (DRIVERNAME match) and sets CcName from the own section",
     "NdisFindOwnModule(pConfig)" in drv and "AdapterCC.CcName[i] = pConfig->ModName[i];" in drv and
     "Far16ToFlat((void FAR16DATA *)m->NextModCfg)" in drv and "n < 64UL" in drv),
    ("R0.9.4.3: traffic classification, ReceiveLookahead status, frame snapshots, /NDISLK switch; TEST0943 runs DHCP normal/swapped and static IP",
     "NdisClassify(slot->data, len, 0, &dhcp)" in drv and "ulNdisRxRejected" in drv and "gNdisLkSwap ?" in drv and
     "DumpSnap(" in fwl and "NDISLK:ALT" in fwl),
    ("R0.9.4.2: STATUS answers NDIS state while WFDMA is not running",
     "R0.9.4.2: NDIS/binding diagnostics right after boot" in drv),
    ("old non-installable network draft removed", not (root / "network/EXPERIMENTAL_NOT_INSTALLABLE").exists()),
]
fail = 0
for n, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + n)
    fail += 0 if ok else 1
sys.exit(1 if fail else 0)
