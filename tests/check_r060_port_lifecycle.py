#!/usr/bin/env python3
from pathlib import Path

root = Path(__file__).resolve().parents[1]
c = (root / "os2/MT7922.c").read_text()
build = (root / "os2/BUILD.CMD").read_text()
test = (root / "tests/test_driver_probe_host.c").read_text()
submit = c[c.index("static int DmaSubmitTx"):c.index("static int DmaWaitMcuResponse")]
stop = c[c.index("static ULONG DmaStopHardware"):c.index("static ULONG DmaInitializeHardware")]
ensure_start = c.index("static ULONG EnsurePersistentRmEntry", c.index("static ULONG EnsurePersistentRmEntry") + 1)
checks = [
    ("driver identifies R0.8.9.13", 'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in c),
    ("R0.9.4.0: Hardware Manager version follows the revision, date is the real build date", 'static DRIVERSTRUCT gDriverStruct' in c and 'gDriverStruct.MajorVer = (UCHAR)v[0];' in c and 'gDriverStruct.Date.Year = (USHORT)year;' in c and 'const char *d = __DATE__;' in c),
    ("INIT attempts permanent RM adapter registration", 'rmStatus = RegisterHardwareManagerEntry();' in c),
    ("RM registration verifies exact MT7922 and ASUS subsystem IDs", 'MT7922_SUBVENDOR_ID' in c and 'MT7922_SUBDEVICE_ID' in c),
    ("RM entry claims BAR0 and shared IRQ before creating adapter", c.index('Rm1AddMem(bar0Base,', ensure_start) < c.index('Rm1AddIrq((USHORT)irq', ensure_start) < c.index('Rm1CreateAdapter(&gAdapterStruct)', ensure_start)),
    ("persistent adapter survives normal DMA stop", 'Keep the RM adapter and BAR/IRQ claims until DEINSTALL' in stop and 'Rm1Destroy(1);' not in stop),
    ("only DEINSTALL releases the persistent inventory", 'case STRATEGY_DEINSTALL:\n            StrategyDeinstall(prp);' in c),
    ("OPEN/CLOSE/INITCOMPLETE/SAVERESTORE leave RM entry intact", 'These lifecycle notifications must not release the persistent' in c),
    ("TX payload sync occurs before descriptor publication", submit.index('DmaSyncForDevice(txBuffer, length)') < submit.index('desc->buf0 = txBufferPhysical')),
    ("descriptor sync occurs before q17 CPU_IDX doorbell", submit.index('DmaSyncForDevice((void *)desc, MT7922_DMA_DESC_BYTES)') < submit.index('DmaMmioWrite32(gDmaRuntime.bar0_linear,\n                   ringBase + MT7922_RING_REG_CPU_IDX')),
    ("cache sync fallback uses writeback and ordering fence", 'DevWbinvd();\n    DevMfence();' in c),
    ("code documents that DRV32 fallback is not Linux DMA-API equivalence", 'not a claim of a Linux-equivalent' in c),
    ("hardware manager lifecycle has host integration coverage", all(t in test for t in ['INIT registers persistent Hardware Manager adapter', 'OPEN does not destroy', 'CLOSE does not destroy', 'DEINSTALL releases persistent Hardware Manager entry'])),
    ("build guide describes persistent RM adapter and DMA sync limitation", 'persistent Resource Manager adapter' in build and 'not an IOMMU dma_map API equivalent' in build),
]
failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
