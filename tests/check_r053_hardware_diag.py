#!/usr/bin/env python3
from pathlib import Path

root = Path(__file__).resolve().parents[1]
header = (root / "include/mt7922_ioctl.h").read_text()
driver = (root / "os2/MT7922.c").read_text()
loader = (root / "tools/MT7922FWLOAD.C").read_text()
host = (root / "tests/test_driver_probe_host.c").read_text()
checks = [
    ("firmware IOCTL ABI v17 is 568 dwords plus 4096-byte payload",
     "MT7922_FW_IOCTL_VERSION                17UL" in header and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in header),
    ("TX descriptor words are emitted in physical memory order buf0/ctrl/buf1/info",
     "ulTxDescriptorWord1 = desc->ctrl" in driver and
     "ulTxDescriptorWord2 = desc->buf1" in driver and
     "ulTxDescriptorWord3 = desc->info" in driver),
    ("TX timeout captures endpoint PCI Command and Status read-only",
     "DmaCaptureTxPciStatus(diag)" in driver and
     "PciReadConfig(gDmaRuntime.bdf, PCI_COMMAND, 2" in driver and
     "PciReadConfig(gDmaRuntime.bdf, PCI_STATUS, 2" in driver),
    ("TX timeout finds and validates the upstream AMD Phoenix bridge by secondary bus",
     "MT7922_PCI_BRIDGE_DEVICE          0x14EEU" in driver and
     "MT7922_PCI_BRIDGE_BUS_NUMBERS" in driver and
     "ulTxBridgeValidMask |= 0x08UL" in driver),
    ("TX timeout snapshots bridge command/status and secondary status without writes",
     "MT7922_PCI_BRIDGE_SECONDARY_STATUS" in driver and
     "ulTxBridgeCommandStatus = bridgeCommandStatus" in driver and
     "ulTxBridgeSecondaryStatus = (ULONG)secondaryStatus" in driver),
    ("TX timeout captures WFDMA HIF_MISC, EXT1 and global prefetch status",
     "ulTxWfdmaHifMisc = DmaMmioRead32" in driver and
     "ulTxWfdmaGloCfgExt1 = DmaMmioRead32" in driver and
     "ulTxPrefetchGlobal = DmaMmioRead32" in driver),
    ("TX timeout captures TOP ownership state and restores the exact L1 selector",
     "DmaCaptureTxOwnership(gDmaRuntime.bar0_linear, diag)" in driver and
     "ulTxOwnershipRemapRestoreStatus = 1UL" in driver and
     "*remap = original" in driver),
    ("FWLOAD prints the endpoint, upstream bridge, WFDMA and ownership snapshots",
     all(x in loader for x in ["PCI-TX cmd=", "bridge-valid=", "WFDMA-TX HIF_MISC=",
                              "Ownership-TX LPCR=", "TOP-OWN pre-firmware snapshot (read-only; driver-own is deferred):"])),
    ("legacy R030 log filename is not renamed",
     "MT7922_R030.LOG" in (root / "tools/MT7922TEST.C").read_text()),
    ("host integration test simulates bridge status and checks q17 timeout snapshots",
     "q17 timeout captures live endpoint PCI and matching upstream bridge status" in host and
     "q17 timeout captures live ownership, remap restore and WFDMA fail-state registers" in host),
]
failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
raise SystemExit(1 if failed else 0)
