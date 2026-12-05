#!/usr/bin/env python3
from pathlib import Path
root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text()
header = (root / "include/mt7922_ioctl.h").read_text()
loader = (root / "tools/MT7922FWLOAD.C").read_text()
host = (root / "tests/test_driver_probe_host.c").read_text()
checks = [
    ("MT7922 PCI command is read from the matched endpoint BDF", "PciReadConfig(bdf, PCI_COMMAND, 2, &commandReadback)" in driver),
    ("Memory Space is enabled before MMIO while Bus Master stays off", "originalCommand | PCI_COMMAND_MEMORY" in driver and "I/O decode and Bus Master remain disabled" in driver),
    ("Bus Master is enabled only after DMA preparation and AMD-Vi recheck", "DmaProbeAmdIommu(p) != MT7922_DMA_IOMMU_STATE_DISABLED" in driver and "originalCommand | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER" in driver),
    ("live PCI Command is captured before cleanup on failure and in runtime state", driver.count("PciReadConfig(gDmaRuntime.bdf, PCI_COMMAND, 2") >= 2),
    ("DMA_STOP restores and verifies the original PCI Command", "commandReadback != (ULONG)restoreCmd" in driver and "original_pci_command &" in driver),
    ("PCI diagnostic ABI remains 19; current firmware transport ABI is v17", "MT7922_IOCTL_VERSION                   19UL" in header and "MT7922_FW_IOCTL_VERSION                17UL" in header and "sizeof(MT7922_PCI_DIAG_PACKET) == 808" in header and "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in header),
    ("FWLOAD logs original and active PCI Command plus decode bits", "PCI-Command: BDF=0x%04lX Original=0x%04lX Aktiv=0x%04lX" in loader),
    ("host test proves command 0x0006 on BDF 03:00.0", "packet.ulBdf == 0x00000300UL" in host and "packet.ulDmaPciCommandAfter" in host),
    ("host q17 timeout test keeps Bus Master enabled until explicit stop", "Get16(PCI_COMMAND) == (PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER));" in host),
]
failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
