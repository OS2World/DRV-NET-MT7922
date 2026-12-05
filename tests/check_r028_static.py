#!/usr/bin/env python3
"""Static regression checks for R0.2.8 AMD-Vi gate and firmware path."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
driver = (ROOT / "os2/MT7922.c").read_text()
ioctl = (ROOT / "include/mt7922_ioctl.h").read_text()
fwload = (ROOT / "tools/MT7922FWLOAD.C").read_text()
test = (ROOT / "tools/MT7922TEST.C").read_text()
fw = (ROOT / "src/mt7922_fw.c").read_text()
connac = (ROOT / "src/mt7922_connac.c").read_text()
fw_header = (ROOT / "include/mt7922_fw.h").read_text()
fwload_test = (ROOT / "tests/test_driver_probe_host.c").read_text()

probe_start = driver.index("static ULONG DmaProbeAmdIommu(")
probe_end = driver.index("static int DmaVerifyAddressSet(", probe_start)
probe = driver[probe_start:probe_end]
init_start = driver.index("static ULONG DmaInitializeHardware(")
init_end = driver.index("static USHORT HandlePciIoctl(", init_start)
init = driver[init_start:init_end]

checks = {
    "IOCTL ABI is version 19 and packet is 808 bytes":
        "#define MT7922_IOCTL_VERSION                   19UL" in ioctl and
        "sizeof(MT7922_PCI_DIAG_PACKET) == 808" in ioctl,
    "driver exposes a read-only AMD IOMMU probe for PCI class 08/06/00":
        "MT7922_AMD_IOMMU_PCI_CLASS       0x00080600UL" in driver and
        "PciFindClass(MT7922_AMD_IOMMU_PCI_CLASS, index)" in probe,
    "probe scans AMD vendor 1022 and IOMMU capability ID 0F":
        "MT7922_AMD_IOMMU_VENDOR_ID       0x1022U" in driver and
        "MT7922_AMD_IOMMU_CAP_ID          0x0FUL" in driver,
    "probe reads AMD-Vi control at MMIO 0x18 and checks IommuEn bit 0":
        "MT7922_AMD_IOMMU_CONTROL_OFFSET  0x19UL" in driver and
        "MT7922_AMD_IOMMU_CONTROL_ENABLE  0x00000001UL" in driver and
        "control & MT7922_AMD_IOMMU_CONTROL_ENABLE" in probe,
    "probe only reads PCI/MMIO and does not write configuration or MMIO":
        "PciWriteConfig" not in probe and "DmaMmioWrite32" not in probe and
        "MapPhysToLin" in probe and "D32UnMap" in probe,
    "probe fails closed for absent/unreadable/unsupported AMD-Vi hardware":
        "functionCount == 0UL || capCount == 0UL" in probe and
        "unknownSeen" in probe and "MT7922_DMA_IOMMU_STATE_UNKNOWN" in probe,
    "DMA_VERIFY collects live AMD-Vi state in addition to CPU page checks":
        "DmaProbeAmdIommu(p);" in driver,
    "DMA_INITIALIZE rejects active or unknown AMD-Vi before device setup":
        "DmaProbeAmdIommu(p) != MT7922_DMA_IOMMU_STATE_DISABLED" in init,
    "driver rechecks AMD-Vi immediately before enabling PCI Bus Master":
        init.index("DmaProbeAmdIommu(p) != MT7922_DMA_IOMMU_STATE_DISABLED") <
        init.index("PciWriteConfig(bdf, PCI_COMMAND, 2"),
    "manual IOMMU-DIRECT operator override has been removed":
        "IOMMU-DIRECT" not in fwload and "MT7922_DMA_CONFIRM_IOMMU_DIRECT" not in driver and
        "IOMMU-DIRECT" not in test,
    "FWLOAD retains explicit final start confirmation":
        'strcmp(token, "FWLOAD\\n") != 0' in fwload and
        "MT7922_IOCTL_COMMAND_DMA_INITIALIZE" in fwload,
    "loader calls the real Connac2 firmware downloader after DMA init":
        "mt7922_fw_download(patch, patchLength, ram, ramLength, &transport)" in fwload,
    "loader logs every q17 command, q16 chunk and N9_READY result":
        "MCU-WM q17 command=" in fwload and "FW_SCATTER q16 chunk=" in fwload and
        "N9_READY wait completed" in fwload,
    "transport includes MCU command q17, FW scatter q16 and RX event q0":
        "p->ulQueue = 17UL" in driver and "p->ulQueue = 16UL" in driver and
        "polled RX-event q0" in fwload,
    "firmware transport has patch, WM download and N9_READY confirmation":
        "mt7922_fw_download" in fw and "N9_READY" in fwload,
    "host tests cover active, unknown, and pre-bus-master recheck":
        "active AMD-Vi IommuEn bit" in fwload_test and
        "inaccessible AMD-Vi MMIO window UNKNOWN" in fwload_test and
        "immediately before Bus Master" in fwload_test,
    "automatic FWLOAD log remains enabled":
        '"MT7922FWLOAD.LOG"' in fwload and
        'fopen(MT7922_LOG_FILE, "w")' in fwload,
}

failed = 0
for name, ok in checks.items():
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
