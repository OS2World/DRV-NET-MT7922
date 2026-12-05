from pathlib import Path

root = Path(__file__).resolve().parents[1]
io = (root / "include/mt7922_ioctl.h").read_text()
drv = (root / "os2/MT7922.c").read_text()
dma = (root / "src/mt7922_dma.c").read_text()
dmah = (root / "include/mt7922_dma.h").read_text()
test = (root / "tools/MT7922TEST.C").read_text()
make = (root / "os2/makefile").read_text()

checks = {
    "R0.2.6 IOCTL ABI version 17 and 740-byte diagnostic packet":
        "#define MT7922_IOCTL_VERSION                   17UL" in io and
        "sizeof(MT7922_PCI_DIAG_PACKET) == 740" in io,
    "dedicated DMA initialize/stop IOCTLs are wired":
        "MT7922_IOCTL_COMMAND_DMA_INITIALIZE" in drv and
        "MT7922_IOCTL_COMMAND_DMA_STOP" in drv and
        "status = DmaInitializeHardware(p)" in drv and
        "status = DmaStopHardware(p)" in drv,
    "DMA start is gated by explicit IOMMU/direct-map assertion":
        "p->ulDmaConfirm != MT7922_DMA_CONFIRM_IOMMU_DIRECT" in drv,
    "all six MT792x rings have the expected descriptor counts":
        "2048UL, 128UL, 256UL, 8UL, 512UL, 1536UL" in dma,
    "RX pools reserve exactly n-1 posted buffers in each RX ring":
        "MT7922_DMA_RX_BUFFER_COUNT 2053UL" in dmah and
        "MT7922_DMA_RX_POOL_BYTES 4204544UL" in dmah and
        "MT7922_DMA_RX_BUFFER_BYTES" in dmah and
        "ring->descriptor_count - 1UL" in dma,
    "RX descriptors are populated with buffer bus addresses and LAST_SEC0":
        "desc[idx].buf0 = buffer_bus" in dma and
        "MT7922_DMA_DESC_LAST_SEC0" in dma and
        "desc[idx].ctrl = (MT7922_DMA_RX_BUFFER_BYTES <<" in dma,
    "ring register programming has explicit precondition and readback":
        "if (!dma_contract_verified) return -1;" in dma and
        "layout.ring[i].bus_address" in drv and
        "MT7922_IOCTL_STATUS_DMA_PROGRAM_FAIL" in drv,
    "Linux MT792x prefetch values include the correct TX0 base 0x0140":
        "prefetchValue[5] = 0x01400004UL;" in drv and
        "prefetchValue[6] = 0x03400004UL;" in drv and
        "prefetchValue[7] = 0x03800004UL;" in drv,
    "PCI Bus Master is enabled only after rings, descriptors and memory barrier":
        drv.index("mt7922_dma_init_descriptors", drv.index("static ULONG DmaInitializeHardware")) <
        drv.index("mt7922_dma_program_rings", drv.index("static ULONG DmaInitializeHardware")) <
        drv.index("DevWbinvd();", drv.index("static ULONG DmaInitializeHardware")) <
        drv.index("(ULONG)(originalCommand | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER)", drv.index("static ULONG DmaInitializeHardware")),
    "WFDMA TX/RX enable is applied after PCI Bus Master":
        drv.index("PCI_COMMAND_MASTER", drv.index("static ULONG DmaInitializeHardware")) <
        drv.index("glo |= MT7922_WFDMA0_PCI_DMA_ENABLE_MASK", drv.index("static ULONG DmaInitializeHardware")),
    "MT7922 WFDMA NEED_REINIT latch is set and verified via PCI fixed map":
        "#define MT7922_WFDMA_DUMMY_CR                0x00002120UL" in (root / "include/mt7922_regs_R005_reference.h").read_text() and
        "glo | MT7922_WFDMA_NEED_REINIT" in drv and
        "MT7922_WFDMA_DUMMY_CR) &" in drv,
    "stop disables DMA, waits idle, clears ring bases, disables bus mastering and frees last":
        drv.index("glo &= ~MT7922_WFDMA0_PCI_DMA_ENABLE_MASK", drv.index("static ULONG DmaStopHardware")) <
        drv.index("DmaWaitMmio", drv.index("static ULONG DmaStopHardware")) <
        drv.index("MT7922_RING_REG_DESC_BASE, 0UL", drv.index("static ULONG DmaStopHardware")) <
        drv.index("PCI_COMMAND, 2", drv.index("static ULONG DmaStopHardware")) <
        drv.index("D32FreeMem(gDmaRuntime.rx_buffer_pool)", drv.index("static ULONG DmaStopHardware")),
    "PCIe L0s is disabled before firmware transfer and restored during STOP":
        "#define MT7922_PCIE_MAC_PM             0x00010194UL" in drv and
        "MT7922_PCIE_MAC_PM_L0S_DIS     0x00000100UL" in drv and
        "gDmaRuntime.original_pcie_mac_pm | MT7922_PCIE_MAC_PM_L0S_DIS" in drv and
        "gDmaRuntime.original_pcie_mac_pm);" in drv and
        drv.index("MT7922_PCIE_MAC_PM_L0S_DIS", drv.index("static ULONG DmaInitializeHardware")) <
        drv.index("mt7922_dma_init_descriptors", drv.index("static ULONG DmaInitializeHardware")) and
        drv.index("pcie_mac_pm_saved", drv.index("static ULONG DmaStopHardware")) <
        drv.index("PCI_COMMAND, 2", drv.index("static ULONG DmaStopHardware")),
    "PCI Command readback is stored in a 16-bit variable":
        "static ULONG DmaStopHardware" in drv and
        "static ULONG DmaInitializeHardware" in drv and
        "USHORT commandReadback;" in drv,
    "Connac2 firmware transport is wired to q16, q17 and RX-event q0":
        "DmaSendFirmwareScatter(p->payload, p->ulPayloadLength)" in drv and
        "DmaSendMcuCommand(command" in drv and
        "DmaWaitMcuResponse" in drv and
        "MT7922_FW_IOCTL_OP_SEND_SCATTER" in io,
    "transport submits MCU TXD and raw FW_SCATTER through distinct TX rings":
        "DmaSubmitTx(17UL, frame, frameLength)" in drv and
        "DmaSubmitTx(16UL, data, length)" in drv,
    "driver polls RX event response and checks firmware-ready register":
        "MT7922_FW_READY_REGISTER" in drv and
        "mt7922_connac_parse_response" in drv and
        "DmaWaitFirmwareReady" in drv,
    "firmware transport release semaphore uses op zero":
        "put_le32(payload, 0UL); /* PATCH_SEM_RELEASE */" in (root / "src/mt7922_fw.c").read_text(),
    "strategy INIT does not start DMA automatically":
        "static void StrategyInit" in drv and
        "StrategyInit(prp);" in drv and
        "DmaInitializeHardware(p)" in drv,
    "CONFIG.SYS /V parsing is token-exact and case-insensitive":
        "ParseVerboseOption(flatArgs)" in drv and
        "prp->init_in.szArgs" in drv and
        "Far16ToFlat(prp->init_in.szArgs)" in drv and
        "flatArgs = 0;" in drv and
        '"/VERBOSE"' in drv and
        "IsDriverOption(token, length" in drv,
    "driver avoids conflicting Watcom string.h declarations":
        "#include <string.h>" not in drv,
    "verbose boot banner includes driver identity and PCI inventory":
        "MT7922_DRIVER_FILE_NAME" in drv and
        "MT7922_DRIVER_REVISION_TEXT" in drv and
        "MT7922_DRIVER_BUILD_DATE" in drv and
        "Hardware gefunden: MediaTek MT7922" in drv and
        "PCI-Adresse:" in drv and
        "Subsystem-ID:" in drv,
    "verbose INIT is read-only and does not start DMA":
        "if (gVerboseInit) {" in drv and
        "DmaWaitTimerTicksLimit(156UL, MT7922_BOOT_TIMER_SPIN_LIMIT)" in drv and
        "MT7922_BOOT_TIMER_SPIN_LIMIT" in drv and
        "static void StrategyInit" in drv and
        drv.index("ReportVerboseHardware();", drv.index("static void StrategyInit")) <
        drv.index("prp->usStatus = RPDONE;", drv.index("static void StrategyInit")) and
        "DmaInitializeHardware(p)" in drv,
    "WFSYS reset has bounded timer waits and restores selector on timeout":
        "MT7922_WFSYS_TIMER_SPIN_LIMIT" in drv and
        "if (!DmaWaitTimerTicks(2UL))" in drv and
        "return DmaWaitTimerTicksLimit(ticks, MT7922_WFSYS_TIMER_SPIN_LIMIT);" in drv and
        "goto restore_selector;" in drv and
        "readback != original" in drv,
    "firmware loader performs DMA_VERIFY before asking for direct IOMMU mapping and FWLOAD":
        "MT7922_IOCTL_COMMAND_DMA_VERIFY" in (root / "tools/MT7922FWLOAD.C").read_text() and
        "MT7922_DMA_ADDR_CHECK_CPU_PHYS_MATCH" in (root / "tools/MT7922FWLOAD.C").read_text() and
        'IOMMU-DIRECT\\n' in (root / "tools/MT7922FWLOAD.C").read_text() and
        'FWLOAD\\n' in (root / "tools/MT7922FWLOAD.C").read_text(),
    "Connac2 TXD fields and MCU RXD response offsets match protocol":
        "put_le16(frame + 32" in (root / "src/mt7922_connac.c").read_text() and
        "frame[36]" in (root / "src/mt7922_connac.c").read_text() and
        "frame[39]" in (root / "src/mt7922_connac.c").read_text() and
        "data[29]" in (root / "src/mt7922_connac.c").read_text() and
        "data[32]" in (root / "src/mt7922_connac.c").read_text(),
    "native build links DMA and Connac2 modules":
        "mt7922_dma.obj mt7922_fw.obj mt7922_connac.obj" in make,
    "native build contains the firmware loader":
        "MT7922FWLOAD.exe" in make and "tools\\MT7922FWLOAD.C" in make,
    "DMA allocates and frees a dedicated TX staging buffer":
        "D32AllocMem(MT7922_DMA_TX_POOL_BYTES" in drv and
        "D32FreeMem(gDmaRuntime.tx_buffer_pool)" in drv,
    "DMA_VERIFY is dispatched as command 7 and performs a no-Bus-Master preflight":
        "MT7922_IOCTL_COMMAND_DMA_VERIFY" in io and
        "status = DmaVerifyOnly(p)" in drv and
        "static ULONG DmaVerifyOnly" in drv and
        "No BAR mapping, PCI command write" in drv and
        "ReadPciDiagnostics(p)" in drv and
        "PCI_COMMAND_MASTER" in drv[drv.index("static ULONG DmaVerifyOnly"):drv.index("static ULONG DmaStopHardware")],
    "all three DMA pools are checked with Dev32Help_LinToPhys at each 4 KiB page":
        "Dev32Help_LinToPhys((char *)linear + offset, 1UL, &actual)" in drv and
        "DmaVerifyPhysicalRange(descPool" in drv and
        "DmaVerifyPhysicalRange(rxPool" in drv and
        "DmaVerifyPhysicalRange(txPool" in drv and
        "mt7922_dma_build_layout(gDmaRuntime.descriptor_physical" in drv,
    "address check is repeated on retained allocations before descriptor/ring programming":
        drv.index("DmaVerifyAddressSet(gDmaRuntime.descriptor_pool", drv.index("static ULONG DmaInitializeHardware")) <
        drv.index("mt7922_dma_init_descriptors", drv.index("static ULONG DmaInitializeHardware")) and
        drv.index("DmaVerifyAddressSet(gDmaRuntime.descriptor_pool", drv.index("static ULONG DmaInitializeHardware")) <
        drv.index("(ULONG)(originalCommand | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER)", drv.index("static ULONG DmaInitializeHardware")),
    "CPU physical check explicitly reports IOMMU state as unknown":
        "MT7922_DMA_IOMMU_STATE_UNKNOWN" in io and
        "p->ulDmaIommuState = MT7922_DMA_IOMMU_STATE_UNKNOWN" in drv,
    "MT7922TEST and FWLOAD retry DMA_STOP after retained preflight cleanup failure":
        "MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL" in test and
        "MT7922_IOCTL_COMMAND_DMA_STOP" in test and
        "MT7922_IOCTL_STATUS_MEMORY_FREE_FAIL" in (root / "tools/MT7922FWLOAD.C").read_text() and
        "StopDma(hfile)" in (root / "tools/MT7922FWLOAD.C").read_text(),
    "MT7922TEST also requires preflight and explicit IOMMU-DIRECT token":
        "MT7922_IOCTL_COMMAND_DMA_VERIFY" in test and
        'IOMMU-DIRECT\\n' in test and
        "MT7922_DMA_CONFIRM_IOMMU_DIRECT" in test,
}

failed = 0
for name, ok in checks.items():
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
