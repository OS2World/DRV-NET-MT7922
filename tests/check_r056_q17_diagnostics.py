from pathlib import Path
root = Path(__file__).resolve().parents[1]
h = (root / "include/mt7922_ioctl.h").read_text()
c = (root / "os2/MT7922.c").read_text()
a = (root / "tools/MT7922FWLOAD.C").read_text()
required = [
 "ulTxRingCpuIndexBefore", "ulTxRingDmaIndexBefore", "ulTxRingExtControlBefore",
 "ulTxPrefetchCfg0", "ulTxPrefetchCfg1", "ulTxPrefetchCfg2", "ulTxPrefetchCfg3",
 "ulTxWfdmaIntRxPri", "ulTxWfdmaIntTxPri", "ulTxHostIntEnable",
 "ulTxPauseRxqTh10", "ulTxPauseRxqTh32", "ulTxPauseRxqTh54", "ulTxPauseRxqTh76",
 "ulTxRxEventCpuIndex", "ulTxRxEventDmaIndex", "ulTxRxEventDescControl",
 "ulTxDescriptorDmaDone", "ulTxPcieLinkControl", "ulTxPcieLinkStatus",
 "ulTxSnapshotValidMask"
]
for name in required:
    assert name in h, "missing ABI field " + name
    assert name in c, "missing driver use " + name
    assert name in a, "missing diagnostic output " + name
assert "MT7922_FW_IOCTL_VERSION                17UL" in h
assert "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in h
assert "DmaCaptureTxPcieStatus(diag)" in c
for token in ["Q17-SAMPLE[%u]", "RING-REG[%02u]", "RING-EXT[%02u]",
              "RX-MCU-WA-DESC[%u]", "FRAME-DW[%02u]", "PCI-TX-BEFORE:"]:
    assert token in a, "missing complete q17 diagnostic print " + token
assert "ulTxDmaIndexSamples[i]" in c
assert "ulTxAllRingRegisters[i]" in c
assert "ulTxAllRingExtRegisters[i]" in c

# Guard the Linux mt7921_dma_init() -> mt7921_dma_enable() phase ordering:
# queues/rings and queue-head sync must precede the prefetch/DTX/GLO setup.
dma_core = (root / "src/mt7922_dma.c").read_text()
assert "queue_order[MT7922_DMA_RING_COUNT] = {\n        0UL, 2UL, 1UL, 3UL, 4UL, 5UL" in dma_core
assert "write32(context, MT7922_TX_RING0_EXT_CTRL, 0x00000004UL)" in dma_core
init = c.index("static ULONG DmaInitializeHardware")
ring_program = c.index("if (mt7922_dma_program_rings(", init)
tx_queue_sync = c.index("mt7922_mt76_txq_init(&gDmaRuntime.tx_mcu_queue", ring_program)
tx_fwdl_sync = c.index("mt7922_mt76_txq_init(&gDmaRuntime.tx_fwdl_queue", tx_queue_sync)
prefetch = c.index("prefetchOffset[0] = MT7922_RX_RING0_EXT_CTRL", tx_fwdl_sync)
dtx_reset = c.index("MT7922_DMA_STAGE_DTX_POINTER_RESET", prefetch)
glo_format = c.index("MT7922_DMA_STAGE_GLO_CFG_FORMAT", dtx_reset)
bus_master = c.index("PCI_COMMAND_MASTER", glo_format)
wfdma_enable = c.index("glo |= MT7922_WFDMA0_PCI_DMA_ENABLE_MASK", bus_master)
assert ring_program < tx_queue_sync < tx_fwdl_sync < prefetch < dtx_reset < glo_format < bus_master < wfdma_enable
assert "actual = DmaMmioRead32(gDmaRuntime.bar0_linear, prefetchOffset[i])" in c
assert "if (actual != prefetchValue[i])" in c

print("R0.5.6 q17 diagnostics: PASS (current ABI v17, q17 samples, all ring registers, RX descriptors and frame dump)")
