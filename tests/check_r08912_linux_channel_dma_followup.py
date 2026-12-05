#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.8.9.13 Linux MAC channel follow-up and per-descriptor TX buffer audit."""
from pathlib import Path
root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")
loader = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
dma = (root / "include/mt7922_dma.h").read_text()
fn = driver[driver.index("static int DmaSubmitTx("):driver.index("static int DmaRecycleRxRing")]
probe = driver[driver.index("static int DmaRunRxProbe("):driver.index("#ifdef MT7922_HOST_TEST", driver.index("static int DmaRunRxProbe("))]
follow = driver[driver.index("static int DmaLinuxMacChannelFollowup(", driver.index("static int DmaWriteL1RegisterDiag")):driver.index("static void DmaMacInitResetTestDiag")]
checks = [
    ("driver, loader and build identify R0.8.9.13",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in driver and
     "MT7922 Firmware Loader 1.2 GA" in loader and
     "1.2 GA" in (root / "os2/BUILD.CMD").read_text(encoding="latin1")),
    ("TX pool reserves one 4-KiB DMA buffer for every q16/q17 descriptor",
     "MT7922_DMA_TX_Q16_DESC_COUNT 128UL" in dma and
     "MT7922_DMA_TX_Q17_DESC_COUNT 256UL" in dma and
     "MT7922_DMA_TX_POOL_BYTES" in dma),
    ("q16 and q17 descriptor indices map to disjoint persistent TX buffer slots",
     "(queue == 16UL ? 0UL : MT7922_DMA_TX_Q16_DESC_COUNT) + index" in fn and
     "txBufferSlot >= MT7922_DMA_TX_BUFFER_COUNT" in fn),
    ("TX descriptor points to its own buffer and payload is synchronized before publish",
     "DmaSyncForDevice(txBuffer, length)" in fn and
     "desc->buf0 = txBufferPhysical" in fn and
     fn.index("DmaSyncForDevice(txBuffer, length)") < fn.index("desc->buf0 = txBufferPhysical")),
    ("DMA verification and both allocation paths cover the full TX pool",
     "MT7922_DMA_TX_POOL_BYTES, 3UL, p" in driver and
     driver.count("D32AllocMem(MT7922_DMA_TX_POOL_BYTES") == 2 and
     "tx_buffer_physical + MT7922_DMA_TX_POOL_BYTES" in driver),
    ("Linux CHANNEL_SWITCH (opt-in /CHSW) is followed only after command success by MAC timing and counter reset",
     "return DmaLinuxMacChannelFollowup((ULONG)channelBand, diag);" in driver and
     driver.index("DmaRxProbeSend(diag, MT7922_FW_CMD_CHANNEL_SWITCH") <
     driver.index("return DmaLinuxMacChannelFollowup((ULONG)channelBand, diag);")),
    ("MAC timing uses Linux CCK/OFDM timeout, band-specific SIFS, IFS and CFEND rate",
     "cck = 231UL | (48UL << 16)" in follow and
     "ofdm = 60UL | (28UL << 16)" in follow and
     "(channelBand == 0UL) ? 10UL : 16UL" in follow and
     "360UL | (2UL << 10) | (sifs << 16) | (9UL << 24)" in follow and
     "0x49UL : 0x03UL" in follow),
    ("MAC timing disables and restores TX/RX arbitration around timing writes",
     "MT7922_LINUX_ARB_TX_DISABLE | MT7922_LINUX_ARB_RX_DISABLE" in follow and
     "value & ~arbMask" in follow),
    ("Linux read-to-clear aggregation counters and airtime counters are reset after channel switch",
     "MT7922_LINUX_TX_AGG_CNT(i)" in follow and
     "MT7922_LINUX_TX_AGG_CNT2(i)" in follow and
     "MT7922_LINUX_MIB_SDR9" in follow and
     "MT7922_LINUX_MIB_SDR36" in follow and
     "MT7922_LINUX_MIB_SDR37" in follow and
     "MT7922_LINUX_MIB_RXTIME_CLR" in follow),
]
failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
print("R0.8.9.13 Linux channel/DMA follow-up: %s (%d checks)" %
      ("PASS" if not failed else "FAIL", len(checks)))
raise SystemExit(1 if failed else 0)
