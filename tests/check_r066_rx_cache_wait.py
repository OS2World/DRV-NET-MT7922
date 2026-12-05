from pathlib import Path

root = Path(__file__).resolve().parents[1]
drv = (root / "os2" / "MT7922.c").read_text()
hdr = (root / "include" / "mt7922_ioctl.h").read_text()
loader = (root / "tools" / "MT7922FWLOAD.C").read_text()
wait = drv[drv.index("static int DmaWaitMcuResponse("):drv.index("static int DmaSendMcuCommand(")]
assert "MT7922_FW_MCU_RESPONSE_TIMEOUT_TICKS 96UL" in drv
assert "Dev32Help_TickCount((void *)DmaMcuResponseTimerCallback" in wait
assert "Dev32Help_ResetTimer((void *)DmaMcuResponseTimerCallback)" in wait
assert "DmaSyncForCpu((void *)desc, MT7922_DMA_DESC_BYTES);\n            ctrl = desc->ctrl;" in wait
assert "DmaSyncForCpu(response, length);" in wait
assert "discardedCount" in wait and "sequence" in wait
assert "MT7922_FW_IOCTL_VERSION                17UL" in hdr
assert "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in hdr
assert "MCU-RX-WAIT:" in loader
print("R0.6.6 RX cache/timer regression checks passed.")
