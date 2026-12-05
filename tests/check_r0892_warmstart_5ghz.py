#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.8.9.2 warmstart recovery and Linux-aligned 5-GHz monitor checks."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")
connac = (root / "src/mt7922_connac.c").read_text(encoding="latin1")
loader = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
makefile = (root / "Makefile.host").read_text(encoding="latin1")
header = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
test = (root / "tests/test_driver_probe_host.c").read_text(encoding="latin1")

wait_start = driver.index("static int DmaWaitMcuResponse(")
wait_end = driver.index("static int DmaSendMcuCommand(", wait_start)
wait = driver[wait_start:wait_end]
pcie_start = driver.index("static int DmaPciePowerControl(")
pcie_end = driver.index("/* Linux __mt7921_init_hardware()", pcie_start)
pcie = driver[pcie_start:pcie_end]
stop_start = driver.index("static ULONG DmaStopHardware(")
stop_end = driver.index("/*", stop_start)
stop = driver[stop_start:stop_end]
checks = [
    ("release is R0.8.9.2 and preserves firmware IOCTL ABI v17 / 7460 bytes",
     'MT7922_DRIVER_REVISION_TEXT "R0.8.9.2"' in driver and
     "MT7922_FW_IOCTL_VERSION                17UL" in header and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in header),
    ("MCU command wait uses a 96-tick OS/2 timer and a separate emergency guard",
     "MT7922_FW_MCU_RESPONSE_TIMEOUT_TICKS 96UL" in driver and
     "MT7922_FW_MCU_RESPONSE_EMERGENCY_LIMIT" in driver and
     "loopLimit = timerArmed ? MT7922_FW_MCU_RESPONSE_EMERGENCY_LIMIT" in wait),
    ("timer expiry is distinguished from timer-arm failure and emergency guard",
     "MT7922_RX_PROBE_TIMEOUT_TIMER_ARM_FAILED" in wait and
     "MT7922_RX_PROBE_TIMEOUT_TIMER_EXPIRED" in wait and
     "MT7922_RX_PROBE_TIMEOUT_SPIN_GUARD" in wait),
    ("PCIe LPCTL SET_OWN and CLR_OWN have three Linux-style timer-bounded attempts",
     "MT7922_PCIE_LPCTL_RETRY_COUNT 3UL" in driver and
     "MT7922_PCIE_LPCTL_TIMEOUT_TICKS 2UL" in driver and
     pcie.count("attempt < MT7922_PCIE_LPCTL_RETRY_COUNT") == 2 and
     "DmaWaitPcieLpctl(bar0Linear, 1UL" in pcie and
     "DmaWaitPcieLpctl(bar0Linear, 0UL" in pcie and
     "MT7922_PCIE_LPCR_HOST_SET_OWN" in pcie and
     "MT7922_PCIE_LPCR_HOST_CLR_OWN" in pcie),
    ("LPCTL retry and timer-arm tests cover transient and permanent ownership faults",
     "g_mt7922_test_lpctl_set_fail_attempts" in driver and
     "g_mt7922_test_lpctl_clear_fail_attempts" in driver and
     "firmware-own retries once" in test and "driver-own retries once" in test and
     "bounded PCIe LPCTL timer cannot be armed" in test),
    ("SNIFFER parser matches Linux generic UNI response handling and validates RXD sequence",
     "Linux mt7921_mcu_parse_response() treats SNIFFER as a generic" in connac and
     "*response_code = 0U;" in connac and
     "MT7922_FW_CMD_SNIFFER_ENABLE" in connac and
     "length < MT7922_CONNAC_MCU_RXD_BYTES + 8UL" not in connac),
    ("5-GHz UNI SNIFFER channel band remains 2 and config follows enable",
     "snifferBand = (UCHAR)(channelBand + 1)" in driver and
     "payload[10] = snifferBand" in driver and
     driver.index("MT7922_FW_CMD_SNIFFER_ENABLE") < driver.index("MT7922_FW_CMD_SNIFFER_CONFIG")),
    ("RX filter follows upstream fire-and-forget semantics; sniffer ACKs are awaited",
     "MT7922_FW_CMD_RX_FILTER, payload, 68UL, 0" in driver and
     "MT7922_FW_CMD_SNIFFER_ENABLE, payload, 12UL, 1" in driver and
     "MT7922_FW_CMD_SNIFFER_CONFIG, payload, 20UL, 1" in driver),
    ("FWLOAD requests DMA_STOP after failure and successful one-shot capture",
     loader.count("StopDma(hfile)") >= 8 and
     "sichere WFDMA-Abschaltung folgt" in loader and
     "Hardware-RX-Probe erfolgreich" in loader),
    ("existing DMA_STOP still disables WFDMA and waits idle before clearing rings",
     "MT7922_WFDMA0_GLO_CFG_TX_DMA_BUSY" in driver and
     "DmaWaitMmio(gDmaRuntime.bar0_linear, MT7922_WFDMA0_GLO_CFG" in driver and
     "Clear descriptor bases/sizes only after WFDMA has become idle" in driver),
    ("host regression models post-firmware MCU-WA q4 replies and full channel-100 q5 capture",
     "cid == 0xEDUL" in driver and "g_mt7922_test_suppress_sniffer_rx" in driver and
     "Linux-aligned 5-GHz channel-100 path reaches q5" in test and
     "DMA reinitializes after an aborted 5-GHz sniffer probe" in test),
    ("host regression runs the R0.8.9.2 checks",
     "tests/check_r0892_warmstart_5ghz.py" in makefile),
]
failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
raise SystemExit(1 if failed else 0)
