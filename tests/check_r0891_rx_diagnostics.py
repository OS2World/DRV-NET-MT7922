#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.8.9.1 RX_DATA0 timer, diagnostics and ABI checks."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")
loader = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
ioctl = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
build = (root / "os2/BUILD.CMD").read_text(encoding="latin1")
host = (root / "tests/test_driver_probe_host.c").read_text(encoding="latin1")
makefile = (root / "Makefile.host").read_text(encoding="latin1")

poll_start = driver.index("static int DmaPollRxData(")
poll_end = driver.index("static int DmaRxProbeChannelBand(", poll_start)
poll = driver[poll_start:poll_end]

checks = [
    ("R0.8.9.1 uses firmware IOCTL ABI v17 / 7460 bytes",
     'MT7922_DRIVER_REVISION_TEXT "R0.8.9.1"' in driver and
     "MT7922_FW_IOCTL_VERSION                17UL" in ioctl and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in ioctl),
    ("timer failure has a dedicated non-overlapping IOCTL status",
     "MT7922_FW_IOCTL_STATUS_TIMER_FAILURE   14UL" in ioctl and
     "rc == -6 || rc == -8" in driver),
    ("20-second RX poll requests OS/2 timer ticks from the requested timeout",
     "(timeoutMs + 31UL) / 32UL" in poll and
     "Dev32Help_TickCount((void *)DmaMcuResponseTimerCallback" in poll),
    ("timer-arm failure returns before entering the RX polling loop",
     "MT7922_RX_PROBE_TIMEOUT_TIMER_ARM_FAILED" in poll and
     "return -6;" in poll and poll.index("return -6;") < poll.index("for (i = 0UL;")),
    ("timer expiry, emergency spin guard and timer reset failure are distinct",
     all(x in poll for x in ["MT7922_RX_PROBE_TIMEOUT_TIMER_EXPIRED",
                             "MT7922_RX_PROBE_TIMEOUT_SPIN_GUARD",
                             "MT7922_RX_PROBE_TIMEOUT_TIMER_RESET_FAIL"]) and
     "MT7922_FW_RX_DATA_POLL_SPIN_LIMIT 0xFFFFFFFFUL" in driver),
    ("q5 ring registers are captured before and after the poll",
     all(x in poll for x in ["ulRxProbeRingDescBase", "ulRxProbeRingSize",
                             "ulRxProbeCpuIndexBefore", "ulRxProbeDmaIndexBefore",
                             "ulRxProbeCpuIndexAfter", "ulRxProbeDmaIndexAfter"])),
    ("q5 descriptor index, control, bus address, DMA_DONE, length and poll counts are captured",
     all(x in poll for x in ["ulRxProbeLastDescIndex", "ulRxProbeLastDescControl",
                             "ulRxProbeLastBufferBus", "ulRxProbeDmaDoneCount",
                             "ulRxProbeDataPollIterations", "ulRxProbeDataPollSamples"])),
    ("data-ring polling does not overwrite the separate MCU-WA/q4 RX evidence",
     "ulRxWaitLastSequence" not in poll and "ulRxWaitPollCount" not in poll),
    ("MCU q17 command identity and wait diagnostics are separate from RX q5",
     "ulRxProbeLastCommand" in driver and "ulRxProbeCommandQueue = 17UL" in driver and
     "waitResponse ?" in driver and "diag->ulQueue = 5UL" in poll),
    ("FWLOAD prints stage, command, q17/q5, ring registers, descriptor and timeout cause",
     all(x in loader for x in ["RX-PROBE-STAGE:", "RX-PROBE-MCU:",
                               "RX-DATA-RING q5:", "RX-DATA-WAIT:",
                               "RX-DATA-LAST:", "RX-MCU-WA-LAST:"])),
    ("host tests cover successful frame, preserved q4 diagnostics, all timer failures and spin guard",
     all(x in host for x in ["RX_DATA0/q5 polling receives", "q4 MCU-WA response evidence",
                             "RX_DATA0 timer expiry", "timer-arm error",
                             "emergency spin guard", "timer-reset failure"])),
    ("ArcaOS build notes identify ABI v17 and the RX timer/register diagnostics",
     "R0.8.9.1" in build and "20 s = 625 ticks" in build and
     "RX_DATA0 ring" in build and "MCU-WA RX-ring 4" in build),
    ("host regression includes the R0.8.9.1 diagnostic checks",
     "tests/check_r0891_rx_diagnostics.py" in makefile),
]

failed = 0
for name, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + name)
    failed += not ok
raise SystemExit(1 if failed else 0)
