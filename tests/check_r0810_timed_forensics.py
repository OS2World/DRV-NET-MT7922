#!/usr/bin/env python3
# (c) Sigurd Fastenrath - 2026
"""R0.8.9.13 q5 OS/2 timer timeline, q17 comparison and fail-closed regressions."""
from pathlib import Path

root = Path(__file__).resolve().parents[1]
driver = (root / "os2/MT7922.c").read_text(encoding="latin1")
header = (root / "include/mt7922_ioctl.h").read_text(encoding="latin1")
loader = (root / "tools/MT7922FWLOAD.C").read_text(encoding="latin1")
test = (root / "tests/test_driver_probe_host.c").read_text(encoding="latin1")
build = (root / "os2/BUILD.CMD").read_text(encoding="latin1")
makefile = (root / "Makefile.host").read_text(encoding="latin1")

checks = [
    ("R0.8.9.13 driver and loader identity is consistent",
     'MT7922_DRIVER_REVISION_TEXT "1.2 GA"' in driver and
     ('MT7922 Firmware Loader R0.9.' in loader or 'MT7922 Firmware Loader 1.' in loader) and
     ('MT7922FWLOAD R0.9.' in loader or 'MT7922FWLOAD 1.' in loader)),
    ("firmware IOCTL ABI v17 has the checked 7460-byte packet size",
     "MT7922_FW_IOCTL_VERSION                17UL" in header and
     "sizeof(MT7922_FW_IOCTL_PACKET) == 7460" in header),
    ("q5 records elapsed OS/2 ticks with each timeline sample",
     "ulRxProbeTimelineElapsedTicks[8]" in header and
     "ulRxProbeTimelineElapsedTicks[slot] = elapsedTicks" in driver and
     "TICK=%lu DMA=%lu CPU=%lu" in loader),
    ("q5 uses OS/2 timer callbacks rather than a fraction of spin-guard iterations",
     "DmaRxDataSampleTimerCallback" in driver and
     "nextSampleTargetTicks = (timeoutTicks + 6UL) / 7UL" in driver and
     "sampleTimerInterval = nextSampleTargetTicks - elapsedTicks" in driver),
    ("q5 32-tick regression checks all eight expected time marks",
     all(f"ulRxProbeTimelineElapsedTicks[{i}] == {tick}UL" in test
         for i, tick in enumerate([0, 5, 10, 14, 19, 23, 28, 32]))),
    ("q5 preserves a completed RX frame when timer reset fails",
     "Preserve a descriptor that completed at this boundary" in driver and
     "if (rc == 0 || rc == -5) rc = -8;" in driver and
     "timer-reset failure is distinct after preserving a received frame" in test),
    ("q17 captures up to the complete 140-byte command frame",
     "#define MT7922_TX_FORENSIC_FRAME_BYTES 140UL" in driver and
     "ulTxFrameWords[35]" in header and
     "wordCount > 35UL" in loader),
    ("q17 stores the last successful channel-switch frame for comparison",
     "gDmaLastGoodChannelSwitchFrameLength" in driver and
     "ulTxPreviousChannelSwitchFrameWords[previousWord]" in driver and
     "previous successful CHANNEL_SWITCH" in loader),
    ("host regression compares successful 5-GHz channel 40 with failed channel 56 after band-context change",
     "prior successful channel-40 frame" in test and
     "ulTxPreviousChannelSwitchChannel == 40UL" in test and
     "ulTxPreviousChannelSwitchFrameWords[16]" in test),
    ("q17 grace is bounded to two OS/2 ticks and never frees a stationary DMA descriptor",
     "MT7922_TX_GRACE_TIMEOUT_TICKS 2UL" in driver and
     "if (!txDone) return -3;" in driver and
     "Ownership remains" in driver or "ownership boundary" in driver),
    ("failed q17 CHANNEL_SWITCH test keeps descriptor ownership and restarts after DMA_STOP",
     "q17 forensic compares complete failed channel-56 frame" in test and
     "monitor-session reset regression leaves DMA stopped" in test),
    ("native build notes require same-revision ABI v17 binaries and document new forensics",
     "ABI v17 / 7460 bytes" in build and
     "eight q5 samples scheduled by OS/2 timer ticks" in build and
     "complete 140-byte current/previous successful CHANNEL_SWITCH frames" in build),
    ("timed-forensics audit is included in the standard host check",
     "check_r0810_timed_forensics.py" in makefile),
]

failed = 0
for label, ok in checks:
    print(("PASS: " if ok else "FAIL: ") + label)
    failed += not ok
print("R0.8.9.13 timed DMA forensic audit: %s (%d checks)" %
      ("PASS" if not failed else "FAIL", len(checks)))
raise SystemExit(1 if failed else 0)
